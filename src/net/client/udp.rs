//! Datagram sockets on the client's ring.
//!
//! A socket is connected to one peer, so the kernel delivers that peer's datagrams alone. Each datagram is one
//! message. A socket keeps one receive armed into a buffer of [`max_datagram`](super::ClientConfig::max_datagram)
//! bytes and sends its queued datagrams one at a time. Its operations take a plain descriptor rather than a pool slot.
//! Its slot in the socket table is freed once the last of them completes.

use super::Client;
use super::config::MAX_DATAGRAM;
use super::event::{Event, SockId};
use crate::errno::{self, Errno};
use crate::fd::owned_from_raw;
use crate::net::core::conn::{Op, pack};
use crate::net::core::protocol::{Framing, ServerAddr};
use crate::net::core::sock::build_sockaddr;
use crate::uring::sys::*;
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};

#[cfg(all(test, not(loom)))]
mod tests;

/// The client's datagram sockets, by slot.
pub(super) struct Sockets {
    slots: Vec<Slot>,
    /// The slots that hold no socket. The last is used next.
    free: Vec<u32>,
}

/// One slot of the table. Its generation counts the sockets it has held, so a stale [`SockId`] names nothing.
struct Slot {
    generation: u64,
    sock: Option<Sock>,
}

/// An open socket.
struct Sock {
    fd: OwnedFd,
    /// The buffer the armed receive writes into, `max_datagram` bytes long.
    recv: Vec<u8>,
    /// The datagrams to send. The front one is in flight while `sending` holds.
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    sending: bool,
    /// The socket's operations on the ring.
    ops: u32,
    /// A closing socket takes no more datagrams and is freed when `ops` reaches zero.
    closing: bool,
}

impl Sockets {
    pub(super) fn new(count: u32) -> Sockets {
        Sockets {
            slots: (0..count)
                .map(|_| Slot {
                    generation: 0,
                    sock: None,
                })
                .collect(),
            free: (0..count).rev().collect(),
        }
    }

    /// The open socket that `id` names, unless it is closing.
    fn live(&mut self, id: SockId) -> Option<&mut Sock> {
        let (slot, generation) = id.parts();
        let entry = self.slots.get_mut(slot as usize)?;
        if entry.generation != generation {
            return None;
        }
        entry.sock.as_mut().filter(|sock| !sock.closing)
    }

    /// Whether `id` names an open socket that is not closing.
    #[cfg(feature = "net-client-async")]
    pub(super) fn is_live(&self, id: SockId) -> bool {
        let (slot, generation) = id.parts();
        self.slots
            .get(slot as usize)
            .is_some_and(|entry| entry.generation == generation && entry.sock.as_ref().is_some_and(|s| !s.closing))
    }

    /// The socket of a completion in `slot`. A socket stays in its slot until its last operation completes, so the
    /// generation of a completion always matches.
    fn reaped(&mut self, slot: u32, gen32: u32) -> Option<&mut Sock> {
        let entry = self.slots.get_mut(slot as usize)?;
        if entry.generation as u32 != gen32 {
            return None;
        }
        entry.sock.as_mut()
    }

    /// Close the socket in `slot` and free the slot, scrubbing what the socket held first when `scrub` holds.
    fn free(&mut self, slot: u32, scrub: bool) {
        let entry = &mut self.slots[slot as usize];
        if let Some(mut sock) = entry.sock.take()
            && scrub
        {
            sock.scrub();
        }
        entry.generation += 1;
        self.free.push(slot);
    }

    /// Free `slot` if its socket is closing and has no operation left.
    fn free_if_done(&mut self, slot: u32, scrub: bool) {
        let done = self.slots[slot as usize]
            .sock
            .as_ref()
            .is_some_and(|sock| sock.closing && sock.ops == 0);
        if done {
            self.free(slot, scrub);
        }
    }

    /// Scrub what every open socket holds, once the client's drain has left no operation that could still use it.
    pub(super) fn scrub(&mut self) {
        for sock in self.slots.iter_mut().filter_map(|entry| entry.sock.as_mut()) {
            sock.scrub();
        }
    }

    /// Keep every socket's buffers and descriptor for the life of the process, since a drain that failed leaves
    /// operations that may still use them.
    pub(super) fn leak(&mut self) {
        for entry in &mut self.slots {
            if let Some(sock) = entry.sock.take() {
                std::mem::forget(sock);
            }
        }
    }
}

impl Sock {
    /// Scrub the receive buffer and every queued datagram.
    fn scrub(&mut self) {
        crate::scrub::scrub_vec(&mut self.recv);
        for datagram in &mut self.queue {
            crate::scrub::scrub_vec(datagram);
        }
    }
}

/// What one queued datagram costs against `max_send_backlog`. An empty datagram costs a byte, so the backlog bounds
/// the number of datagrams queued as well as their bytes.
fn queue_cost(len: usize) -> usize {
    len.max(1)
}

/// A non-blocking UDP socket connected to `peer`. A UDP connect only records the peer, so it returns at once.
fn udp_socket(peer: SocketAddr) -> crate::Result<OwnedFd> {
    let (domain, addr) = match peer {
        SocketAddr::V4(v4) => (libc::AF_INET, ServerAddr::Tcp(v4)),
        SocketAddr::V6(v6) => (libc::AF_INET6, ServerAddr::Tcp6(v6)),
    };
    // SAFETY: standard socket() call; result checked against the -1 sentinel.
    let raw =
        Errno::result(unsafe { libc::socket(domain, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: socket() returned a fresh owned fd.
    let fd = unsafe { owned_from_raw(raw) };
    let sa = build_sockaddr(&addr)?;
    // SAFETY: `sa.storage`/`sa.len` describe a valid sockaddr for `peer`.
    Errno::result(unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&sa.storage as *const libc::sockaddr_storage).cast::<libc::sockaddr>(),
            sa.len,
        )
    })?;
    Ok(fd)
}

impl<U, F> Client<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    /// Open a UDP socket connected to `peer` and start receiving its datagrams, each delivered as an
    /// [`Event::Datagram`].
    ///
    /// # Errors
    ///
    /// `WouldBlock` while [`udp_sockets`](super::ClientConfig::udp_sockets) sockets are open, and the error of a failed
    /// `socket` or `connect`, or of the ring.
    pub fn open_udp(&mut self, peer: SocketAddr) -> io::Result<SockId> {
        let Some(&slot) = self.udp.free.last() else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "every datagram socket is open",
            ));
        };
        let fd = udp_socket(peer)?;
        self.udp.free.pop();
        let entry = &mut self.udp.slots[slot as usize];
        entry.sock = Some(Sock {
            fd,
            recv: vec![0; self.cfg.max_datagram],
            queue: VecDeque::new(),
            queued_bytes: 0,
            sending: false,
            ops: 0,
            closing: false,
        });
        let id = SockId::new(slot, entry.generation);
        if let Err(err) = self.arm_dgram_recv(slot) {
            self.udp.free(slot, false);
            return Err(err.into());
        }
        Ok(id)
    }

    /// Queue `datagram` for the peer of `sock` and start sending. A datagram that then fails to send is dropped and
    /// reported as an [`Event::DatagramFailed`].
    ///
    /// # Errors
    ///
    /// `WouldBlock` at [`max_send_backlog`](super::ClientConfig::max_send_backlog), `NotConnected` for a stale or
    /// closed handle, `InvalidInput` for a datagram longer than a UDP length field holds, and the error of the ring. A
    /// datagram that is refused is not queued, and a client that scrubs its buffers scrubs it.
    pub fn send_datagram(&mut self, sock: SockId, mut datagram: Vec<u8>) -> io::Result<()> {
        let backlog = self.cfg.max_send_backlog;
        let refused = match self.udp.live(sock) {
            None => Some(io::Error::new(
                io::ErrorKind::NotConnected,
                "not a live datagram socket",
            )),
            Some(_) if datagram.len() > MAX_DATAGRAM => Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a datagram longer than a UDP length field holds",
            )),
            Some(s) if s.queued_bytes + queue_cost(datagram.len()) > backlog => {
                Some(io::Error::new(io::ErrorKind::WouldBlock, "send backlog is full"))
            }
            Some(s) => {
                s.queued_bytes += queue_cost(datagram.len());
                s.queue.push_back(std::mem::take(&mut datagram));
                if s.sending {
                    return Ok(());
                }
                None
            }
        };
        if let Some(err) = refused {
            return Err(self.refuse_datagram(datagram, err));
        }
        let (slot, _) = sock.parts();
        let Err(err) = self.send_next_datagram(slot) else {
            return Ok(());
        };
        // A datagram whose send cannot start comes back off the queue, so an error means that it was not queued.
        if let Some(s) = self.udp.live(sock)
            && let Some(back) = s.queue.pop_back()
        {
            s.queued_bytes -= queue_cost(back.len());
            datagram = back;
        }
        Err(self.refuse_datagram(datagram, err.into()))
    }

    /// The error that refuses `datagram`, which is scrubbed first where the client scrubs its buffers.
    fn refuse_datagram(&self, mut datagram: Vec<u8>, err: io::Error) -> io::Error {
        if self.cfg.scrub_buffers {
            crate::scrub::scrub_vec(&mut datagram);
        }
        err
    }

    /// Close `sock`. The datagrams still queued to send are dropped, and no event of the socket arrives after this,
    /// even one that it delivered before. A stale handle is a no-op.
    pub fn close_udp(&mut self, sock: SockId) {
        let scrub = self.cfg.scrub_buffers;
        let (slot, _) = sock.parts();
        let Some(s) = self.udp.live(sock) else {
            return;
        };
        s.closing = true;
        // The front datagram stays while its send is in flight, since the kernel may still read it.
        let keep = usize::from(s.sending);
        for mut dropped in s.queue.drain(keep..) {
            s.queued_bytes -= queue_cost(dropped.len());
            if scrub {
                crate::scrub::scrub_vec(&mut dropped);
            }
        }
        let (fd, ops) = (s.fd.as_raw_fd(), s.ops);
        // The socket's events go with it, since nothing of a socket reaches the caller after its close.
        self.events.retain_mut(|event| match event {
            Event::Datagram { sock: from, data } if *from == sock => {
                if scrub {
                    crate::scrub::scrub_vec(data);
                }
                false
            }
            Event::DatagramFailed { sock: from, .. } if *from == sock => false,
            _ => true,
        });
        if ops == 0 {
            self.udp.free(slot, scrub);
            return;
        }
        // A cancel that cannot be staged leaves the socket's operations to end with the client.
        let _ = self.core.stage(pack(Op::Cancel, 0, 0), move |sqe| {
            sqe.opcode = IORING_OP_ASYNC_CANCEL;
            sqe.fd = fd;
            sqe.op_flags = IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_ALL;
        });
    }

    /// Arm the receive of the socket in `slot`.
    fn arm_dgram_recv(&mut self, slot: u32) -> errno::Result<()> {
        let entry = &mut self.udp.slots[slot as usize];
        let gen32 = entry.generation as u32;
        let Some(s) = entry.sock.as_mut() else {
            return Ok(());
        };
        let (fd, addr, len) = (s.fd.as_raw_fd(), s.recv.as_mut_ptr() as u64, s.recv.len() as u32);
        self.core.stage(pack(Op::DgramRecv, slot, gen32), move |sqe| {
            sqe.opcode = IORING_OP_RECV;
            sqe.fd = fd;
            sqe.addr = addr;
            sqe.len = len;
            // The completion then gives a datagram's whole length, so a datagram that did not fit is seen.
            sqe.op_flags = libc::MSG_TRUNC as u32;
        })?;
        s.ops += 1;
        Ok(())
    }

    /// Send the front datagram of the socket in `slot`.
    fn send_next_datagram(&mut self, slot: u32) -> errno::Result<()> {
        let entry = &mut self.udp.slots[slot as usize];
        let gen32 = entry.generation as u32;
        let Some(s) = entry.sock.as_mut() else {
            return Ok(());
        };
        let Some(front) = s.queue.front() else {
            return Ok(());
        };
        let (fd, addr, len) = (s.fd.as_raw_fd(), front.as_ptr() as u64, front.len() as u32);
        self.core.stage(pack(Op::DgramSend, slot, gen32), move |sqe| {
            sqe.opcode = IORING_OP_SEND;
            sqe.fd = fd;
            sqe.addr = addr;
            sqe.len = len;
            sqe.op_flags = libc::MSG_NOSIGNAL as u32;
        })?;
        s.sending = true;
        s.ops += 1;
        Ok(())
    }

    /// A receive completed: deliver its datagram or its error, and receive again.
    pub(super) fn on_dgram_recv(&mut self, slot: u32, gen32: u32, res: i32) -> errno::Result<()> {
        let scrub = self.cfg.scrub_buffers;
        let generation = self.udp.slots.get(slot as usize).map_or(0, |entry| entry.generation);
        let Some(s) = self.udp.reaped(slot, gen32) else {
            return Ok(());
        };
        s.ops -= 1;
        if s.closing {
            self.udp.free_if_done(slot, scrub);
            return Ok(());
        }
        let sock = SockId::new(slot, generation);
        let event = match usize::try_from(res) {
            Ok(len) => {
                let filled = len.min(s.recv.len());
                let event = if len > s.recv.len() {
                    Event::DatagramFailed {
                        sock,
                        err: Errno::EMSGSIZE,
                    }
                } else {
                    Event::Datagram {
                        sock,
                        data: s.recv[..filled].to_vec(),
                    }
                };
                if scrub {
                    // SAFETY: `filled` is within the receive buffer.
                    unsafe { crate::scrub::scrub(s.recv.as_mut_ptr(), filled) };
                }
                event
            }
            Err(_) => Event::DatagramFailed {
                sock,
                err: Errno::from_raw(-res),
            },
        };
        self.events.push_back(event);
        self.arm_dgram_recv(slot)
    }

    /// A send completed: report a failure, and send the next datagram.
    pub(super) fn on_dgram_send(&mut self, slot: u32, gen32: u32, res: i32) -> errno::Result<()> {
        let scrub = self.cfg.scrub_buffers;
        let generation = self.udp.slots.get(slot as usize).map_or(0, |entry| entry.generation);
        let Some(s) = self.udp.reaped(slot, gen32) else {
            return Ok(());
        };
        s.ops -= 1;
        s.sending = false;
        let mut failed = None;
        if let Some(mut sent) = s.queue.pop_front() {
            s.queued_bytes -= queue_cost(sent.len());
            // A datagram goes whole or not at all, so a short count is a failure too.
            failed = match usize::try_from(res) {
                Ok(len) if len == sent.len() => None,
                Ok(_) => Some(Errno::EIO),
                Err(_) => Some(Errno::from_raw(-res)),
            };
            if scrub {
                crate::scrub::scrub_vec(&mut sent);
            }
        }
        if s.closing {
            self.udp.free_if_done(slot, scrub);
            return Ok(());
        }
        if let Some(err) = failed {
            let sock = SockId::new(slot, generation);
            self.events.push_back(Event::DatagramFailed { sock, err });
        }
        self.send_next_datagram(slot)
    }
}
