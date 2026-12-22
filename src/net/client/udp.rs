//! Datagram sockets on the client's ring.
//!
//! A socket is one of two kinds. One from [`open_udp`](Client::open_udp) is connected to one peer, so the kernel
//! delivers that peer's datagrams alone, and it sends to that peer alone. One from [`bind_udp`](Client::bind_udp) is
//! bound to a local address and connected to no peer: it takes datagrams from any sender and names each, and each of
//! its sends names a destination. Each datagram is one message. A socket keeps one receive armed into a buffer of
//! [`max_datagram`](super::ClientConfig::max_datagram) bytes and sends its queued datagrams one at a time. Its
//! operations take a plain descriptor rather than a pool slot. Its slot in the socket table is freed once the last of
//! them completes.

use super::Client;
use super::config::MAX_DATAGRAM;
use super::event::{Event, SockId, UdpOpts};
use crate::errno::{self, Errno};
use crate::fd::owned_from_raw;
use crate::net::core::conn::{Op, pack};
use crate::net::core::protocol::Framing;
use crate::net::core::sock::{SockAddr, inet_sockaddr, local_inet, parse_inet, set_opt};
use crate::uring::sys::*;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr;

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
    /// Whom the socket talks to.
    kind: Kind,
    /// The buffer the armed receive writes into, `max_datagram` bytes long.
    recv: Vec<u8>,
    /// The datagrams to send. The front one is in flight while `sending` holds.
    queue: VecDeque<Outgoing>,
    queued_bytes: usize,
    sending: bool,
    /// The socket's operations on the ring.
    ops: u32,
    /// A closing socket takes no more datagrams and is freed when `ops` reaches zero.
    closing: bool,
}

/// Whom a socket talks to.
enum Kind {
    /// Connected to this peer, which sends every datagram the socket receives and gets every one it sends.
    Connected(SocketAddr),
    /// Bound and connected to no peer, so each receive names its sender and each send its destination.
    Bound(Box<Unconnected>),
}

/// What the operations of a bound socket point the kernel at. Boxed, so it stays put while they are in flight: as a
/// receive completes, the kernel writes the sender into `sender` and the sender's length and the receive's flags into
/// `msg`, and it reads a send's destination from `dest` when it takes the send.
struct Unconnected {
    /// The address the socket is bound to, whose family every destination shares.
    local: SocketAddr,
    msg: libc::msghdr,
    iov: libc::iovec,
    sender: libc::sockaddr_storage,
    /// The destination of the send in flight.
    dest: SockAddr,
}

/// A datagram queued to send.
struct Outgoing {
    /// Its destination, which on a connected socket is the peer.
    to: SocketAddr,
    data: Vec<u8>,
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
            crate::scrub::scrub_vec(&mut datagram.data);
        }
    }

    /// The destination of a datagram of `len` bytes for `to`, or for the peer where `to` is `None`, or why the datagram
    /// may not be queued.
    fn destination(&self, to: Option<SocketAddr>, len: usize, backlog: usize) -> io::Result<SocketAddr> {
        let invalid = |why: &'static str| io::Error::new(io::ErrorKind::InvalidInput, why);
        let to = match (&self.kind, to) {
            (Kind::Connected(peer), None) => *peer,
            (Kind::Connected(_), Some(_)) => return Err(invalid("a connected socket sends to its peer alone")),
            (Kind::Bound(_), None) => return Err(invalid("a bound socket sends only to a named destination")),
            // The kernel refuses this too, but only once the send runs, and on an IPv6 socket as `ENETUNREACH`, which
            // names no address family.
            (Kind::Bound(bound), Some(to)) if to.is_ipv4() != bound.local.is_ipv4() => {
                return Err(invalid("a destination of the other address family than the socket's"));
            }
            (Kind::Bound(_), Some(to)) => to,
        };
        if len > MAX_DATAGRAM {
            return Err(invalid("a datagram longer than a UDP length field holds"));
        }
        if self.queued_bytes + queue_cost(len) > backlog {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "send backlog is full"));
        }
        Ok(to)
    }

    /// The sender of the datagram that the last receive took: the peer of a connected socket, or the sender that the
    /// kernel named on a bound one. `None` for a sender that is neither IPv4 nor IPv6.
    fn sender(&self) -> Option<SocketAddr> {
        match &self.kind {
            Kind::Connected(peer) => Some(*peer),
            Kind::Bound(bound) => parse_inet(&bound.sender),
        }
    }
}

impl Unconnected {
    fn new(local: SocketAddr) -> Box<Unconnected> {
        Box::new(Unconnected {
            local,
            // SAFETY: msghdr, iovec and sockaddr_storage are plain data, so zeroed is valid. `arm_recv` points the
            // first two before any kernel use.
            msg: unsafe { std::mem::zeroed() },
            iov: unsafe { std::mem::zeroed() },
            sender: unsafe { std::mem::zeroed() },
            dest: inet_sockaddr(local),
        })
    }

    /// Point the receive at `buf` and at an empty sender, and answer the header's address for the SQE. The sender's
    /// family is cleared, so a receive that names no sender cannot pass for the one before.
    fn arm_recv(&mut self, buf: &mut [u8]) -> u64 {
        self.iov.iov_base = buf.as_mut_ptr().cast::<c_void>();
        self.iov.iov_len = buf.len();
        self.sender.ss_family = libc::AF_UNSPEC as libc::sa_family_t;
        self.msg.msg_name = ptr::addr_of_mut!(self.sender).cast::<c_void>();
        self.msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        self.msg.msg_iov = ptr::addr_of_mut!(self.iov);
        self.msg.msg_iovlen = 1;
        self.msg.msg_control = ptr::null_mut();
        self.msg.msg_controllen = 0;
        self.msg.msg_flags = 0;
        ptr::addr_of!(self.msg) as u64
    }

    /// Point the send at `to`, and answer the address and its length for the SQE.
    fn arm_send(&mut self, to: SocketAddr) -> (u64, u32) {
        self.dest = inet_sockaddr(to);
        (ptr::addr_of!(self.dest.storage) as u64, self.dest.len)
    }
}

/// What one queued datagram costs against `max_send_backlog`. An empty datagram costs a byte, so the backlog bounds
/// the number of datagrams queued as well as their bytes.
fn queue_cost(len: usize) -> usize {
    len.max(1)
}

/// The refusal of a socket while every slot of the table holds one.
fn table_full() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "every datagram socket is open")
}

fn check(opts: UdpOpts) -> io::Result<()> {
    if opts.rcvbuf == Some(0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a receive buffer of no bytes",
        ));
    }
    Ok(())
}

/// A non-blocking UDP socket of the address family of `addr`.
fn udp_socket(addr: SocketAddr, opts: UdpOpts) -> crate::Result<OwnedFd> {
    let domain = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: standard socket() call; result checked against the -1 sentinel.
    let raw =
        Errno::result(unsafe { libc::socket(domain, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: socket() returned a fresh owned fd.
    let fd = unsafe { owned_from_raw(raw) };
    if let Some(size) = opts.rcvbuf {
        // The kernel caps any size at `net.core.rmem_max`.
        let size = libc::c_int::try_from(size).unwrap_or(libc::c_int::MAX);
        set_opt(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, size)?;
    }
    Ok(fd)
}

/// A non-blocking UDP socket connected to `peer`. A UDP connect only records the peer, so it returns at once.
fn connected_socket(peer: SocketAddr, opts: UdpOpts) -> crate::Result<OwnedFd> {
    let fd = udp_socket(peer, opts)?;
    let sa = inet_sockaddr(peer);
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

/// A non-blocking UDP socket bound to `local` and connected to no peer, with the address it is bound to. An IPv6
/// socket takes IPv6 alone, so the socket's family is the family of every peer.
fn bound_socket(local: SocketAddr, opts: UdpOpts) -> crate::Result<(OwnedFd, SocketAddr)> {
    let fd = udp_socket(local, opts)?;
    if local.is_ipv6() {
        set_opt(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    }
    let sa = inet_sockaddr(local);
    // SAFETY: `sa.storage`/`sa.len` describe a valid sockaddr for `local`.
    Errno::result(unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&sa.storage as *const libc::sockaddr_storage).cast::<libc::sockaddr>(),
            sa.len,
        )
    })?;
    // The kernel picks the port where `local`'s is 0, and only the bound socket can tell which.
    let bound = local_inet(fd.as_raw_fd())?.ok_or(Errno::EINVAL)?;
    Ok((fd, bound))
}

impl<U, F> Client<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    /// Open a UDP socket connected to `peer` and start receiving its datagrams, each delivered as an
    /// [`Event::Datagram`]. It sends to `peer` alone, with [`send_datagram`](Self::send_datagram).
    ///
    /// # Errors
    ///
    /// `InvalidInput` for options that [`UdpOpts`] refuses, `WouldBlock` while
    /// [`udp_sockets`](super::ClientConfig::udp_sockets) sockets are open, and the error of a failed `socket`,
    /// `setsockopt` or `connect`, or of the ring.
    pub fn open_udp(&mut self, peer: SocketAddr, opts: UdpOpts) -> io::Result<SockId> {
        check(opts)?;
        if self.udp.free.is_empty() {
            return Err(table_full());
        }
        let fd = connected_socket(peer, opts)?;
        self.install_udp(fd, Kind::Connected(peer))
    }

    /// Bind a UDP socket to `local`, connected to no peer, and start receiving. A datagram from any sender arrives as
    /// an [`Event::Datagram`] that names its sender, and each send names its destination, with
    /// [`send_datagram_to`](Self::send_datagram_to). Answers the socket and the address it is bound to, whose port the
    /// kernel picks where the port of `local` is 0.
    ///
    /// An IPv6 socket takes IPv6 alone (`IPV6_V6ONLY`), so a socket serves one address family. Bind to an interface's
    /// address rather than the wildcard where the local address matters: nothing tells which local address a datagram
    /// on a wildcard socket reached, and the kernel picks each send's source address by its route. The kernel reports
    /// no ICMP error to a socket that is not connected, so a peer that refuses a datagram shows only as silence.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for options that [`UdpOpts`] refuses, `WouldBlock` while
    /// [`udp_sockets`](super::ClientConfig::udp_sockets) sockets are open, and the error of a failed `socket`,
    /// `setsockopt`, `bind` or `getsockname`, or of the ring.
    pub fn bind_udp(&mut self, local: SocketAddr, opts: UdpOpts) -> io::Result<(SockId, SocketAddr)> {
        check(opts)?;
        if self.udp.free.is_empty() {
            return Err(table_full());
        }
        let (fd, bound) = bound_socket(local, opts)?;
        let sock = self.install_udp(fd, Kind::Bound(Unconnected::new(bound)))?;
        Ok((sock, bound))
    }

    /// Put an open socket in a free slot and arm its receive. A socket whose receive cannot be armed is closed again.
    fn install_udp(&mut self, fd: OwnedFd, kind: Kind) -> io::Result<SockId> {
        let Some(slot) = self.udp.free.pop() else {
            return Err(table_full());
        };
        let entry = &mut self.udp.slots[slot as usize];
        entry.sock = Some(Sock {
            fd,
            kind,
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

    /// Queue `datagram` for the peer of `sock`, a socket from [`open_udp`](Self::open_udp), and start sending. A
    /// datagram that then fails to send is dropped and reported as an [`Event::DatagramFailed`].
    ///
    /// # Errors
    ///
    /// `WouldBlock` at [`max_send_backlog`](super::ClientConfig::max_send_backlog), `NotConnected` for a stale or
    /// closed handle, `InvalidInput` for a datagram longer than a UDP length field holds and for a socket from
    /// [`bind_udp`](Self::bind_udp), which names each destination, and the error of the ring. A datagram that is
    /// refused is not queued, and a client that scrubs its buffers scrubs it.
    pub fn send_datagram(&mut self, sock: SockId, datagram: Vec<u8>) -> io::Result<()> {
        self.queue_datagram(sock, None, datagram)
    }

    /// Queue `datagram` for `to` on `sock`, a socket from [`bind_udp`](Self::bind_udp), and start sending. A datagram
    /// that then fails to send is dropped and reported as an [`Event::DatagramFailed`] that names `to`.
    ///
    /// # Errors
    ///
    /// The errors of [`send_datagram`](Self::send_datagram), with `InvalidInput` for a socket from
    /// [`open_udp`](Self::open_udp), which sends to its peer alone, and for a `to` of the other address family than
    /// the socket's.
    pub fn send_datagram_to(&mut self, sock: SockId, to: SocketAddr, datagram: Vec<u8>) -> io::Result<()> {
        self.queue_datagram(sock, Some(to), datagram)
    }

    /// Queue `datagram` for `to`, or for the peer where `to` is `None`, and start sending unless a send is in flight.
    fn queue_datagram(&mut self, sock: SockId, to: Option<SocketAddr>, mut datagram: Vec<u8>) -> io::Result<()> {
        let backlog = self.cfg.max_send_backlog;
        let Some(s) = self.udp.live(sock) else {
            let err = io::Error::new(io::ErrorKind::NotConnected, "not a live datagram socket");
            return Err(self.refuse_datagram(datagram, err));
        };
        let to = match s.destination(to, datagram.len(), backlog) {
            Ok(to) => to,
            Err(err) => return Err(self.refuse_datagram(datagram, err)),
        };
        s.queued_bytes += queue_cost(datagram.len());
        s.queue.push_back(Outgoing {
            to,
            data: std::mem::take(&mut datagram),
        });
        if s.sending {
            return Ok(());
        }
        let (slot, _) = sock.parts();
        let Err(err) = self.send_next_datagram(slot) else {
            return Ok(());
        };
        // A datagram whose send cannot start comes back off the queue, so an error means that it was not queued.
        if let Some(s) = self.udp.live(sock)
            && let Some(back) = s.queue.pop_back()
        {
            s.queued_bytes -= queue_cost(back.data.len());
            datagram = back.data;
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
            s.queued_bytes -= queue_cost(dropped.data.len());
            if scrub {
                crate::scrub::scrub_vec(&mut dropped.data);
            }
        }
        let (fd, ops) = (s.fd.as_raw_fd(), s.ops);
        // The socket's events go with it, since nothing of a socket reaches the caller after its close.
        self.events.retain_mut(|event| match event {
            Event::Datagram { sock: of, data, .. } if *of == sock => {
                if scrub {
                    crate::scrub::scrub_vec(data);
                }
                false
            }
            Event::DatagramFailed { sock: of, .. } if *of == sock => false,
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

    /// Arm the receive of the socket in `slot`: a plain `RECV` on a connected socket, and a `RECVMSG` that names the
    /// sender on a bound one.
    fn arm_dgram_recv(&mut self, slot: u32) -> errno::Result<()> {
        let entry = &mut self.udp.slots[slot as usize];
        let gen32 = entry.generation as u32;
        let Some(s) = entry.sock.as_mut() else {
            return Ok(());
        };
        let fd = s.fd.as_raw_fd();
        let (opcode, addr, len) = match &mut s.kind {
            Kind::Connected(_) => (IORING_OP_RECV, s.recv.as_mut_ptr() as u64, s.recv.len() as u32),
            Kind::Bound(bound) => (IORING_OP_RECVMSG, bound.arm_recv(&mut s.recv), 0),
        };
        self.core.stage(pack(Op::DgramRecv, slot, gen32), move |sqe| {
            sqe.opcode = opcode;
            sqe.fd = fd;
            sqe.addr = addr;
            sqe.len = len;
            // The completion then gives a datagram's whole length, so a datagram that did not fit is seen.
            sqe.op_flags = libc::MSG_TRUNC as u32;
        })?;
        s.ops += 1;
        Ok(())
    }

    /// Send the front datagram of the socket in `slot`, to its destination on a bound socket.
    fn send_next_datagram(&mut self, slot: u32) -> errno::Result<()> {
        let entry = &mut self.udp.slots[slot as usize];
        let gen32 = entry.generation as u32;
        let Some(s) = entry.sock.as_mut() else {
            return Ok(());
        };
        let Some(front) = s.queue.front() else {
            return Ok(());
        };
        let (fd, addr, len, to) = (
            s.fd.as_raw_fd(),
            front.data.as_ptr() as u64,
            front.data.len() as u32,
            front.to,
        );
        // A connected socket names no destination, since the kernel sends to its peer.
        let (dest, dest_len) = match &mut s.kind {
            Kind::Connected(_) => (0, 0),
            Kind::Bound(bound) => bound.arm_send(to),
        };
        self.core.stage(pack(Op::DgramSend, slot, gen32), move |sqe| {
            sqe.opcode = IORING_OP_SEND;
            sqe.fd = fd;
            sqe.addr = addr;
            sqe.len = len;
            sqe.op_flags = libc::MSG_NOSIGNAL as u32;
            // A destination makes the send a `sendto`, as `IORING_OP_SEND` lays out.
            sqe.off_addr2 = dest;
            sqe.file_index = dest_len;
        })?;
        s.sending = true;
        s.ops += 1;
        Ok(())
    }

    /// A receive completed: deliver its datagram and sender, or its error, and receive again.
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
        let received = match usize::try_from(res) {
            Err(_) => Err(Errno::from_raw(-res)),
            Ok(len) if len > s.recv.len() => Err(Errno::EMSGSIZE),
            Ok(len) => s
                .sender()
                .map(|from| (from, s.recv[..len].to_vec()))
                .ok_or(Errno::EAFNOSUPPORT),
        };
        if scrub {
            // What the kernel wrote, which is the whole buffer for a datagram that did not fit.
            let filled = usize::try_from(res).map_or(0, |len| len.min(s.recv.len()));
            // SAFETY: `filled` is within the receive buffer.
            unsafe { crate::scrub::scrub(s.recv.as_mut_ptr(), filled) };
        }
        let sock = SockId::new(slot, generation);
        self.events.push_back(match received {
            Ok((from, data)) => Event::Datagram { sock, from, data },
            Err(err) => Event::DatagramFailed { sock, to: None, err },
        });
        self.arm_dgram_recv(slot)
    }

    /// A send completed: report a failure with the datagram's destination, and send the next datagram.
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
            s.queued_bytes -= queue_cost(sent.data.len());
            // A datagram goes whole or not at all, so a short count is a failure too.
            let err = match usize::try_from(res) {
                Ok(len) if len == sent.data.len() => None,
                Ok(_) => Some(Errno::EIO),
                Err(_) => Some(Errno::from_raw(-res)),
            };
            failed = err.map(|err| (Some(sent.to), err));
            if scrub {
                crate::scrub::scrub_vec(&mut sent.data);
            }
        }
        if s.closing {
            self.udp.free_if_done(slot, scrub);
            return Ok(());
        }
        if let Some((to, err)) = failed {
            let sock = SockId::new(slot, generation);
            self.events.push_back(Event::DatagramFailed { sock, to, err });
        }
        self.send_next_datagram(slot)
    }
}
