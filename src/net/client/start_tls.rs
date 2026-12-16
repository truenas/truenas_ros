//! TLS started on an open connection, as a protocol's StartTLS does once the server has agreed to it. The connection's
//! idle read is cancelled, a real fd is furnished for its socket, and the consumer's worker runs `SSL_connect` on it
//! with the [`ConnectDeferral`](super::ConnectDeferral) of a `tls` connect, while the connection keeps its state on
//! the loop thread.
//!
//! The `net-client-starttls` feature builds this module, and with it the hooks it needs on the client's read, send,
//! close and handshake paths, the core's `retire_recv`, and `CloseReason::TlsHandshake`.

use super::event::{ConnId, Event};
use super::{Client, TlsConnectContext};
use crate::errno::{self, Errno};
use crate::net::core::conn::{Op, pack};
use crate::net::core::protocol::{CloseReason, Framing};
use crate::uring::sys::*;
use std::io;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};

#[cfg(all(test, not(loom)))]
mod tests;

/// How far TLS begun on an open connection has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Upgrade {
    /// The idle read is being cancelled.
    Quiescing,
    /// The socket is being furnished as a real fd for the worker.
    Installing,
    /// The worker runs the handshake.
    Handshaking,
}

impl<U, F> Client<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    /// Start TLS on `conn`, as a protocol's StartTLS does once the server has agreed to it.
    ///
    /// Every reply must have arrived and nothing may be queued to send, since everything after this point is TLS. The
    /// connection's idle read is cancelled, and its socket goes to the [`set_tls_handshake`](Client::set_tls_handshake)
    /// handler with a [`ConnectDeferral`](super::ConnectDeferral), as for a `tls` connect, while the connection keeps
    /// its state. Once the worker reports, the connection serves over kernel TLS and [`Event::TlsStarted`] follows, or
    /// it closes with [`CloseReason::TlsHandshake`]. Until then sends are refused with `WouldBlock`.
    ///
    /// Without [`match_replies`](super::ClientConfig::match_replies) no request awaits a reply, so the caller must see
    /// for itself that every request has been answered. A reply that arrives after the start closes the connection.
    ///
    /// # Errors
    ///
    /// `NotConnected` for a stale or closing handle. `InvalidInput` without a handshake handler, or for a connection
    /// under kernel TLS or starting it, or one with a message under way, a request awaiting a reply, or bytes to send.
    /// `Unsupported` where the kernel cannot install kernel TLS. The error of the ring, after which the connection is
    /// not starting TLS and its sends are not refused.
    pub fn start_tls(&mut self, conn: ConnId) -> io::Result<()> {
        let (slot, generation) = conn.parts();
        if !self.core.table.slot_matches(slot, generation) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "not a live connection"));
        }
        let refuse = |what: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, what.to_owned()));
        if self.tls_connect.is_none() {
            return refuse("start_tls requires Client::set_tls_handshake");
        }
        if !self.core.engine.fixed_fd_install || !self.ktls_supported {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kTLS requires IORING_OP_FIXED_FD_INSTALL (Linux >= 6.8) and the kernel TLS ULP",
            ));
        }
        if self.upgrades.contains_key(&slot) {
            return refuse("the connection is already starting TLS");
        }
        if self.awaiting.get(&slot).is_some_and(|q| !q.is_empty()) {
            return refuse("a request still awaits its reply");
        }
        let c = self.core.table.conn(slot);
        if c.closing || c.close_on_flush.is_some() || c.peer_closed.is_some() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the connection is closing"));
        }
        if c.is_ktls() {
            return refuse("the connection is already under kernel TLS");
        }
        if c.buffered() > 0 {
            return refuse("a reply is under way");
        }
        // An empty buffer does not say that nothing is under way, since a framer may hold a message's head in its own
        // state and read the rest over an empty buffer (`Framing::MoreInMessage`).
        if c.recving && !c.recv_idle {
            return refuse("a message is under way");
        }
        if c.sending || c.has_pending_send() {
            return refuse("bytes are still to be sent");
        }
        let (recving, recv_op) = (c.recving, c.recv_op);
        let generation = generation as u32;
        if recving {
            let target = pack(recv_op, slot, generation);
            self.core.stage(pack(Op::Cancel, 0, 0), move |sqe| {
                sqe.opcode = IORING_OP_ASYNC_CANCEL;
                sqe.fd = -1;
                sqe.addr = target;
            })?;
            self.upgrades.insert(slot, Upgrade::Quiescing);
        } else {
            self.furnish_for_tls(slot, generation)?;
        }
        Ok(())
    }

    /// The idle read that a TLS start cancelled completed. With nothing read, the socket goes to the handshake worker.
    /// Bytes the server sent before TLS began, its close, or a failed read end the connection.
    pub(super) fn on_quiesced(&mut self, slot: u32, generation: u32, res: i32) -> errno::Result<()> {
        if !self.core.retire_recv(slot, generation)? {
            self.upgrades.remove(&slot);
            return Ok(());
        }
        if res == -libc::ECANCELED {
            return self.furnish_for_tls(slot, generation);
        }
        self.upgrades.remove(&slot);
        let reason = match res {
            0 => CloseReason::PeerClosed,
            r if r > 0 => CloseReason::TlsHandshake,
            r => CloseReason::RecvError(Errno::from_raw(-r)),
        };
        self.core.close_conn(slot, generation, reason)
    }

    /// Furnish a real fd for the socket of a connection starting TLS. The install counts as an op of the connection, so
    /// a close cannot free the slot while it is in flight.
    fn furnish_for_tls(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        self.submit_fd_install(slot, generation)?;
        self.core.table.conn_mut(slot).ops += 1;
        self.upgrades.insert(slot, Upgrade::Installing);
        Ok(())
    }

    /// The socket of a connection starting TLS was furnished, with `res` the real fd or `-errno`. The fd goes to the
    /// handshake handler with a [`ConnectDeferral`](super::ConnectDeferral), and the connection waits for the worker.
    /// A failed install, or a connection that closed meanwhile, ends the start.
    pub(super) fn on_tls_fd_install(&mut self, slot: u32, generation: u32, res: i32) -> errno::Result<()> {
        let live = self.core.table.generation_low(slot) == generation && self.core.op_done(slot)?;
        if !live || res < 0 {
            if res >= 0 {
                // SAFETY: the furnished fd, which no worker will take.
                unsafe { libc::close(res) };
            }
            self.upgrades.remove(&slot);
            return if live {
                self.core.close_conn(slot, generation, CloseReason::TlsHandshake)
            } else {
                Ok(())
            };
        }
        // SAFETY: `res` is the process fd that `FIXED_FD_INSTALL` just installed, which nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(res) };
        let sock = match crate::fd::dup_cloexec(fd.as_fd()) {
            Ok(sock) => sock,
            Err(_) => {
                drop(fd);
                self.upgrades.remove(&slot);
                return self.core.close_conn(slot, generation, CloseReason::TlsHandshake);
            }
        };
        if let Err(e) = self
            .arm_handshake_timeout(slot, generation)
            .and_then(|()| self.ensure_wake_armed())
        {
            drop(fd);
            self.upgrades.remove(&slot);
            let _ = self.core.close_conn(slot, generation, CloseReason::TlsHandshake);
            return Err(e);
        }
        self.parked_handshakes += 1;
        self.upgrades.insert(slot, Upgrade::Handshaking);
        let gen64 = self.core.table.generation(slot);
        let deferral = self.deferral(slot, gen64, sock);
        let conn = ConnId::new(slot, gen64);
        let server_addr = self
            .dialed
            .get(&slot)
            .expect("a serving connection keeps the address it dialed");
        match self.tls_connect.as_mut() {
            Some(hook) => hook(fd, TlsConnectContext { conn, server_addr }, deferral),
            None => {
                // Unreachable, since `start_tls` requires the hook.
                drop(deferral);
                drop(fd);
            }
        }
        Ok(())
    }

    /// Act on a worker's report on TLS started on an open connection, which serves over kernel TLS with an event to say
    /// so when the handshake is ready and closes otherwise.
    pub(super) fn finish_tls(&mut self, slot: u32, generation: u64, ready: bool) -> errno::Result<()> {
        self.upgrades.remove(&slot);
        self.parked_handshakes -= 1;
        let gen_low = generation as u32;
        self.cancel_handshake_timeout(slot, gen_low)?;
        if !ready {
            return self.core.close_conn(slot, gen_low, CloseReason::TlsHandshake);
        }
        self.core.table.conn_mut(slot).install_ktls();
        self.events.push_back(Event::TlsStarted {
            conn: ConnId::new(slot, generation),
        });
        self.pump(slot, gen_low)
    }

    /// Forget the start of TLS on a connection that closed. A handshake still running no longer counts as parked, and
    /// its outcome finds no upgrade to finish.
    pub(super) fn drop_upgrade(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        self.dialed.remove(&slot);
        if self.upgrades.remove(&slot) == Some(Upgrade::Handshaking) {
            self.parked_handshakes -= 1;
            self.cancel_handshake_timeout(slot, generation)?;
        }
        Ok(())
    }
}
