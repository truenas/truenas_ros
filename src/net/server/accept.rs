//! The accept arc: multishot-accept completions, per-connection peer-identity fetches (`SO_PEERNAME`, `SO_PEERCRED`
//! and `SO_PEERPIDFD`), the accept handler, connection installation - and the kTLS variant that furnishes a real fd and
//! parks the slot across the consumer's handshake.

use super::Server;
use crate::errno::{self, Errno};
use crate::net::core::conn::{Connection, Op, pack};
use crate::net::core::handles::{AcceptDeferral, HandshakeOutcome, stat};
use crate::net::core::pidfd::{PIDFD_FETCHES, read_process};
use crate::net::core::probe::fill_getsockopt_cmd;
use crate::net::core::protocol::{ClientAddr, Framing, PeerCred, ServerAddr};
use crate::net::core::sock;
use crate::net::core::table::PendingPeer;
use crate::net::server::protocol::{Incoming, Request, Response};
use crate::sync::Arc;
use crate::uring::sys::*;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::Ordering;

// The admission path runs the accept handler and, once a connection is installed, enters the pump - so this block
// carries the full handler bounds.
impl<U, AcceptFn, HeaderFn, BodyFn> Server<U, AcceptFn, HeaderFn, BodyFn>
where
    AcceptFn: FnMut(Incoming<'_>) -> Option<U>,
    HeaderFn: FnMut(&[u8], &mut U) -> Framing,
    BodyFn: FnMut(Request<'_, U>) -> Response,
{
    pub(super) fn on_accept(&mut self, lidx: u32, cqe: &IoUringCqe) -> errno::Result<()> {
        if cqe.res >= 0 {
            self.accept_connection(cqe.res as u32, lidx, true)?;
        }
        // Any error CQE clears F_MORE, terminating this listener's multishot accept (verified in the kernel); a
        // successful accept keeps F_MORE.
        if cqe.flags & IORING_CQE_F_MORE != 0 {
            return Ok(());
        }
        if cqe.res >= 0 || self.core.stopping() || self.core.draining {
            // A multishot that ended without an error (rare) still needs a re-arm; shutdown paths leave it down.
            if cqe.res >= 0 && !self.core.stopping() && !self.core.draining {
                self.arm_accept(lidx)?;
            }
            return Ok(());
        }
        let e = Errno::from_raw(-cqe.res);
        if e == Errno::ENFILE {
            // A full fixed-file table reports ENFILE, and so does a system-wide file-table exhaustion. Park only when
            // the pool really is full, where the next close re-arms the accept, since with free slots no slot-free
            // event is coming and a park would idle the listener for good.
            if self.core.table.has_free_slot() {
                stat!(self.core, accept_retries);
                self.submit_accept_retry(lidx)?;
            } else {
                stat!(self.core, shed);
                if let Some(l) = self.listeners.get_mut(lidx as usize) {
                    l.awaiting_slot = true;
                }
            }
        } else if accept_error_is_fatal(e) {
            // A broken listener/setup (EBADF/EINVAL/...): retrying can't help.
            return Err(e);
        } else {
            // Transient, never fatal. Re-arm after a backoff so a sustained shortage cannot spin the loop, with no
            // accepted connection to shed.
            stat!(self.core, accept_retries);
            self.submit_accept_retry(lidx)?;
        }
        Ok(())
    }

    /// A hand-off completed. Sent, the other ring holds the file and this slot's copy closes. Refused (that ring's
    /// table full, the ring gone), this ring keeps the connection and serves it. A send whose file arrived but whose
    /// completion could not be posted answers `-EOVERFLOW` (`io_msg_install_complete`), and keeping it here is still
    /// right: that ring never learns of its copy, which holds the socket open until that ring's table is freed.
    pub(super) fn on_handoff(&mut self, slot: u32, lidx: u32, res: i32) -> errno::Result<()> {
        if res >= 0 {
            stat!(self.core, handed_off);
            return self.core.submit_teardown(slot, 0, false);
        }
        self.accept_connection(slot, lidx, false)
    }

    /// Another ring of the spread sent a connection, now in `res`'s slot of this ring's table. It is taken as an accept
    /// that stays.
    pub(super) fn on_handed(&mut self, lidx: u32, res: i32) -> errno::Result<()> {
        match u32::try_from(res) {
            Ok(slot) => self.accept_connection(slot, lidx, false),
            Err(_) => Ok(()),
        }
    }

    fn accept_connection(&mut self, slot: u32, lidx: u32, may_move: bool) -> errno::Result<()> {
        if slot as usize >= self.core.table.len() || lidx as usize >= self.listeners.len() {
            stat!(self.core, shed);
            return self.core.submit_teardown(slot, 0, true); // out of range
        }
        if self.core.draining {
            stat!(self.core, shed);
            return self.core.submit_teardown(slot, 0, true); // shed on drain
        }
        // A unix listener's path is this server's alone, so only a TCP connection may go to another ring of a spread.
        if may_move
            && matches!(
                self.listeners[lidx as usize].addr,
                ServerAddr::Tcp(_) | ServerAddr::Tcp6(_)
            )
            && let Some(ring) = self.core.spread.as_ref().and_then(|j| j.target())
        {
            return self.submit_handoff(slot, lidx, ring);
        }
        if let Some(joined) = self.core.spread.as_mut() {
            joined.took();
        }
        // A kTLS listener furnishes a real fd for the consumer's handshake (the peer address is derived from that fd,
        // so no peername fetch).
        if self.listeners[lidx as usize].tls {
            return self.submit_fd_install(slot, lidx);
        }
        // The accept handler runs from the peer fetch's completion.
        match self.listeners[lidx as usize].addr {
            ServerAddr::Tcp(_) | ServerAddr::Tcp6(_) => self.submit_peername(slot, lidx),
            ServerAddr::Unix(_) if self.cfg.unix_peercred => self.submit_cred(slot, lidx),
            ServerAddr::Unix(_) if !self.cfg.unix_peerpidfd.is_empty() => self.queue_pidfd(slot, lidx, None),
            // Unix stream peers are unnamed: nothing to fetch.
            ServerAddr::Unix(_) => self.finish_accept(slot, ClientAddr::UNIX, lidx),
        }
    }

    /// Materialize a real fd from the pool descriptor for a kTLS connection, so the consumer's handshake worker can
    /// drive TLS on a normal socket. The slot holds `TlsInstalling` (carrying the listener index) while the install op
    /// is in flight, then parks as `TlsParked` across the handshake; `on_fd_install` furnishes the fd.
    fn submit_fd_install(&mut self, slot: u32, lidx: u32) -> errno::Result<()> {
        let generation = self.core.table.generation_low(slot);
        // A shutdown mid-install cancels the op; `on_fd_install` gets `-ECANCELED` and sheds (the teardown clears the
        // slot state).
        self.core.table.begin_tls_install(slot, lidx);
        self.core.stage(pack(Op::FdInstall, slot, generation), move |sqe| {
            sqe.opcode = IORING_OP_FIXED_FD_INSTALL;
            sqe.fd = slot as i32;
            sqe.flags = IOSQE_FIXED_FILE;
            // Default install flags: `install_fd_flags` overlays `op_flags` (left 0 here) -> `O_CLOEXEC` on the
            // furnished fd.
        })
    }

    /// A furnished-fd install completed: hand the real fd + an `AcceptDeferral` to the consumer's TLS handshake
    /// handler. The slot stays parked (`TlsParked`: no `Connection`, no in-flight op) until the worker calls back
    /// through the deferral, drained in `on_wake`.
    pub(super) fn on_fd_install(&mut self, slot: u32, generation: u32, res: i32) -> errno::Result<()> {
        // Generation before take (see `on_peer_fetch`): don't clear a recycled slot's fresh state on a stale
        // completion. Kernel completion -> low 32.
        if self.core.table.generation_low(slot) != generation {
            return Ok(()); // slot recycled under us
        }
        let Some(lidx) = self.core.table.take_tls_installing(slot) else {
            return Ok(()); // stale (state already cleared at teardown)
        };
        if res < 0 {
            // Install failed (or was cancelled at shutdown): nothing was furnished; shed the parked slot.
            stat!(self.core, shed);
            return self.core.submit_teardown(slot, generation, true);
        }
        let fd = res; // a real, O_CLOEXEC process fd aliasing the pool socket
        if self.core.draining {
            // SAFETY: `fd` is the freshly installed fd; close it before shedding.
            unsafe { libc::close(fd) };
            stat!(self.core, shed);
            return self.core.submit_teardown(slot, generation, true);
        }
        // Derive the peer from the real fd, a cheap in-kernel read. Fail closed, as `on_peer_fetch` does, rather than
        // hand the handshake handler a wrong identity. Then park the slot, with no `Connection` and no op in flight,
        // until the worker signals.
        let Some(peer) = sock::peer_from_fd(fd) else {
            // SAFETY: close the freshly furnished fd we will not deliver.
            unsafe { libc::close(fd) };
            stat!(self.core, shed);
            return self.core.submit_teardown(slot, generation, true);
        };
        self.core.table.park_tls(slot, Box::new(peer.clone()));
        // Bound the park: if the consumer's handshake worker never calls back in time, shed the slot (SECURITY: else a
        // stalled TLS handshake pins a pool slot indefinitely). No-op unless `tls_handshake_timeout` is set.
        if let Err(e) = self.arm_handshake_timeout(slot, generation) {
            // SAFETY: `fd` is the freshly furnished fd, owned by nothing else.
            unsafe { libc::close(fd) };
            stat!(self.core, shed);
            let _ = self.core.submit_teardown(slot, generation, true);
            return Err(e);
        }
        // The deferral's own alias of the socket, for ready()'s key readback. Fail closed like the peer fetch above: a
        // connection whose keys can never be confirmed must not be servable.
        // SAFETY: `fd` is the freshly installed fd, live for this call.
        let sock = match crate::fd::dup_cloexec(unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }) {
            Ok(s) => s,
            Err(_) => {
                // SAFETY: close the freshly furnished fd we will not deliver.
                unsafe { libc::close(fd) };
                stat!(self.core, shed);
                // The slot is parked and its handshake timeout armed here. Taking the park makes a later expiry inert
                // (`on_handshake_timeout` finds nothing parked), where it would otherwise issue a second teardown after
                // the index-freeing CLOSE. The cancel is a courtesy and must not replace the teardown.
                let _ = self.core.table.take_tls_parked(slot);
                let _ = self.cancel_handshake_timeout(slot, generation);
                return self.core.submit_teardown(slot, generation, true);
            }
        };
        let deferral = AcceptDeferral {
            slot,
            // Channel handle: carry the full u64 generation (retained across the consumer's handshake, so it must not
            // alias a future incarnation).
            generation: self.core.table.generation(slot),
            tx: self.mailbox.handshake_tx.clone(),
            shared: Arc::clone(&self.core.engine.shared),
            done: false,
            sock,
        };
        match self.handlers.tls_handshake.as_mut() {
            // Disjoint fields: the handler runs while `self.listeners` is borrowed for the Incoming. The accept handler
            // never runs for kTLS connections (ready(state) IS the admission), so this Incoming is their
            // per-listener-policy hook.
            Some(h) => h(
                fd,
                Incoming {
                    peer: &peer,
                    listener_addr: &self.listeners[lidx as usize].addr,
                },
                deferral,
            ),
            None => {
                // Guarded at serve_forever, so unreachable in practice.
                drop(deferral); // -> reject via Drop, drained next wake
                // SAFETY: close the furnished fd we won't use.
                unsafe { libc::close(fd) };
            }
        }
        Ok(())
    }

    /// Drain kTLS handshake outcomes posted by consumer workers: install the connection (kTLS transport) on success,
    /// shed on failure or during shutdown. A stale outcome (slot recycled or no longer parked) is dropped, exactly like
    /// a stale deferred reply.
    pub(super) fn drain_handshake_outcomes(&mut self) -> errno::Result<()> {
        while let Ok(outcome) = self.mailbox.handshake_rx.try_recv() {
            let HandshakeOutcome {
                slot,
                generation,
                result,
            } = outcome;
            if self.core.table.generation(slot) != generation {
                continue; // slot recycled; outcome moot
            }
            let Some(peer) = self.core.table.take_tls_parked(slot) else {
                continue; // not parked (already resolved); outcome moot
            };
            // Resolved in time - cancel the handshake timeout so it doesn't fire later and find the slot no longer
            // parked. No-op unless armed. The cancel targets a kernel op's user_data -> low 32 bits.
            self.cancel_handshake_timeout(slot, generation as u32)?;
            match result {
                Ok(u) if !self.core.draining => {
                    self.install_conn(slot, *peer, u, true)?;
                }
                // Rejected, or ready but shutting down: shed the parked slot.
                _ => {
                    stat!(self.core, shed);
                    self.core.submit_teardown(slot, generation as u32, true)?;
                }
            }
        }
        Ok(())
    }

    /// Arm the standalone `TIMEOUT` bounding a parked kTLS handshake, keyed to `(slot, generation)`. On expiry
    /// `on_handshake_timeout` sheds the slot if it is still parked; a handshake that resolves first cancels it
    /// (`cancel_handshake_timeout`). No-op unless `tls_handshake_timeout` is set.
    fn arm_handshake_timeout(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        if self.core.cfg.tls_handshake_timeout.is_none() {
            return Ok(());
        }
        let ts = std::ptr::addr_of!(self.core.pads.tls_handshake) as u64;
        self.core
            .stage(pack(Op::HandshakeTimeout, slot, generation), move |sqe| {
                sqe.opcode = IORING_OP_TIMEOUT;
                sqe.addr = ts;
                sqe.len = 1; // exactly one timespec, per the kernel
            })
    }

    /// Cancel a parked slot's handshake timeout once the handshake resolves.
    fn cancel_handshake_timeout(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        if self.core.cfg.tls_handshake_timeout.is_none() {
            return Ok(());
        }
        let target = pack(Op::HandshakeTimeout, slot, generation);
        self.core.stage(pack(Op::Cancel, 0, 0), move |sqe| {
            sqe.opcode = IORING_OP_ASYNC_CANCEL;
            sqe.fd = -1;
            sqe.addr = target;
        })
    }

    /// A parked kTLS slot's handshake timeout fired or was cancelled. A slot still parked at this generation missed its
    /// deadline and is shed, and a late `ready()` or `reject()` then finds a new generation and is dropped.
    pub(super) fn on_handshake_timeout(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        if self.core.table.generation_low(slot) != generation {
            return Ok(()); // slot recycled
        }
        if self.core.table.take_tls_parked(slot).is_none() {
            return Ok(()); // resolved (no longer parked)
        }
        stat!(self.core, shed);
        self.core.submit_teardown(slot, generation, true)
    }

    /// Run the accept handler and install the connection (the tail of accept, after any peer-identity fetch).
    fn finish_accept(&mut self, slot: u32, peer: ClientAddr, lidx: u32) -> errno::Result<()> {
        let state = match (self.handlers.accept)(Incoming {
            peer: &peer,
            listener_addr: &self.listeners[lidx as usize].addr,
        }) {
            Some(u) => u,
            None => {
                stat!(self.core, rejected);
                return self.core.submit_teardown(slot, 0, true); // rejected
            }
        };
        self.install_conn(slot, peer, state, false)
    }

    /// Install a `Connection` into `slot` and start serving it. `ktls` selects the receive transport (a kTLS connection
    /// was already handshaken by the consumer's worker, so there is no accept handler to run here).
    fn install_conn(&mut self, slot: u32, peer: ClientAddr, state: U, ktls: bool) -> errno::Result<()> {
        let generation = self.core.table.generation_low(slot);
        let mut conn = Connection::new(peer, state, self.core.cfg.max_send_coalesce);
        if ktls {
            conn.install_ktls();
        }
        // Draw recv buffers from the ring, if this server registered one. Set per connection rather than read from
        // config on every arm, so a connection that had to fall back to owning its buffer stays fallen back.
        if self.core.recv_bufs.is_some() {
            conn.set_recv_pooled();
        }
        conn.body_pool.clone_from(&self.core.body_pool);
        self.core.table.install(slot, conn);
        stat!(self.core, accepted);
        self.core
            .stats
            .active
            .store(u64::from(self.core.table.active()), Ordering::Relaxed);
        self.pump(slot, generation)
    }

    /// Fetch `SO_PEERCRED` for a just-accepted unix connection via a socket `URING_CMD` (kernel support verified up
    /// front by the startup probe). The landing pad parks in the slot (stable Box) until the completion.
    fn submit_cred(&mut self, slot: u32, lidx: u32) -> errno::Result<()> {
        let generation = self.core.table.generation_low(slot);
        // SAFETY: ucred is plain data; zeroed is a valid initial value.
        let pad: Box<libc::ucred> = Box::new(unsafe { std::mem::zeroed() });
        let optval = std::ptr::addr_of!(*pad) as u64;
        self.core
            .table
            .begin_peer_fetch(slot, PendingPeer::Cred { listener: lidx, pad });
        self.core.stage(pack(Op::Cred, slot, generation), move |sqe| {
            fill_getsockopt_cmd(sqe, libc::SO_PEERCRED, optval, size_of::<libc::ucred>() as u32);
            sqe.fd = slot as i32;
            sqe.flags = IOSQE_FIXED_FILE;
        })
    }

    /// Begin the `SO_PEERPIDFD` fetch of a just-accepted unix connection, or queue it where as many are in flight as
    /// may be. `cred` is what the `SO_PEERCRED` fetch before it read.
    fn queue_pidfd(&mut self, slot: u32, lidx: u32, cred: Option<PeerCred>) -> errno::Result<()> {
        let waiting = PendingPeer::Pidfd {
            listener: lidx,
            cred,
            pad: None,
        };
        self.core.table.begin_peer_fetch(slot, waiting);
        if self.pidfd_fetches < PIDFD_FETCHES {
            return self.submit_pidfd(slot);
        }
        self.pidfd_waiting.push_back(slot);
        Ok(())
    }

    /// Fetch `SO_PEERPIDFD` for the unix connection whose fetch waits in `slot`, via a socket `URING_CMD` (kernel
    /// support verified up front by the startup probe).
    fn submit_pidfd(&mut self, slot: u32) -> errno::Result<()> {
        let Some(optval) = self.core.table.arm_pidfd_fetch(slot) else {
            return Ok(()); // nothing waits here
        };
        let generation = self.core.table.generation_low(slot);
        self.core.stage(pack(Op::PeerPidfd, slot, generation), move |sqe| {
            fill_getsockopt_cmd(sqe, libc::SO_PEERPIDFD, optval, size_of::<libc::c_int>() as u32);
            sqe.fd = slot as i32;
            sqe.flags = IOSQE_FIXED_FILE;
        })?;
        self.pidfd_fetches += 1;
        Ok(())
    }

    /// A `SO_PEERPIDFD` fetch completed, and its place goes to the fetch that has waited longest. A fetch waits only
    /// while as many are in flight as may be, so one that waits always has a completion to come, during a drain too.
    pub(super) fn on_peer_pidfd(&mut self, slot: u32, generation: u32, res: i32) -> errno::Result<()> {
        self.pidfd_fetches -= 1;
        self.on_peer_fetch(slot, generation, res)?;
        while self.pidfd_fetches < PIDFD_FETCHES
            && let Some(next) = self.pidfd_waiting.pop_front()
        {
            self.submit_pidfd(next)?;
        }
        Ok(())
    }

    /// Fetch `SO_PEERNAME` for a just-accepted TCP connection via a socket `URING_CMD` (kernel support verified up
    /// front by the startup probe): a per-connection peer address, immune to the buffer-sharing race a multishot
    /// accept's addr argument would have.
    fn submit_peername(&mut self, slot: u32, lidx: u32) -> errno::Result<()> {
        let generation = self.core.table.generation_low(slot);
        // The kernel's SO_PEERNAME rejects an optlen LARGER than the actual address (`if (lv < len) -EINVAL`), so
        // request exactly the listener family's sockaddr size. The landing pad is storage-sized regardless, and
        // `parse_peer` reads the family from it.
        let optlen = match self.listeners[lidx as usize].addr {
            ServerAddr::Tcp6(_) => size_of::<libc::sockaddr_in6>(),
            _ => size_of::<libc::sockaddr_in>(),
        } as u32;
        // SAFETY: sockaddr_storage is plain data; zeroed is valid.
        let pad: Box<libc::sockaddr_storage> = Box::new(unsafe { std::mem::zeroed() });
        let optval = std::ptr::addr_of!(*pad) as u64;
        self.core
            .table
            .begin_peer_fetch(slot, PendingPeer::Name { listener: lidx, pad });
        self.core.stage(pack(Op::Peername, slot, generation), move |sqe| {
            fill_getsockopt_cmd(sqe, libc::SO_PEERNAME, optval, optlen);
            sqe.fd = slot as i32;
            sqe.flags = IOSQE_FIXED_FILE;
        })
    }

    /// A peer-identity fetch (`SO_PEERCRED`, `SO_PEERPIDFD` or `SO_PEERNAME`) completed. Shed the connection on a
    /// failed fetch, or run the accept handler with the peer identity. The stored [`PendingPeer`] variant says which
    /// fetch this was.
    pub(super) fn on_peer_fetch(&mut self, slot: u32, generation: u32, res: i32) -> errno::Result<()> {
        // Check the generation BEFORE taking the state: a stale completion for a recycled slot must not clear the new
        // incarnation's pending fetch (matches `drain_handshake_outcomes`). Kernel completion -> compare only the low
        // 32 bits the op's user_data carried.
        if self.core.table.generation_low(slot) != generation {
            return Ok(()); // slot recycled under us
        }
        let Some(pending) = self.core.table.take_peer_fetch(slot) else {
            return Ok(()); // stale (reaped at teardown)
        };
        if self.core.draining {
            stat!(self.core, shed);
            return self.core.submit_teardown(slot, 0, true);
        }
        let (listener, peer) = match pending {
            PendingPeer::Cred { listener, pad } => {
                if res != size_of::<libc::ucred>() as i32 {
                    // Fetch failed: fail closed - never deliver a credential-less connection when peercred was asked
                    // for. (Kernel support itself was verified by the startup probe.)
                    stat!(self.core, shed);
                    return self.core.submit_teardown(slot, 0, true);
                }
                let cred = PeerCred {
                    pid: pad.pid,
                    uid: pad.uid,
                    gid: pad.gid,
                };
                if !self.cfg.unix_peerpidfd.is_empty() {
                    return self.queue_pidfd(slot, listener, Some(cred));
                }
                let peer = ClientAddr::Unix {
                    cred: Some(cred),
                    process: None,
                };
                (listener, peer)
            }
            PendingPeer::Pidfd { listener, cred, pad } => {
                // Fail closed, as the credential fetch does. The pidfd is read and closed here, before the accept
                // handler runs.
                let pidfd = pad.and_then(|mut pad| pad.take());
                let Some(pidfd) = pidfd.filter(|_| res == size_of::<libc::c_int>() as i32) else {
                    stat!(self.core, shed);
                    return self.core.submit_teardown(slot, 0, true);
                };
                let process = read_process(pidfd.as_fd(), self.cfg.unix_peerpidfd, &self.own_ns);
                let peer = ClientAddr::Unix {
                    cred,
                    process: Some(Box::new(process)),
                };
                (listener, peer)
            }
            PendingPeer::Name { listener, pad } => {
                // res = the address length written, or -errno (e.g. the peer already reset - `ENOTCONN`). Require
                // EXACTLY the requested family size (16/28): a short or rewritten result - as a cgroup getsockopt BPF
                // program can produce - is not a trustworthy address, so fail closed. `parse_peer` then re-checks the
                // family, so a correct-length-but-rewritten pad also sheds rather than reading as a local `Unix` peer.
                let want = match self.listeners[listener as usize].addr {
                    ServerAddr::Tcp6(_) => size_of::<libc::sockaddr_in6>(),
                    _ => size_of::<libc::sockaddr_in>(),
                };
                let peer = (res >= 0 && res as usize == want)
                    .then(|| sock::parse_peer(&pad, &self.listeners[listener as usize].addr))
                    .flatten();
                let Some(peer) = peer else {
                    stat!(self.core, shed);
                    return self.core.submit_teardown(slot, 0, true);
                };
                (listener, peer)
            }
        };
        self.finish_accept(slot, peer, listener)
    }
}

// Arming the listener (and its retry backoff) runs no handler code -- bounds-free, so the teardown path can re-arm a
// parked accept.
impl<U, AcceptFn, HeaderFn, BodyFn> Server<U, AcceptFn, HeaderFn, BodyFn> {
    /// Arm the periodic maintenance `TIMEOUT`; its completion rebalances the buffer pools and re-arms itself until
    /// shutdown.
    pub(super) fn submit_maintain(&mut self) -> errno::Result<()> {
        let ts = std::ptr::addr_of!(self.core.pads.maintain) as u64;
        self.core.stage(pack(Op::Maintain, 0, 0), move |sqe| {
            sqe.opcode = IORING_OP_TIMEOUT;
            sqe.addr = ts;
            sqe.len = 1; // exactly one timespec, per the kernel
        })
    }

    /// Arm a short backoff `TIMEOUT`; its completion re-arms `lidx`'s accept.
    fn submit_accept_retry(&mut self, lidx: u32) -> errno::Result<()> {
        let ts = std::ptr::addr_of!(self.core.pads.accept_retry) as u64;
        self.core.stage(pack(Op::AcceptRetry, lidx, 0), move |sqe| {
            sqe.opcode = IORING_OP_TIMEOUT;
            sqe.addr = ts;
            sqe.len = 1; // exactly one timespec, per the kernel
        })
    }

    /// Send the connection in `slot` to the ring of the spread whose descriptor is `ring`. The kernel installs it in a
    /// free slot there and posts that ring an [`Op::Handed`] naming the slot.
    fn submit_handoff(&mut self, slot: u32, lidx: u32, ring: std::os::fd::RawFd) -> errno::Result<()> {
        self.core.stage(pack(Op::Handoff, slot, lidx), move |sqe| {
            sqe.opcode = IORING_OP_MSG_RING;
            sqe.fd = ring;
            sqe.addr = IORING_MSG_SEND_FD;
            sqe.addr3 = u64::from(slot);
            sqe.file_index = IORING_FILE_INDEX_ALLOC;
            sqe.off_addr2 = pack(Op::Handed, lidx, 0);
        })
    }

    pub(super) fn arm_accept(&mut self, lidx: u32) -> errno::Result<()> {
        let fd = self.listeners[lidx as usize].fd.as_raw_fd();
        // No peer-address buffer: a multishot accept writes each connection's address into the SAME buffer, so a burst
        // misattributes peers. Peer identity is instead fetched per connection after the accept
        // (`submit_peername`/`submit_cred`), race-free.
        self.core.stage(pack(Op::Accept, lidx, 0), move |sqe| {
            sqe.opcode = IORING_OP_ACCEPT;
            sqe.fd = fd;
            sqe.ioprio = IORING_ACCEPT_MULTISHOT;
            // SOCK_CLOEXEC is rejected for direct (pool) descriptors.
            sqe.op_flags = libc::SOCK_NONBLOCK as u32;
            sqe.file_index = IORING_FILE_INDEX_ALLOC;
        })?;
        self.listeners[lidx as usize].awaiting_slot = false;
        Ok(())
    }
}

/// Whether an accept error means the listener or its SQE is broken, so every re-arm would fail the same way, rather
/// than a transient shortage to back off from. The fatal ones are these.
/// * `EBADF`, the listener descriptor is not a valid open fd.
/// * `EINVAL`, the socket is not listening or the accept arguments are malformed. A graceful drain produces this
///   routinely, and only `on_accept`'s early return for a draining server keeps it from ending the server (see
///   `begin_drain`).
/// * `EFAULT`, an address argument outside our address space, a bug in how the SQE was built.
/// * `ENOTSOCK`, the descriptor is not a socket.
///
/// Everything else, resource pressure, per-connection races and `EINTR`, can succeed on a later accept, so it backs off
/// rather than propagate, and a resource storm cannot kill the server.
fn accept_error_is_fatal(e: Errno) -> bool {
    matches!(e, Errno::EBADF | Errno::EINVAL | Errno::EFAULT | Errno::ENOTSOCK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_errno_classification() {
        // Genuinely unrecoverable listener/setup errors are fatal.
        for e in [Errno::EBADF, Errno::EINVAL, Errno::EFAULT, Errno::ENOTSOCK] {
            assert!(accept_error_is_fatal(e), "{e:?} should be fatal");
        }
        // Transient resource-pressure errors must NOT be fatal (they back off and retry rather than killing the
        // server).
        for e in [
            Errno::ENOMEM,
            Errno::ENOBUFS,
            Errno::ECONNABORTED,
            Errno::EMFILE,
            Errno::EINTR,
            Errno::ECONNRESET,
            Errno::EPERM,
        ] {
            assert!(!accept_error_is_fatal(e), "{e:?} should be transient");
        }
    }
}
