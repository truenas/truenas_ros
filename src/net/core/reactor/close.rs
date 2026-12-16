//! Connection teardown: close reasons, the SHUTDOWN-then-CLOSE FIN forcing, op-count draining so the kernel never
//! touches freed buffers, and slot release. Beyond the close hook (a boxed dyn on the reactor), no user code runs
//! here - so it is fully core.

use super::Reactor;
use crate::errno::{self, Errno};
use crate::net::core::conn::{Op, pack};
use crate::net::core::protocol::CloseReason;
use crate::uring::sys::*;

/// Whether a recv or send failed with the error a cancel produces. An op waiting on the socket completes with
/// `-ECANCELED`. An op blocked on an io-wq worker completes with `-EINTR`, because the cancel signals the worker
/// (`__io_wq_worker_cancel`, `io_uring/io-wq.c`) and the interrupted call's `-ERESTARTSYS` is reported as `-EINTR`
/// (`io_recv`, `io_sendmsg`, `io_uring/net.c`). A forced-async socket op is also the first kind. `io_wq_submit_work`
/// polls a file that can poll. `-EINTR` is for a transport that cannot poll.
fn cancelled(e: Errno) -> bool {
    e == Errno::ECANCELED || e == Errno::EINTR
}

impl<U> Reactor<U> {
    /// Begin (idempotently) tearing a connection down: report it to the close hook, mark it closing, and submit the
    /// `CLOSE`. Any recv/send still in flight completes afterwards; the slot is freed only once all of its ops (this
    /// close included) have reaped, so the kernel never touches freed buffers.
    pub(crate) fn close_conn(&mut self, slot: u32, generation: u32, reason: CloseReason) -> errno::Result<()> {
        // The close hook must see the gauges as they are now, not as the last loop turn left them.
        #[cfg(feature = "net-server")]
        if self.on_close.is_some() {
            self.publish_buf_stats();
        }
        // The owner tag the fs ops were stamped with at delivery (the full u64 generation), read before the `conn`
        // borrow below takes the table.
        #[cfg(all(feature = "net-server", feature = "uring-fs"))]
        let gen64 = self.table.generation(slot);
        if let Some(conn) = self.table.get_conn_mut(slot) {
            if conn.closing {
                return Ok(());
            }
            conn.closing = true;
            // A handler may have left fs files open under this connection, swept after the reap loop. Only with an fs
            // pool, since nothing drains `fs_closed` otherwise.
            #[cfg(all(feature = "net-server", feature = "uring-fs"))]
            if self.has_fs_pool {
                self.fs_closed.push((slot, gen64));
            }
            // Stash the reason for the client's `Event::Closed` (emitted when the slot is reclaimed). Client-only - the
            // server reports closes through its hook below and never reads this back.
            #[cfg(feature = "net-client")]
            {
                conn.close_reason = Some(reason);
            }
            // Disjoint-field borrow: `self.on_close` vs `self.table`; within the connection, addr (immutable) vs
            // userdata (mutable).
            if let Some(hook) = self.on_close.as_mut() {
                let (addr, state) = conn.close_parts();
                hook(addr, reason, state);
            }
        }
        // Cancel the standalone retry timer. It is not counted in `ops`, so nothing else reaps it. If it stayed armed,
        // it would hold `inflight` up until it expired and delay the exit of an idle `serve_forever`. Any new timer of
        // this kind must be cancelled here too, unless the role that armed it cancels it. The client cancels the
        // handshake timeout of a connection starting TLS in `Client::drop_upgrade`, since the core cannot see the
        // start. The clocks need no cancel, because the sweep skips a closing connection.
        #[cfg(feature = "net-server")]
        self.cancel_recv_retry(slot, generation)?;
        // The peer already sent its FIN (clean EOF) or is gone (reset/error), so no SHUTDOWN is owed; every other
        // reason is a server-initiated close of a maybe-still-connected peer and must force the FIN.
        let shutdown_first = !matches!(
            reason,
            CloseReason::PeerClosed | CloseReason::RecvError(_) | CloseReason::SendError(_)
        );
        // SECURITY: the index-freeing CLOSE must be the connection's LAST ring op. A recv or send still in flight
        // pins the fixed descriptor's rsrc node, while CLOSE frees the table slot at issue and biases the allocator to
        // hand that index to the next accept. That accept would overwrite a connection still `Serving`, a
        // use-after-free of the recv buffer. So anything in flight is cancelled and the teardown waits until it reaps.
        let (recving, sending) = self
            .table
            .get_conn_mut(slot)
            .map(|c| (c.recving, c.sending))
            .unwrap_or((false, false));
        if recving || sending {
            let conn = self.table.conn_mut(slot);
            conn.teardown_deferred = true;
            conn.teardown_shutdown_first = shutdown_first;
            // One fd-keyed cancel catches an in-flight recv and send, which both ride the socket slot. The last op to
            // drain submits the deferred teardown (`op_done`).
            self.submit_cancel(slot, generation)?;
            Ok(())
        } else {
            self.submit_teardown(slot, generation, shutdown_first)
        }
    }

    /// Cancel every op in flight on a connection's fixed descriptor so a deferred teardown can run once they reap. One
    /// `ASYNC_CANCEL` keyed on the fixed fd catches them whatever the opcode. It is a control op, not counted in
    /// `conn.ops`, and its own completion is ignored.
    fn submit_cancel(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        self.stage(pack(Op::Cancel, slot, generation), move |sqe| {
            sqe.opcode = IORING_OP_ASYNC_CANCEL;
            sqe.fd = slot as i32;
            sqe.op_flags = IORING_ASYNC_CANCEL_ALL | IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_FD_FIXED;
        })
    }

    /// Submit the teardown a `close_conn` deferred, now that the recv/send it cancelled have drained (called from
    /// `op_done`). The CLOSE runs with nothing else in flight on the descriptor.
    pub(crate) fn submit_deferred_teardown(&mut self, slot: u32) -> errno::Result<()> {
        let generation = self.table.generation_low(slot);
        let shutdown_first = {
            let conn = self.table.conn_mut(slot);
            conn.teardown_deferred = false;
            conn.teardown_shutdown_first
        };
        self.submit_teardown(slot, generation, shutdown_first)
    }

    /// Map a failed recv completion to its close reason. `was_idle` is the armed op's `recv_idle`, which says whether
    /// it was parked between requests or in the middle of a message. `timed_out` says whether the sweep cancelled it
    /// because its clock ran out.
    pub(crate) fn recv_close_reason(&self, res: i32, was_idle: bool, timed_out: bool) -> CloseReason {
        if res == 0 {
            return if was_idle {
                CloseReason::PeerClosed // clean keep-alive end
            } else {
                CloseReason::TruncatedMessage
            };
        }
        if res > 0 {
            return CloseReason::TruncatedMessage; // short exact read: EOF mid-frame
        }
        let e = Errno::from_raw(-res);
        if cancelled(e) {
            if self.draining || self.stopping() {
                return CloseReason::ShuttingDown;
            }
            // SECURITY: a non-idle read cancelled by its clock means the request clock fired. This is how the slot of a
            // slow-loris peer is reclaimed (see `request_timeout`).
            if timed_out {
                return if was_idle {
                    CloseReason::IdleTimeout
                } else {
                    CloseReason::RequestTimeout
                };
            }
        }
        CloseReason::RecvError(e)
    }

    /// Map a failed send completion to its close reason. `timed_out` says whether the sweep cancelled the send because
    /// its clock ran out.
    pub(crate) fn send_close_reason(&self, res: i32, timed_out: bool) -> CloseReason {
        if res < 0 {
            let e = Errno::from_raw(-res);
            if cancelled(e) {
                if self.draining || self.stopping() {
                    return CloseReason::ShuttingDown;
                }
                if timed_out {
                    return CloseReason::SendTimeout;
                }
            }
            return CloseReason::SendError(e);
        }
        // A zero-byte send completion is not an expected success shape.
        CloseReason::SendError(Errno::EIO)
    }

    /// Tear a connection's socket down and free its slot.
    ///
    /// `shutdown_first` puts a `SHUTDOWN` before the `CLOSE`. A bare CLOSE of a direct descriptor drops only the ring's
    /// reference, and the final `fput` that sends the FIN can wait while another op pins the ring's resource node, so a
    /// still-connected peer could hang. The SHUTDOWN runs on io-wq, so it is skipped when the peer already closed or
    /// reset (`PeerClosed`, `RecvError`, `SendError`), where the plain CLOSE suffices and reclaims the slot sooner.
    pub(crate) fn submit_teardown(&mut self, slot: u32, generation: u32, shutdown_first: bool) -> errno::Result<()> {
        // Count the teardown as one op on the connection (if it has one), so the slot is freed only after it - and any
        // recv/send still in flight -- have reaped. When it is SHUTDOWN then CLOSE, one count still covers both:
        // `on_shutdown` submits the CLOSE without re-counting, and `on_closed` does the single decrement.
        if let Some(conn) = self.table.get_conn_mut(slot) {
            conn.ops += 1;
        }
        if shutdown_first {
            self.stage(pack(Op::Shutdown, slot, generation), move |sqe| {
                sqe.opcode = IORING_OP_SHUTDOWN;
                sqe.fd = slot as i32;
                sqe.flags = IOSQE_FIXED_FILE;
                sqe.len = libc::SHUT_RDWR as u32;
            })
        } else {
            self.submit_close(slot, generation)
        }
    }

    /// Stage the `CLOSE` that reclaims a direct descriptor (and, once it reaps, the slot). Does not touch `ops` - the
    /// teardown is counted in `submit_teardown`.
    fn submit_close(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        self.stage(pack(Op::Close, slot, generation), move |sqe| {
            sqe.opcode = IORING_OP_CLOSE;
            sqe.fd = 0;
            sqe.file_index = slot + 1;
        })
    }

    /// A pre-close `SHUTDOWN` completed. Its result is irrelevant - a peer that vanished mid-flight yields `-ENOTCONN`,
    /// which is fine; any owed FIN is out. Submit the CLOSE. The slot cannot recycle between the two ops (release
    /// happens only in `on_closed`), so no generation recheck.
    pub(crate) fn on_shutdown(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        self.submit_close(slot, generation)
    }

    /// The `CLOSE` that reclaims a direct descriptor completed: account it and, once the connection's last op has
    /// reaped, free the slot.
    pub(crate) fn on_closed(&mut self, slot: u32) -> errno::Result<()> {
        let free = match self.table.get_conn_mut(slot) {
            Some(conn) => {
                conn.ops -= 1;
                conn.ops == 0
            }
            None => true, // reject / out-of-range close: nothing to track
        };
        if free {
            self.reclaim_slot(slot)?;
        }
        Ok(())
    }

    /// Account one completed recv/send op. Returns `true` if the connection is still active (keep processing), `false`
    /// if it is being torn down - in which case, if this was its last op, the slot is freed here.
    #[inline]
    pub(crate) fn op_done(&mut self, slot: u32) -> errno::Result<bool> {
        let conn = self.table.conn_mut(slot);
        conn.ops -= 1;
        if !conn.closing {
            return Ok(true);
        }
        self.closing_op_done(slot)
    }

    /// Account a recv completion the role took back for itself, as a client starting TLS takes back the idle read it
    /// cancelled, with none of its bytes framed. The read is over and its clock stops. Returns `true` if the connection
    /// is still active, and `false` if it is being torn down or the completion is stale.
    #[cfg(feature = "net-client-starttls")]
    pub(crate) fn retire_recv(&mut self, slot: u32, generation: u32) -> errno::Result<bool> {
        let Some(conn) = self.table.conn_at_cqe_mut(slot, generation) else {
            return Ok(false);
        };
        conn.recving = false;
        conn.recv_timed_out = false;
        self.op_done(slot)
    }

    /// The rest of [`op_done`](Self::op_done) for a connection that is closing. Its op has already been counted off.
    #[cold]
    pub(crate) fn closing_op_done(&mut self, slot: u32) -> errno::Result<bool> {
        let (teardown_ready, empty) = {
            let conn = self.table.conn_mut(slot);
            (
                // The last recv/send cancelled by a deferred close just reaped (see `close_conn`).
                conn.teardown_deferred && !conn.recving && !conn.sending,
                conn.ops == 0,
            )
        };
        // A deferred close submits its teardown now that the ops it cancelled have drained, so CLOSE is the last op.
        // Checked before `empty`, since the drained sibling leaves `ops == 0` but the teardown re-counts the slot.
        if teardown_ready {
            self.submit_deferred_teardown(slot)?;
            return Ok(false);
        }
        if empty {
            self.reclaim_slot(slot)?;
        }
        Ok(false)
    }

    /// Free a fully-reaped slot, run the drain-quiescence check, and flag the role loop to re-arm any listener parked
    /// on a full pool (the pool now has a free slot). The re-arm itself is a role concern (it touches the listeners) -
    /// the loop drains `pool_freed` after dispatch and never while tearing down, so the flag being set during
    /// `cancel_and_reap_all` is inert.
    fn reclaim_slot(&mut self, slot: u32) -> errno::Result<()> {
        self.free_slot(slot);
        self.maybe_finish_drain();
        self.pool_freed = true;
        Ok(())
    }
}
