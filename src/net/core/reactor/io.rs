//! The core half of the per-connection request data plane. It holds recv and send submission, the send-kick and
//! flush-close drivers, the kTLS recv continuation, and the two pure helpers that classify recv completions. No
//! consumer code runs here, because the framer and the body handler belong to the role.

use super::Reactor;
use crate::errno;
use crate::net::core::conn::{Op, RecvOutcome, pack};
use crate::net::core::handles::stat;
use crate::net::core::protocol::{CloseReason, Framing};
use crate::uring::force_async::ForceAsync;
use crate::uring::sys::*;

/// Bytes to request per chunked (`Framing::More`) recv.
const RECV_CHUNK: usize = 4096;

/// Point a staged recv at a provided-buffer group, if one was chosen.
///
/// `buf_index` is the union field the kernel reads as `buf_group`; the SQE's address is ignored once the flag is set,
/// since the kernel supplies the buffer.
#[cfg(feature = "net-server")]
fn stamp_select(sqe: &mut IoUringSqe, select: Option<u16>) {
    if let Some(bgid) = select {
        sqe.flags |= IOSQE_BUFFER_SELECT;
        sqe.buf_index = bgid;
    }
}

/// Without the server role nothing registers a buffer ring, so `select` is always `None`.
#[cfg(not(feature = "net-server"))]
fn stamp_select(_sqe: &mut IoUringSqe, _select: Option<u16>) {}

/// How large a pooled recv buffer is: the configured working size (`ServerConfig::recv_buffer_bytes`), capped at what a
/// request may be.
///
/// The `RECV_CHUNK` term is slack, not rounding: `pump_gate` closes a connection only *above* `max_request_bytes`, so a
/// scanning (`Framing::More`) read can be armed at that offset and still ask for `RECV_CHUNK` more.
#[cfg(feature = "net-server")]
pub(crate) fn recv_pool_buf_len(buffer_bytes: usize, max_request_bytes: usize) -> usize {
    buffer_bytes.min(max_request_bytes).saturating_add(RECV_CHUNK)
}

/// The action the pump takes for one framer [`Framing`] verdict - the output of [`frame_step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameStep {
    /// Close the connection (malformed frame, or one over a size cap).
    Close(CloseReason),
    /// Read `want` more header bytes - `exact` is `MSG_WAITALL`, otherwise a chunk scan for a delimiter.
    ReadHeader {
        /// Bytes to read next.
        want: usize,
        /// `MSG_WAITALL` (exact count) vs a chunk read.
        exact: bool,
        /// The framer says a message is already under way, so this read is an active transfer even with nothing
        /// buffered ([`Framing::MoreInMessage`]).
        in_message: bool,
    },
    /// Read the message body: `want` more bytes (exact), recording the `header_len`/`body_len` split; `place` reads
    /// into an own allocation.
    ReadBody {
        /// Body bytes still to read.
        want: usize,
        /// Header length of the framed message.
        header_len: usize,
        /// Body length of the framed message.
        body_len: usize,
        /// Read the body into its own allocation (placement).
        place: bool,
    },
    /// The whole message is buffered; deliver it with this split.
    Deliver {
        /// Header length of the framed message.
        header_len: usize,
        /// Body length of the framed message.
        body_len: usize,
    },
}

/// The shared body of [`Framing::Need`] and [`Framing::NeedInMessage`]: an exact read of `n`, with `in_message` the
/// only difference between them.
///
/// `n` is framer-supplied - typically echoed straight off the wire - so the post-read total is capped exactly like a
/// `Complete` frame, and one verdict cannot size a recv allocation past `max_request_bytes`.
///
/// Which clock the read carries is the framer's to state and cannot be inferred here: a `Need` from an empty buffer is
/// the next message's first read for a length-prefix framer and a body continuation for one that consumed its head, and
/// the two want opposite timeouts.
fn need_step(n: usize, buffered: usize, max_request_bytes: usize, in_message: bool) -> FrameStep {
    if n == 0 {
        return FrameStep::Close(CloseReason::Malformed);
    }
    match buffered.checked_add(n) {
        Some(total) if total <= max_request_bytes => FrameStep::ReadHeader {
            want: n,
            exact: true,
            in_message,
        },
        _ => FrameStep::Close(CloseReason::TooLarge),
    }
}

/// Decide what the pump does with one [`Framing`] verdict, given the bytes buffered and the two size limits.
///
/// Pure, so it is fuzzed apart from the loop (`fuzz/fuzz_targets/framing_arithmetic.rs`) against this contract for
/// every input. A [`FrameStep::Deliver`] has a `header_len + body_len` that does not overflow and is `<= buffered`. A
/// placing [`FrameStep::ReadBody`] has `header_len <= buffered < header_len + body_len`. Any verdict that would breach
/// a cap or overflow becomes [`FrameStep::Close`].
pub fn frame_step(
    verdict: Framing,
    buffered: usize,
    max_request_bytes: usize,
    body_placement_threshold: Option<usize>,
) -> FrameStep {
    match verdict {
        Framing::Invalid => FrameStep::Close(CloseReason::Malformed),
        Framing::Need(n) => need_step(n, buffered, max_request_bytes, false),
        // Same read; the flag is the whole difference. See `Framing::NeedInMessage`.
        Framing::NeedInMessage(n) => need_step(n, buffered, max_request_bytes, true),
        Framing::More => FrameStep::ReadHeader {
            want: RECV_CHUNK,
            exact: false,
            in_message: false,
        },
        // Same read; the flag is the whole difference. See `Framing::MoreInMessage`.
        Framing::MoreInMessage => FrameStep::ReadHeader {
            want: RECV_CHUNK,
            exact: false,
            in_message: true,
        },
        Framing::Complete { header_len, body_len } => {
            // Both lengths are framer-supplied: a sum that overflows is over any cap, and must not wrap past the
            // TooLarge guard (a u64 length prefix of `!0` would otherwise wrap to a tiny total and deliver an
            // out-of-bounds body slice).
            let Some(total) = header_len.checked_add(body_len) else {
                return FrameStep::Close(CloseReason::TooLarge);
            };
            if total == 0 {
                return FrameStep::Close(CloseReason::Malformed);
            }
            if total > max_request_bytes {
                return FrameStep::Close(CloseReason::TooLarge);
            }
            if buffered >= total {
                FrameStep::Deliver { header_len, body_len }
            } else {
                // Large bodies are *placed*: read into storage of their own, claimed from the ring's body pool where
                // the role has one (zero-copy `Body::take`). Requires the header to be fully buffered (always true for
                // `Need` framers).
                let place = buffered >= header_len && matches!(body_placement_threshold, Some(t) if body_len >= t);
                FrameStep::ReadBody {
                    want: total - buffered,
                    header_len,
                    body_len,
                    place,
                }
            }
        }
    }
}

/// The step [`Reactor::on_recv_complete`] hands its role wrapper: all the recv bookkeeping is core, only the
/// delivery/pump tail is role-specific.
#[derive(Clone, Copy)]
pub(crate) enum RecvStep {
    /// Nothing more to do (closed, parked, tearing down, or resubmitted).
    Done,
    /// A full message body arrived: deliver it, then pump.
    Deliver,
    /// A header completed (or a failed recv re-enters): pump.
    Pump,
}

/// The step [`Reactor::on_send_complete`] hands its role wrapper.
#[derive(Clone, Copy)]
pub(crate) enum SendStep {
    /// Nothing more to do (closed, tearing down, or re-armed).
    Done,
    /// The gather fully flushed: pump for the next request.
    Pump,
}

/// The verdict [`Reactor::pump_gate`] hands the role pump: whether to consult the framer this iteration or stop (any
/// close it needed it performed itself).
#[derive(Clone, Copy)]
pub(crate) enum Gate {
    /// Run the framer and enact its step.
    Proceed,
    /// Stop pumping (busy, capped, closed, or draining).
    Stop,
}

/// The step [`Reactor::enact_frame_step`] hands the role pump: `Deliver` is the only outcome that needs role code (the
/// body handler); every other framing action is enacted in core.
#[derive(Clone, Copy)]
pub(crate) enum Enacted {
    /// The step was fully enacted in core (read armed or closed).
    Done,
    /// The whole message is buffered: the role must deliver it, then loop.
    Deliver,
}

impl<U> Reactor<U> {
    /// Queue `bytes` as the reply to a delivered request, and start sending if the send side is idle. The reply counts
    /// against the read-ahead cap until it is sent. This does what [`kick_send`](Self::kick_send) does, with a single
    /// lookup of the connection.
    #[cfg(feature = "net-server")]
    pub(crate) fn queue_reply(
        &mut self,
        slot: u32,
        generation: u32,
        bytes: impl Into<crate::net::core::protocol::SendBuf>,
    ) -> errno::Result<()> {
        let conn = self.table.conn_mut(slot);
        conn.outstanding += 1;
        conn.enqueue_reply(bytes);
        // A reply that arrives behind a streaming file body is held off the send queue (`Connection::enqueue`). So
        // check the queue itself instead of assuming the reply is on it.
        if conn.sending || conn.closing || !conn.has_pending_send() {
            return Ok(());
        }
        self.submit_send(slot, generation)
    }

    /// Return the recycled storage of a `SendBuf` that is never queued.
    #[cfg(feature = "net-server")]
    pub(crate) fn send_home_unqueued(&self, mut buf: crate::net::core::protocol::SendBuf) {
        if let Some(v) = buf.recycled_mut()
            && let Some(pool) = self.body_pool.as_ref()
        {
            pool.borrow_mut().give(std::mem::take(v));
        }
    }

    /// Start sending the queued responses if the send side is idle.
    #[inline]
    pub(crate) fn kick_send(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        let idle = {
            let conn = self.table.conn(slot);
            !conn.sending && !conn.closing && conn.has_pending_send()
        };
        if idle {
            self.submit_send(slot, generation)
        } else {
            Ok(())
        }
    }

    /// Drive a pending flush-close (`close_on_flush`): close now if the send side is already dry, otherwise (re)start
    /// sending - `on_send` submits the teardown once the queue drains. The recv side needs no cancel here: the pump
    /// gate keeps it from re-arming, `on_recv` swallows a completion still in flight, and one that never completes (a
    /// parked idle read) is reaped by `close_conn`'s own cancel at teardown.
    pub(crate) fn drive_flush_close(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        let dry = {
            let conn = self.table.conn(slot);
            // An active file tail owes bytes even when the queue reads dry (its next chunk is still being read);
            // closing here would truncate the farewell body.
            !conn.sending && !conn.has_pending_send() && !conn.tail_active()
        };
        if dry {
            let reason = self
                .table
                .conn_mut(slot)
                .close_on_flush
                .take()
                .expect("drive_flush_close without a pending flush-close");
            return self.close_conn(slot, generation, reason);
        }
        self.kick_send(slot, generation)
    }

    /// Continue a kTLS exact recv whose completion came up short. io_uring cannot `MSG_WAITALL`-accumulate a `RECVMSG`
    /// carrying a control buffer, so the remainder is read with a fresh op from the cursor already advanced
    /// ([`crate::net::core::conn::RecvOutcome::Again`]). It carries the request clock like the initial recv, so a kTLS
    /// body that stalls between record segments is still reclaimed.
    pub(crate) fn resubmit_ktls_recv(&mut self, slot: u32, generation: u32, op: Op) -> errno::Result<()> {
        if !self.stage_ktls_recv(slot, generation, op)? {
            return Ok(());
        }
        // A continuation is an active mid-message transfer regardless of how the original read was armed (close reasons
        // depend on this).
        self.table.conn_mut(slot).recv_idle = false;
        // SECURITY: carry the request clock onto the continuation too (see `request_timeout`) - else a kTLS peer could
        // send one record then stall and pin the slot past the initial recv's timeout.
        //
        // A continuation cancelled with partial progress re-arms with a fresh clock, so a trickling peer costs one
        // extra period per fired clock before a zero-progress cancel closes it.
        self.stamp_recv(slot, op, false, &mut None)
    }

    /// Arm again a kTLS recv whose completion brought a control record that was skipped. Nothing of a message arrived,
    /// so the read covers the same range, stays as idle or as active as it was, and keeps the deadline it had.
    pub(crate) fn rearm_ktls_recv(&mut self, slot: u32, generation: u32, op: Op) -> errno::Result<()> {
        self.stage_ktls_recv(slot, generation, op).map(drop)
    }

    /// Stage a kTLS `RECVMSG` over the range the connection has armed. `false` where that range has left the buffer and
    /// the connection is closed instead.
    fn stage_ktls_recv(&mut self, slot: u32, generation: u32, op: Op) -> errno::Result<bool> {
        // The re-arm has no fresh reserve, so `recv_ptr`'s SAFETY contract rests on the initial arm refusing a pool
        // buffer an exact read would overrun (`submit_recv`). Checked in every build, not only by `debug_assert`, since
        // a miss is the kernel writing past the allocation.
        if !self.table.conn(slot).recv_armed_within() {
            debug_assert!(false, "kTLS re-arm would arm past the recv buffer");
            self.close_conn(slot, generation, CloseReason::RecvError(errno::Errno::EIO))?;
            return Ok(false);
        }
        let conn = self.table.conn_mut(slot);
        conn.recving = true;
        conn.ops += 1;
        let want = conn.recv_want();
        let flags = if conn.recv_exact() { libc::MSG_WAITALL as u32 } else { 0 };
        let ptr = conn.recv_ptr();
        let addr = conn.arm_ktls_recv(ptr, want);
        let force = self.cfg.force_async.sqe_bit(ForceAsync::RECV);
        self.stage(pack(op, slot, generation), move |sqe| {
            sqe.opcode = IORING_OP_RECVMSG;
            sqe.fd = slot as i32;
            sqe.flags = IOSQE_FIXED_FILE | force;
            sqe.addr = addr;
            sqe.op_flags = flags;
        })?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)] // one frame step unpacked, not an API
    pub(crate) fn submit_recv(
        &mut self,
        slot: u32,
        generation: u32,
        op: Op,
        want: usize,
        exact: bool,
        place_body: bool,
        in_message: bool,
    ) -> errno::Result<()> {
        // Nothing is reserved here and nothing can be. `IOSQE_BUFFER_SELECT` has the kernel pick a buffer each time it
        // tries the read, so gating this submit on the pool's free count would shed connections. A dry pool comes back
        // as `-ENOBUFS` on the completion, where `recv_buffer_shortage` grows it and re-arms.
        //
        // A placed body reads into its own allocation and must not take a pool buffer. The kernel clamps a selecting
        // read to the buffer it picked (`io_ring_buffer_select`, `io_uring/kbuf.c`), so an exact read longer than one
        // would complete short of what the frame declared and close the connection as truncated.
        // Read everything the arm depends on with one lookup. A promote moves the buffered bytes but does not change
        // their count, so `buffered` stays valid after it. A promote happens exactly when the read outgrows the claim
        // the connection holds.
        #[cfg_attr(not(feature = "net-server"), allow(unused_variables))]
        let (buffered, needs_buffer, outgrown) = {
            let c = self.table.conn(slot);
            #[cfg(feature = "net-server")]
            let pooled = (
                !place_body && c.recv_needs_buffer(),
                !place_body && c.recv_outgrown_by(want),
            );
            #[cfg(not(feature = "net-server"))]
            let pooled = (false, false);
            (c.buffered(), pooled.0, pooled.1)
        };
        #[cfg(feature = "net-server")]
        let select = if needs_buffer {
            let g = match self.recv_bufs.as_mut() {
                // An exact read larger than one pool buffer owns its buffer instead, for the same clamp. A promote
                // cannot cover it, since the connection holds no claim here. Reachable from `Framing::Need(n)`.
                Some(p) if exact && want > p.buf_len() => None,
                Some(p) => Some(p.bgid()),
                None => None,
            };
            if g.is_none() {
                self.table.conn_mut(slot).set_recv_owned();
            }
            self.mark_buf_stats();
            g
        } else {
            None
        };
        #[cfg(not(feature = "net-server"))]
        let select: Option<u16> = None;
        // A pool buffer is one fixed size and a message is not. Rather than size every buffer for the largest message
        // the server accepts, a read that would overrun the one held moves what is accumulated into owned storage and
        // gives the buffer back.
        #[cfg(feature = "net-server")]
        if outgrown {
            self.promote_recv_buffer(slot, want);
        }
        // Idle, parked for the next request, is a header read with nothing accumulated that the framer has not marked
        // in-message (`Framing::MoreInMessage`). `buffered() == 0` alone cannot answer it, since between a streaming
        // codec's windows the buffer is empty while the request is under way.
        let idle = op == Op::RecvHeader && !in_message && buffered == 0;
        let mut armed_at = None;
        // SECURITY: a message is under way, so its total-receipt budget runs from here - the one place that knows the
        // read belongs to a message already begun.
        #[cfg(feature = "net-server")]
        if !idle {
            self.stamp_receipt(slot, &mut armed_at)?;
        }
        // Claimed at the body's declared size, so a miss records the bytes actually needed, and held, so the licence
        // survives however many maintenance ticks a slow receipt spans.
        #[cfg(feature = "net-server")]
        let reuse = place_body
            .then(|| {
                let need = self.table.conn(slot).frame().1;
                self.body_pool.as_ref().map(|p| p.borrow_mut().claim_held(need))
            })
            .flatten();
        #[cfg(not(feature = "net-server"))]
        let reuse = None;
        let conn = self.table.conn_mut(slot);
        let want = if place_body {
            // Placement: the body reads into its own allocation; the exact remainder is computed from what
            // `arm_body_recv` carved.
            conn.arm_body_recv(reuse)
        } else {
            #[cfg(feature = "net-server")]
            let held = conn.recv_held_bytes();
            let granted = conn.arm_recv(want, exact);
            // What promoted storage grew by went on its ticket, and goes on the count beside it.
            #[cfg(feature = "net-server")]
            if let Some(grew) = std::num::NonZeroUsize::new(conn.recv_held_bytes() - held)
                && let Some(pool) = self.body_pool.as_ref()
            {
                pool.borrow_mut().hold(grew.get());
            }
            if granted < want && exact {
                // Unreachable: the promote above leaves either a claim that covers this read or no claim at all.
                // Reading less than the frame declared would deliver a short message as whole, so a promote that ever
                // fails to fire fails closed here.
                self.close_conn(slot, generation, CloseReason::TooLarge)?;
                return Ok(());
            }
            granted
        };
        conn.recving = true;
        conn.recv_idle = idle;
        conn.ops += 1;
        let ptr = conn.recv_ptr();
        // kTLS needs `RECVMSG` with a control buffer to read the record type. io_uring then does no `MSG_WAITALL`
        // accumulation (`io_recvmsg` sets `min_ret` only when `msg_controllen == 0`), so a kTLS exact read can complete
        // short as `Again` and `resubmit_ktls_recv` continues it.
        let (opcode, addr, len) = if conn.is_ktls() {
            (IORING_OP_RECVMSG, conn.arm_ktls_recv(ptr, want), 0u32)
        } else {
            (IORING_OP_RECV, ptr, want as u32)
        };
        let flags = if exact { libc::MSG_WAITALL as u32 } else { 0 };
        let force = self.cfg.force_async.sqe_bit(ForceAsync::RECV);
        self.stage(pack(op, slot, generation), move |sqe| {
            sqe.opcode = opcode;
            sqe.fd = slot as i32;
            sqe.flags = IOSQE_FIXED_FILE | force;
            sqe.addr = addr;
            sqe.len = len;
            sqe.op_flags = flags;
            stamp_select(sqe, select);
        })?;
        self.stamp_recv(slot, op, idle, &mut armed_at)
    }

    pub(crate) fn submit_send(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        let conn = self.table.conn_mut(slot);
        conn.arm_send();
        conn.sending = true;
        conn.ops += 1;
        let single = conn.send_single();
        let ktls = conn.is_ktls();
        // SECURITY: over kTLS, a positive send completion is NOT delivery, and this reactor cannot make it one.
        //
        // Records can still sit in the TLS layer's `tx_list`, and the teardown's `SHUT_RDWR` is not a TLS operation, so
        // the `CLOSE` behind it frees them unsent (`tls_sw_release_resources_tx`) while the peer reads a clean FIN.
        // Forcing a blocking send does not help. Each record replays its own flags at close, and io_uring issues a
        // socket send with `MSG_DONTWAIT` even under `IOSQE_ASYNC` (`io_wq_submit_work`). What is left is a deployment
        // policy, dropping `SHUT_RDWR` for kTLS or a grace period before teardown, which nothing here can derive.
        let msg = conn.send_msg_ptr();
        // `MSG_NOSIGNAL` because the library must not depend on the host ignoring SIGPIPE. `MSG_WAITALL` flushes the
        // whole gather in-kernel, but kTLS sendmsg rejects it with -EOPNOTSUPP, so kTLS sends rely on `on_send`'s
        // partial-send resubmit.
        let flags = if ktls {
            libc::MSG_NOSIGNAL as u32
        } else {
            (libc::MSG_WAITALL | libc::MSG_NOSIGNAL) as u32
        };
        let force = self.cfg.force_async.sqe_bit(ForceAsync::SEND);
        let user_data = pack(Op::Send, slot, generation);
        let fill = move |sqe: &mut IoUringSqe| {
            match single {
                Some((ptr, len)) => {
                    sqe.opcode = IORING_OP_SEND;
                    sqe.addr = ptr;
                    sqe.len = len;
                }
                None => {
                    sqe.opcode = IORING_OP_SENDMSG;
                    sqe.addr = msg;
                }
            }
            sqe.fd = slot as i32;
            sqe.flags = IOSQE_FIXED_FILE | force;
            sqe.op_flags = flags;
        };
        self.stage(user_data, fill)?;
        // The sweep cancels a send that makes no progress for `send_timeout`, such as a send to a peer that stopped
        // reading. On TCP a cancelled send resumes with a fresh deadline if the peer acknowledged data since the last
        // cut (`on_send_probe`). Elsewhere it resumes if it copied bytes.
        self.stamp_send(slot)
    }

    /// Classify an exact recv that completed short with a positive count. `fired` says whether the sweep cancelled the
    /// recv because its clock ran out. A drain or stop wins first. `begin_drain`'s ASYNC_CANCEL also produces short
    /// positive completions through the same `io_sendrecv_fail` path, but it never sets the flag. A fired clock maps
    /// exactly like a cancel that made no progress. Anything else is the peer's FIN in the middle of a frame.
    pub(crate) fn short_recv_reason(&self, fired: bool, was_idle: bool) -> CloseReason {
        if self.draining || self.stopping() {
            return CloseReason::ShuttingDown;
        }
        if fired {
            return self.recv_close_reason(-libc::ECANCELED, was_idle, true);
        }
        CloseReason::TruncatedMessage
    }

    /// Whether a short-positive exact read continues instead of closing: its request clock fired (the peer was making
    /// progress, just not at the armed read's pace within one period), on an active transfer (the idle clock guards the
    /// keep-alive gap, not a transfer), on a reactor that is not shutting down, over plain TCP (a kTLS short is `Again`
    /// or a control record, classified before this is asked).
    fn exact_partial_continues(&self, slot: u32, fired: bool, was_idle: bool) -> bool {
        fired && !was_idle && !self.draining && !self.stopping() && !self.table.conn(slot).is_ktls()
    }

    /// Re-arm a plain TCP exact read that its request clock cancelled with partial progress, the cursor already
    /// advanced past what landed ([`Connection::advance_exact_partial`]).
    ///
    /// Closing instead would put a throughput floor of `recv_want / request_timeout` on every exact read. The re-arm
    /// takes a fresh request clock, so the clock bounds progress per period, the trade `resubmit_ktls_recv` makes. A
    /// period with no progress still closes, and so does an idle partial.
    ///
    /// [`Connection::advance_exact_partial`]: crate::net::core::conn::Connection::advance_exact_partial
    pub(crate) fn resubmit_exact_recv(&mut self, slot: u32, generation: u32, op: Op) -> errno::Result<()> {
        // Same guard as the kTLS continuation, for the same reason.
        if !self.table.conn(slot).recv_armed_within() {
            debug_assert!(false, "exact continuation would arm past the recv buffer");
            return self.close_conn(slot, generation, CloseReason::RecvError(errno::Errno::EIO));
        }
        let conn = self.table.conn_mut(slot);
        conn.recving = true;
        // An active mid-message transfer regardless of how the original read was armed (close reasons depend on this).
        conn.recv_idle = false;
        conn.ops += 1;
        let want = conn.recv_want();
        let addr = conn.recv_ptr();
        // No buffer select: the partial bytes already landed in the storage the connection now holds (the claim the
        // short completion adopted, its owned buffer, or a placed body), and the remainder must land right behind them.
        let force = self.cfg.force_async.sqe_bit(ForceAsync::RECV);
        self.stage(pack(op, slot, generation), move |sqe| {
            sqe.opcode = IORING_OP_RECV;
            sqe.fd = slot as i32;
            sqe.flags = IOSQE_FIXED_FILE | force;
            sqe.addr = addr;
            sqe.len = want as u32;
            sqe.op_flags = libc::MSG_WAITALL as u32;
        })?;
        self.stamp_recv(slot, op, false, &mut None)
    }

    /// Hand back a file-body buffer whose pump read will not queue it.
    ///
    /// Owed on every exit that saw `IORING_CQE_F_BUFFER`. The kernel puts the kbuf and advances its head whatever the
    /// result (`io_req_rw_complete`, `io_uring/rw.c:591`), so a failed, truncated or stale-slot completion has taken
    /// its descriptor off the ring like a served one. An exit that skips this strands the id for good, while
    /// `recv_bufs_lent` stays at zero.
    #[cfg(all(feature = "net-server", feature = "uring-fs"))]
    pub(crate) fn requeue_body_bid(&mut self, bid: Option<u16>) {
        let Some(bid) = bid else { return };
        if let Some(pool) = self.body_bufs.as_mut() {
            // The pick is verified before the loan is recorded: an id the pool does not hold `Posted` is a descriptor
            // desync with nothing of the pool's behind it, so there is nothing to hand back - and a blind release would
            // retire a loan some other op still holds, reposting a buffer out from under it.
            if pool.take_lent(bid).is_some() {
                pool.release(bid);
            }
        }
        self.mark_buf_stats();
    }

    /// Answer a recv that found the pool dry (`-ENOBUFS`). Returns whether the caller should re-pump now. `false` means
    /// the read is parked on a `RecvRetry` timer and the pump is that timer's to run.
    ///
    /// Growing here sizes the pool to the reads that arrive together. Growth fails with every buffer lent, at the
    /// pool's limit or when the allocator refuses a step. `recv_shortage_retry` then decides between parking the read
    /// on a timer so that TCP slows the peer and falling back to an owned buffer. A parked retry that finds the pool
    /// still dry parks again. A connection has at most one live retry timer (`recv_retry_armed`).
    #[cfg(feature = "net-server")]
    pub(crate) fn recv_buffer_shortage(&mut self, slot: u32, generation: u32) -> errno::Result<bool> {
        stat!(self, buf_shortages);
        let grew = self.recv_bufs.as_mut().is_some_and(|p| p.grow_recv());
        if grew {
            self.mark_buf_stats();
            return Ok(true);
        }
        if self.recv_bufs.is_some() && self.cfg.recv_shortage_retry.is_some() {
            // Parking waits for pool buffers to come home, so a shortage with no pool behind it takes the owned
            // fallback below, though only a pooled server's buffer-select recv completes `-ENOBUFS`.
            self.mark_buf_stats();
            stat!(self, recv_shortage_parks);
            if self.table.conn(slot).recv_retry_armed {
                return Ok(false);
            }
            // Do not stop the receipt budget here. This park repeats at each shortage. A stop here extends the budget
            // each time.
            let ts = std::ptr::addr_of!(self.pads.recv_retry) as u64;
            self.stage(pack(Op::RecvRetry, slot, generation), move |sqe| {
                sqe.opcode = IORING_OP_TIMEOUT;
                sqe.addr = ts;
                sqe.len = 1; // exactly one timespec, per the kernel
            })?;
            // Latch only after the timer is staged. A latch without a timer parks the connection for good.
            self.table.conn_mut(slot).recv_retry_armed = true;
            return Ok(false);
        }
        self.table.conn_mut(slot).set_recv_owned();
        self.mark_buf_stats();
        Ok(true)
    }

    /// Hand back a pool buffer the next read has outgrown, so the read can be armed against storage that fits.
    #[cfg(feature = "net-server")]
    pub(crate) fn promote_recv_buffer(&mut self, slot: u32, want: usize) {
        let at = self.table.conn(slot).buffered();
        // Lazy: only a promote that actually fires claims reused storage, because a claim is a demand signal the pool
        // sizes itself by. Sized at what the promoted read needs, and held, so the licence rides the storage rather
        // than one observation window.
        let pool = self.body_pool.as_ref();
        let seed = || pool.map(|p| p.borrow_mut().claim_held(at.saturating_add(want)));
        let conn = self.table.conn_mut(slot);
        let Some(claim) = conn.promote_recv_buf(at, want, seed) else {
            return;
        };
        // The message has taken storage of the body pool, so it was let in at the cap (`read_waits`).
        conn.let_in = true;
        if let Some(pool) = self.recv_bufs.as_mut() {
            pool.release(claim.bid);
        }
        self.mark_buf_stats();
    }

    /// Mark that a pool's lend count or group count changed. The gauges are published once per loop turn
    /// ([`publish_buf_stats`](Self::publish_buf_stats)) instead of at each change, because a request makes several
    /// changes.
    #[cfg(feature = "net-server")]
    #[inline]
    pub(crate) fn mark_buf_stats(&self) {
        self.bufs_dirty.set(true);
    }

    /// Close the recv pool's loop turn (`BufPool::grow_recv`). The loop calls this once after it dispatches each batch
    /// of completions.
    #[cfg(feature = "net-server")]
    pub(crate) fn end_buf_turn(&mut self) {
        if let Some(p) = self.recv_bufs.as_mut() {
            p.end_turn();
        }
    }

    /// Publish the pool gauges if a pool changed since the last publish. This runs at the end of every loop turn, after
    /// the stop drain, at the maintenance tick, and before the close hook. A reader on the loop thread therefore sees
    /// exact values, and a reader on another thread sees values at most one turn old. Any new code that changes a pool
    /// must still mark the gauges. A gauge that is only mostly current is worse than none, because what it reports is
    /// that the count settles to zero.
    #[cfg(feature = "net-server")]
    pub(crate) fn publish_buf_stats(&self) {
        if !self.bufs_dirty.replace(false) {
            return;
        }
        #[cfg_attr(not(all(feature = "net-server", feature = "uring-fs")), allow(unused_mut))]
        let (mut lent, mut total) = match self.recv_bufs.as_ref() {
            Some(p) => (u64::from(p.lent()), u64::from(p.allocated())),
            None => (0, 0),
        };
        // Both pools report as one figure: an operator cares how much buffer memory the ring holds, not which group it
        // sits in.
        #[cfg(all(feature = "net-server", feature = "uring-fs"))]
        if let Some(p) = self.body_bufs.as_ref() {
            lent += u64::from(p.lent());
            total += u64::from(p.allocated());
        }
        self.stats
            .recv_bufs_lent
            .store(lent, std::sync::atomic::Ordering::Relaxed);
        self.stats
            .recv_bufs_total
            .store(total, std::sync::atomic::Ordering::Relaxed);
    }

    /// Drop the delivered message from the connection's buffer ([`Connection::consume`]). Then give the recv buffer
    /// back if nothing is left in it.
    ///
    /// This runs after every delivery. The pool exists so that a keep-alive connection waiting for its next request
    /// holds no buffer, and this is where the buffer goes back.
    ///
    /// [`Connection::consume`]: crate::net::core::conn::Connection::consume
    /// [`Connection::consume`]: crate::net::core::conn::Connection::consume
    #[cfg(feature = "net-server")]
    pub(crate) fn consume_and_release(&mut self, slot: u32) {
        let conn = self.table.conn_mut(slot);
        conn.consume();
        let parts = conn.release_recv_buf();
        self.give_back_recv_buf(parts);
    }

    /// Return the storage that [`Connection::release_recv_buf`] gave up to the pools it came from.
    ///
    /// [`Connection::release_recv_buf`]: crate::net::core::conn::Connection::release_recv_buf
    #[cfg(feature = "net-server")]
    #[allow(clippy::type_complexity)] // the tuple `release_recv_buf` returns
    fn give_back_recv_buf(
        &mut self,
        (claim, surplus): (
            Option<crate::net::core::conn::RecvClaim>,
            Option<(Vec<u8>, crate::net::core::conn::Ticket)>,
        ),
    ) {
        if let Some(pool) = self.body_pool.as_ref() {
            // A delivered placed body's licence is potted by the delivery itself, before its handler runs
            // (`deliver_one`). Promoted storage comes home with the message that outgrew the pool buffer - licence
            // attached - and the next promotion anywhere on the ring reuses it.
            if let Some((v, ticket)) = surplus {
                pool.borrow_mut().give_held(v, ticket);
            }
        }
        let Some(claim) = claim else {
            return;
        };
        if let Some(pool) = self.recv_bufs.as_mut() {
            pool.release(claim.bid);
        }
        self.mark_buf_stats();
    }

    /// Adopt the pool buffer a completion selected, if it carried one.
    ///
    /// `IORING_CQE_F_BUFFER` alone says whether a buffer was taken. An op that failed before selecting one, `-ENOBUFS`
    /// above all, carries nothing and owes nothing back.
    ///
    /// `false` means the completion names a buffer this reactor cannot vouch for (a descriptor desync, or a flag with
    /// no pool behind it), so the caller closes the connection rather than frame from a buffer never installed.
    #[cfg(feature = "net-server")]
    pub(crate) fn adopt_recv_buffer(&mut self, slot: u32, generation: u32, cqe_flags: u32) -> bool {
        if cqe_flags & IORING_CQE_F_BUFFER == 0 {
            return true;
        }
        let bid = (cqe_flags >> IORING_CQE_BUFFER_SHIFT) as u16;
        let Some(pool) = self.recv_bufs.as_mut() else {
            return false;
        };
        // The verified pick refuses an id the pool never posted or already lent, a descriptor desync. Nothing is owed
        // back then, since the storage is not this pool's, and a release would retire a loan some other op still holds.
        let Some((ptr, cap)) = pool.take_lent(bid) else {
            return false;
        };
        // A guard, since a slot is freed only once nothing is in flight on it. Were that ever wrong, the buffer would
        // land on whoever holds the slot now, and it is owed back either way, which `on_recv_complete`'s own check
        // comes too late to do.
        if !self.table.slot_matches_cqe(slot, generation) {
            pool.release(bid);
            self.mark_buf_stats();
            return true;
        }
        self.mark_buf_stats();
        self.table
            .conn_mut(slot)
            .install_recv_buf(crate::net::core::conn::RecvClaim { bid, ptr, cap });
        true
    }
}

#[cfg(all(test, not(loom)))]
mod tests;

mod clocks;

mod completions;
