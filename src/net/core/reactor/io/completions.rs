use super::*;

impl<U> Reactor<U> {
    /// The core of a recv completion (`RecvHeader`/`RecvBody`), returning the [`RecvStep`] its role wrapper enacts.
    pub(crate) fn on_recv_complete(&mut self, slot: u32, generation: u32, res: i32, op: Op) -> errno::Result<RecvStep> {
        let Some(conn) = self.table.conn_at_cqe_mut(slot, generation) else {
            return Ok(RecvStep::Done);
        };
        conn.recving = false;
        // Only header reads are ever armed idle (parked between requests);
        // body reads - and every kTLS continuation - are active transfers.
        let was_idle = op == Op::RecvHeader && conn.recv_idle;
        // Take the flag whatever the outcome. A read that completed in full while the sweep was cancelling it was not
        // cut off.
        let fired = std::mem::take(&mut conn.recv_timed_out);
        if res > 0 {
            stat!(self, bytes_in, res as u64);
            stat!(self, recv_ops);
        }
        // This is `op_done`, inlined because the connection is already borrowed.
        conn.ops -= 1;
        if conn.closing {
            self.closing_op_done(slot)?;
            return Ok(RecvStep::Done); // tearing down (maybe just freed)
        }
        // Flush-closing retires the recv side. Data stays undelivered, an EOF or error is moot since a half-close must
        // not beat the farewell out, and the send side owns the close once the queue drains (`on_send`).
        //
        // Same for a peer that half-closed while a reply was owed. A FIN re-completes a re-armed recv at once, so
        // `Pump` here would spin the loop. `pump_gate` retires the recv side on this flag too, so this is a backstop,
        // and the close belongs to `pump_gate` or `on_send_complete`.
        if conn.close_on_flush.is_some() || conn.peer_closed.is_some() {
            return Ok(RecvStep::Done);
        }
        // A kTLS control record comes alone at the read's cursor and is dealt with before `recv_result` counts its
        // bytes as a message's.
        if res > 0 && conn.is_ktls() && conn.ktls_record_type() != Some(TLS_RECORD_TYPE_DATA) {
            return self.ktls_control(slot, generation, op, res as usize, fired, was_idle);
        }
        // `recv_result` changes nothing for a failed read, so it is safe to call it before the shortage check.
        let outcome = conn.recv_result(res);
        // Not a transfer outcome: the read never started, because the pool had no buffer to select. Grow (or fall back
        // to owning one) and re-pump - the framer is pure over what is buffered, and nothing was received, so it
        // re-arms exactly this read.
        #[cfg(feature = "net-server")]
        if res < 0 && errno::Errno::from_raw(-res) == errno::Errno::ENOBUFS {
            return Ok(if self.recv_buffer_shortage(slot, generation)? {
                RecvStep::Pump
            } else {
                RecvStep::Done
            });
        }
        match outcome {
            // EOF (half-close / keep-alive ended), truncation, cancel, error.
            RecvOutcome::Failed => {
                // A short positive exact read never re-enters the pump, since its bytes sit unexposed past the cursor
                // and a re-pump would re-frame from before them and desync the stream. It closes, or resumes past them
                // when the request clock fired on an active plain TCP transfer (`resubmit_exact_recv`).
                //
                // A short exact read is ambiguous. A cancelled `MSG_WAITALL` recv that had consumed bytes
                // completes with `res = done_io > 0` (`io_sendrecv_fail`). A FIN in the middle of a frame looks the
                // same. Only `fired`, the flag the sweep set, tells them apart.
                if res > 0 {
                    // Advance the cursor past the partial bytes first. Every path out of here either closes the
                    // connection or continues the read from the cursor, so the advance is always correct.
                    self.table.conn_mut(slot).advance_exact_partial(res as usize);
                    if self.exact_partial_continues(slot, fired, was_idle) {
                        self.resubmit_exact_recv(slot, generation, op)?;
                        return Ok(RecvStep::Done);
                    }
                    let reason = self.short_recv_reason(fired, was_idle);
                    self.close_conn(slot, generation, reason)?;
                    return Ok(RecvStep::Done);
                }
                // A zero-progress cancel/EOF (`res <= 0`) MAY re-enter the pump (drain / idle-owes-work) - nothing was
                // consumed, so nothing desyncs. `finish_failed_recv` applies that rule.
                let reason = self.recv_close_reason(res, was_idle, fired);
                self.finish_failed_recv(slot, generation, reason)
            }
            // kTLS short read: the rest of the frame is still in flight.
            RecvOutcome::Again => {
                self.resubmit_ktls_recv(slot, generation, op)?;
                Ok(RecvStep::Done)
            }
            RecvOutcome::Complete => {
                // A completed body read finishes the current message (split already set by `pump`): deliver it, then
                // pump for the next pipelined request. A completed header read just re-enters the pump.
                if op == Op::RecvBody {
                    Ok(RecvStep::Deliver)
                } else {
                    Ok(RecvStep::Pump)
                }
            }
        }
    }

    /// A kTLS read of `len` bytes brought a control record. Session tickets, where the role skips them, are no part of
    /// a message, so the read is armed again as it was. A clock that ran out or a reactor that is stopping ends the
    /// read as it would a cancel that received nothing. Any other record closes the connection, a close_notify and a
    /// KeyUpdate among them.
    fn ktls_control(
        &mut self,
        slot: u32,
        generation: u32,
        op: Op,
        len: usize,
        fired: bool,
        was_idle: bool,
    ) -> errno::Result<RecvStep> {
        if !self.cfg.ktls_skip_tickets || !self.table.conn_mut(slot).skip_ktls_tickets(len) {
            self.close_conn(slot, generation, CloseReason::TlsControl)?;
            return Ok(RecvStep::Done);
        }
        if fired || self.draining || self.stopping() {
            let reason = self.recv_close_reason(-libc::ECANCELED, was_idle, fired);
            return self.finish_failed_recv(slot, generation, reason);
        }
        self.rearm_ktls_recv(slot, generation, op)?;
        Ok(RecvStep::Done)
    }

    /// Close out a `Failed` recv with `reason`, unless it is a parked read-ahead recv (nothing buffered) that was
    /// cancelled while the connection owes work. That happens with the graceful drain, or with `idle_timeout` while a
    /// `Response::Defer` is outstanding. Closing there would drop the owed reply, so those cases return
    /// [`RecvStep::Pump`] and re-arm. The sweep never cancels an idle read that owes a reply (`on_sweep`), so the idle
    /// case here is a connection that came to owe a reply after its read was cancelled.
    fn finish_failed_recv(&mut self, slot: u32, generation: u32, reason: CloseReason) -> errno::Result<RecvStep> {
        if self.table.conn(slot).buffered() == 0 {
            if self.draining && matches!(reason, CloseReason::ShuttingDown) {
                return Ok(RecvStep::Pump);
            }
            if matches!(reason, CloseReason::IdleTimeout) && self.table.conn(slot).owes_reply() {
                return Ok(RecvStep::Pump);
            }
            // A peer that half-closed after its request is polite, not gone. Its `shutdown(SHUT_WR)` completes the
            // parked read-ahead with `res == 0`, and closing would make `kick_send`, `drain_injections` and
            // `on_pump_read` drop the owed reply. It cannot re-pump either, since a FIN re-completes at once, nor arm
            // `close_on_flush`, which makes a teardown own the slot. So the recv side retires and the send side closes.
            //
            // **`PeerClosed` only, and do not widen this.** A `res == 0` on a non-idle recv is `TruncatedMessage`, a
            // request that can never complete.
            if matches!(reason, CloseReason::PeerClosed) {
                let c = self.table.conn_mut(slot);
                let owes_work = c.outstanding > 0 || c.sending || c.has_pending_send() || c.tail_active();
                if owes_work {
                    c.peer_closed = Some(reason);
                    return Ok(RecvStep::Done);
                }
            }
        }
        self.close_conn(slot, generation, reason)?;
        Ok(RecvStep::Done)
    }

    /// The core of a send completion (`Op::Send`), returning the [`SendStep`] its role wrapper enacts, `Pump` when the
    /// gather is fully sent and reading should resume.
    pub(crate) fn on_send_complete(&mut self, slot: u32, generation: u32, res: i32) -> errno::Result<SendStep> {
        let Some(conn) = self.table.conn_at_cqe_mut(slot, generation) else {
            return Ok(SendStep::Done);
        };
        conn.sending = false;
        let fired = std::mem::take(&mut conn.send_timed_out);
        // This is `op_done`, inlined because the connection is already borrowed.
        conn.ops -= 1;
        if conn.closing {
            self.closing_op_done(slot)?;
            return Ok(SendStep::Done);
        }
        if res <= 0 {
            let reason = self.send_close_reason(res, fired);
            // A cut that copied nothing asks the probe too, because a blocked send wakes only once about half the send
            // buffer is free, and a peer that reads less than that per period still acknowledges data.
            if matches!(reason, CloseReason::SendTimeout) && !self.table.conn(slot).is_ktls() {
                self.probe_send(slot, generation, true)?;
                return Ok(SendStep::Done);
            }
            self.close_conn(slot, generation, reason)?;
            return Ok(SendStep::Done);
        }
        stat!(self, bytes_out, res as u64);
        stat!(self, send_ops);
        // Retire the PDUs the gather flushed: replies free read-ahead slots (pushes don't participate in the cap).
        let progress = {
            let conn = self.table.conn_mut(slot);
            conn.sent_total = conn.sent_total.wrapping_add(res as u64);
            if !fired {
                conn.send_acked_mark = None;
            }
            let progress = conn.advance_sent(res as usize);
            conn.outstanding = conn.outstanding.saturating_sub(progress.replies);
            progress
        };
        self.restart_idle_clock(slot);
        stat!(self, replies, u64::from(progress.replies));
        stat!(self, pushes, u64::from(progress.pushes));
        // Chunks that reached the peer give their ring buffers back. Only here, because only the reactor holds the
        // pool.
        #[cfg(all(feature = "net-server", feature = "uring-fs"))]
        if progress.freed > 0 {
            if let Some(pool) = self.body_bufs.as_mut() {
                for &bid in &progress.freed_bids[..progress.freed as usize] {
                    pool.release(bid);
                }
            }
            self.mark_buf_stats();
        }
        if progress.armed_remaining > 0 {
            // On kTLS the count is plaintext while `SIOCOUTQ` counts the TCP stream, which also carries the record
            // framing and the handshake (`tcp_ioctl`, `net/ipv4/tcp.c`). The difference does not show what the peer
            // acknowledged. A cut kTLS send therefore resumes on the bytes it copied.
            if fired && !self.table.conn(slot).is_ktls() {
                self.probe_send(slot, generation, false)?;
                return Ok(SendStep::Done);
            }
            // Under WAITALL a short send happens on a mid-flight error or a > 2 GiB gather (the kernel clamps every op
            // at `MAX_RW_COUNT`, and `send_single` clamps its SQE length to match); the re-submit - re-armed from the
            // cursor - continues the tail or surfaces the error as a close.
            self.submit_send(slot, generation)?;
            return Ok(SendStep::Done);
        }
        // The gather is fully sent: start the next batch, then resume reading (read-ahead slots freed up).
        self.kick_send(slot, generation)?;
        // A pending flush-close finishes here: the pump is gated while it is set, so once the queue is dry this
        // completion is the only driver left to submit the teardown.
        let (flush, recving) = {
            let conn = self.table.conn_mut(slot);
            // `tail_active`: a streaming body's queue can read dry between chunks (the next read still in flight) - the
            // flush-close waits for the tail's last chunk, or it would truncate the farewell.
            let dry = !conn.sending && !conn.has_pending_send() && !conn.tail_active();
            let flush = if conn.close_on_flush.is_some() && dry {
                conn.close_on_flush.take()
            } else if conn.peer_closed.is_some() && dry && conn.outstanding == 0 {
                // The half-closed peer's reply is on the wire. Unlike a flush-close this needs `outstanding == 0`,
                // since a pipelined request admitted before the FIN may still be in a handler.
                conn.peer_closed.take()
            } else {
                None
            };
            (flush, conn.recving)
        };
        if let Some(reason) = flush {
            self.close_conn(slot, generation, reason)?;
            return Ok(SendStep::Done);
        }
        // With a recv in flight, `pump_gate` would stop the pump at once, so there is nothing to pump for.
        Ok(if recving { SendStep::Done } else { SendStep::Pump })
    }

    /// Ask the kernel how much of this connection's output the peer has not acknowledged (`SIOCOUTQ`). The bytes a send
    /// that its clock cut short still copied are no sign that the peer reads, because the local queue keeps taking
    /// bytes after the peer stops. The send stays in flight with its clock off until
    /// [`on_send_probe`](Self::on_send_probe) answers.
    fn probe_send(&mut self, slot: u32, generation: u32, copied_nothing: bool) -> errno::Result<()> {
        self.stage(pack(Op::SendProbe, slot, generation), move |sqe| {
            sqe.opcode = IORING_OP_URING_CMD;
            // The command lives in the low half of `off_addr2`.
            sqe.off_addr2 = u64::from(SOCKET_URING_OP_SIOCOUTQ);
            sqe.fd = slot as i32;
            sqe.flags = IOSQE_FIXED_FILE;
        })?;
        let conn = self.table.conn_mut(slot);
        conn.sending = true;
        conn.send_due = 0;
        conn.send_cut_empty = copied_nothing;
        conn.ops += 1;
        Ok(())
    }

    /// Resume or close a send that its clock cut short. The peer has acknowledged `sent_total - res` bytes. A count
    /// that has not grown since the clock last cut a send means the peer took nothing for a whole period. A failed
    /// probe resumes a send that copied bytes and closes one that copied nothing.
    pub(crate) fn on_send_probe(&mut self, slot: u32, generation: u32, res: i32) -> errno::Result<()> {
        let Some(conn) = self.table.conn_at_cqe_mut(slot, generation) else {
            return Ok(());
        };
        conn.sending = false;
        conn.ops -= 1;
        if conn.closing {
            self.closing_op_done(slot)?;
            return Ok(());
        }
        if let Ok(queued) = u64::try_from(res) {
            let acked = conn.sent_total.saturating_sub(queued);
            if conn.send_acked_mark.is_some_and(|mark| acked <= mark) {
                return self.close_conn(slot, generation, CloseReason::SendTimeout);
            }
            conn.send_acked_mark = Some(acked);
        } else if conn.send_cut_empty {
            // Without an answer only copied bytes show progress, and this cut copied none.
            return self.close_conn(slot, generation, CloseReason::SendTimeout);
        }
        self.submit_send(slot, generation)
    }

    /// The loop-top gate of the role pump. Returns [`Gate::Stop`], after performing any close itself, or
    /// [`Gate::Proceed`] to consult the framer.
    pub(crate) fn pump_gate(&mut self, slot: u32, generation: u32) -> errno::Result<Gate> {
        // A prior `deliver_one` this loop may have closed the connection (leaving `Serving`) - stop pumping if so.
        let Some(conn) = self.table.get_conn(slot) else {
            return Ok(Gate::Stop);
        };
        // Stop if the recv side is busy or retired. A flush-close retires the recv side. So does a closing reply whose
        // body is still queued (`has_deferred_close`), because the handler declared that reply final.
        if conn.recving || conn.closing || conn.close_on_flush.is_some() || conn.has_deferred_close() {
            return Ok(Gate::Stop);
        }
        if conn.outstanding as usize >= self.cfg.max_in_flight_requests {
            return Ok(Gate::Stop);
        }
        // Draining: never start reading a NEW request. Anything already buffered is still processed; once nothing is
        // left in flight, close (otherwise wait - on_send/Done completions re-pump).
        if self.draining && conn.buffered() == 0 {
            if conn.outstanding == 0 && !conn.sending && !conn.has_pending_send() {
                self.close_conn(slot, generation, CloseReason::ShuttingDown)?;
                return Ok(Gate::Stop);
            }
            return Ok(Gate::Stop);
        }
        // A peer that half-closed while work was owed. The recv side retires here as `close_on_flush` retires it, with
        // no teardown owning the slot. This is also the only place such a connection closes when its owed work ends
        // with nothing on the wire (a one-way `Injected::Done`, an empty reply), since `on_send_complete` never runs.
        if let Some(reason) = conn.peer_closed {
            let dry = conn.outstanding == 0 && !conn.sending && !conn.has_pending_send() && !conn.tail_active();
            if dry {
                self.table.conn_mut(slot).peer_closed = None;
                self.close_conn(slot, generation, reason)?;
            }
            return Ok(Gate::Stop);
        }
        // Unbounded-header guard: a framer that never completes can't grow the buffer past the message cap.
        if conn.buffered() > self.cfg.max_request_bytes {
            self.close_conn(slot, generation, CloseReason::TooLarge)?;
            return Ok(Gate::Stop);
        }
        Ok(Gate::Proceed)
    }

    /// Enact one framer [`Framing`] verdict for the role pump through the pure [`frame_step`]. Every step but `Deliver`
    /// is carried out here and returns [`Enacted::Done`]. `Deliver` records the split and returns [`Enacted::Deliver`]
    /// for the role to run the body handler. The framer cannot mutate the buffer, so `buffered` here is what it saw.
    pub(crate) fn enact_frame_step(&mut self, slot: u32, generation: u32, verdict: Framing) -> errno::Result<Enacted> {
        let buffered = self.table.conn(slot).buffered();
        match frame_step(
            verdict,
            buffered,
            self.cfg.max_request_bytes,
            self.cfg.body_placement_threshold,
        ) {
            FrameStep::Close(reason) => {
                self.close_conn(slot, generation, reason)?;
                Ok(Enacted::Done)
            }
            FrameStep::ReadHeader {
                want,
                exact,
                in_message,
            } => {
                #[cfg(feature = "net-server")]
                if self.read_waits(slot, false, want)? {
                    return Ok(Enacted::Done);
                }
                self.submit_recv(slot, generation, Op::RecvHeader, want, exact, false, in_message)?;
                Ok(Enacted::Done)
            }
            FrameStep::ReadBody {
                want,
                header_len,
                body_len,
                place,
            } => {
                // A pooled connection does not place a body the pool can serve. Against a held claim that covers it, a
                // second buffer is churn. With no claim the read gets a pool buffer free, and placing would trade it
                // for one `pwritev2_from` must copy, which in a streamed body is every window after the first.
                // `frame_step` is state-free and cannot see this. Placement remains for a body larger than one pool
                // buffer and for a connection that fell back to owned storage.
                let total = header_len.saturating_add(body_len);
                let place = place && !self.table.conn(slot).recv_buf_covers(total);
                #[cfg(feature = "net-server")]
                let place = place
                    && !(self.table.conn(slot).recv_needs_buffer()
                        && self.recv_bufs.as_ref().is_some_and(|pool| total <= pool.buf_len()));
                #[cfg(feature = "net-server")]
                if self.read_waits(slot, place, want)? {
                    return Ok(Enacted::Done);
                }
                self.table.conn_mut(slot).set_frame(header_len, body_len);
                self.submit_recv(
                    slot,
                    generation,
                    Op::RecvBody,
                    want,
                    true,
                    place,
                    // A body read is an active transfer whatever is buffered.
                    true,
                )?;
                Ok(Enacted::Done)
            }
            FrameStep::Deliver { header_len, body_len } => {
                // Full message buffered: record the split and hand delivery back to the role, which delivers then loops
                // to try the next pipelined request (bounded by the cap guard).
                self.table.conn_mut(slot).set_frame(header_len, body_len);
                Ok(Enacted::Deliver)
            }
        }
    }
}
