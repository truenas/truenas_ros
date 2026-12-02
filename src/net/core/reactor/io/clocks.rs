use super::*;

/// The current `CLOCK_MONOTONIC` time in nanoseconds. Connection deadlines are measured on this clock.
pub(crate) fn mono_ns() -> u64 {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `ts` is a valid out-parameter. `CLOCK_MONOTONIC` is always available, so the call always fills it.
    let ts = unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, ts.as_mut_ptr());
        ts.assume_init()
    };
    (ts.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as u64)
}

/// The deadline for a clock of `ns` nanoseconds that starts at `now`. The result is never 0, because 0 means no
/// deadline. The addition saturates, so a clock of `Duration::MAX` never expires.
#[inline]
pub(crate) fn due(now: u64, ns: u64) -> u64 {
    now.saturating_add(ns).max(1)
}

/// The clock reading of one arm ([`arm_now`]).
pub(crate) type ArmedAt = Option<u64>;

/// The start time for deadlines armed now.
///
/// Do not use the turn's reading. A long handler makes it old. The sweep can then cancel an op that was just armed. All
/// deadlines of one arm use one reading. The sweep compares them. Do not update `now` here. An old `now` only makes an
/// expiry late.
#[inline]
fn arm_now(at: &mut ArmedAt) -> u64 {
    *at.get_or_insert_with(mono_ns)
}

impl<U> Reactor<U> {
    /// Read the time for the sweep. Call this after the loop wakes and before it handles a completion.
    #[inline]
    pub(crate) fn tick_clock(&mut self) {
        if self.clocks.any {
            self.now = mono_ns();
        }
    }

    /// Arm the sweep timer if it is not already in flight. This is called wherever a deadline is stamped, so a ring
    /// with no deadlines runs no timer.
    #[inline]
    pub(crate) fn arm_sweep(&mut self) -> errno::Result<()> {
        // With no clock `pads.sweep` is zero. A zero timer fires at once.
        if self.sweep_armed || !self.clocks.any {
            return Ok(());
        }
        let ts = std::ptr::addr_of!(self.pads.sweep) as u64;
        self.stage(pack(Op::Sweep, 0, 0), move |sqe| {
            sqe.opcode = IORING_OP_TIMEOUT;
            sqe.addr = ts;
            sqe.len = 1; // exactly one timespec, per the kernel
        })?;
        self.sweep_armed = true;
        Ok(())
    }

    /// Stamp the deadline of the recv that was just armed. An idle read uses the idle clock, and any other read uses
    /// the request clock. A read whose clock is not set gets no deadline. The request clock guards against slow-loris
    /// peers, because `idle_timeout` cannot fire on a connection that is not idle. It bounds the whole transfer of an
    /// exact read and the time between bytes of a chunk read.
    #[inline(always)]
    pub(super) fn stamp_recv(&mut self, slot: u32, op: Op, idle: bool, at: &mut ArmedAt) -> errno::Result<()> {
        // When neither receive clock is set, every deadline stays 0 and there is nothing to do. When either one is set,
        // every recv must stamp, because a read without a clock still has to clear the deadline the previous read left.
        if !self.clocks.recv {
            return Ok(());
        }
        self.stamp_recv_clocked(slot, op, idle, at)
    }

    /// The part of [`stamp_recv`](Self::stamp_recv) that runs when a receive clock is set.
    fn stamp_recv_clocked(&mut self, slot: u32, op: Op, idle: bool, at: &mut ArmedAt) -> errno::Result<()> {
        let clock = if idle { self.clocks.idle } else { self.clocks.request };
        let due_at = clock.map_or(0, |ns| due(arm_now(at), ns));
        let conn = self.table.conn_mut(slot);
        conn.recv_op = op;
        conn.recv_timed_out = false;
        conn.recv_due = due_at;
        if clock.is_some() { self.arm_sweep() } else { Ok(()) }
    }

    /// Stamp the deadline of the send that was just armed. When a cancelled send had made progress, it is re-armed from
    /// where it stopped and gets a fresh deadline. A peer that reads slowly but steadily is therefore never cut off.
    #[inline(always)]
    pub(super) fn stamp_send(&mut self, slot: u32) -> errno::Result<()> {
        let Some(ns) = self.clocks.send else {
            return Ok(()); // no send clock is set
        };
        self.stamp_send_clocked(slot, ns)
    }

    /// The part of [`stamp_send`](Self::stamp_send) that runs when the send clock is set to `ns`.
    fn stamp_send_clocked(&mut self, slot: u32, ns: u64) -> errno::Result<()> {
        let due_at = due(mono_ns(), ns);
        let conn = self.table.conn_mut(slot);
        conn.send_timed_out = false;
        conn.send_due = due_at;
        self.arm_sweep()
    }

    /// Restart the idle clock of a parked idle read when a send completes. The connection was busy until the send
    /// finished, so its idle time starts now. If idle time were measured from when the read was armed, a reply that
    /// took longer to send than the idle timeout would close the connection just after it was sent. That close would
    /// race the peer's next request.
    #[inline]
    pub(super) fn restart_idle_clock(&mut self, slot: u32) {
        let Some(ns) = self.clocks.idle else {
            return;
        };
        let conn = self.table.conn_mut(slot);
        if conn.recving && conn.recv_idle && !conn.recv_timed_out {
            conn.recv_due = due(mono_ns(), ns);
        }
    }

    /// Stamp the total-receipt budget of the message that is now arriving, unless it already has one. This does nothing
    /// unless `max_receipt_time` is set.
    ///
    /// **Never restamp a budget that is already running.** A `More` scan calls `submit_recv` again for every chunk. If
    /// each read stamped the budget, a trickling peer would restart it with every chunk
    /// (`a_chunk_scan_budget_is_not_restarted_by_progress`).
    #[cfg(feature = "net-server")]
    pub(super) fn stamp_receipt(&mut self, slot: u32, at: &mut ArmedAt) -> errno::Result<()> {
        let Some(ns) = self.clocks.receipt else {
            return Ok(());
        };
        let conn = self.table.conn_mut(slot);
        if conn.receipt_due != 0 {
            return Ok(()); // one budget per message, not per read
        }
        conn.receipt_due = due(arm_now(at), ns);
        self.arm_sweep()
    }

    /// Retire the receipt budget because the message was delivered or is waiting at `held_cap`. It is retired at
    /// **delivery**, which keeps the budget a bound on receipt and not on handling. When a request is offloaded to a
    /// worker, its budget is already retired before the handler runs.
    #[cfg(feature = "net-server")]
    #[inline]
    pub(crate) fn retire_receipt(&mut self, slot: u32) {
        if self.clocks.receipt.is_none() {
            return; // never stamped, so nothing to retire
        }
        if let Some(conn) = self.table.get_conn_mut(slot) {
            conn.receipt_due = 0;
        }
    }

    /// Handle the completion of the sweep's `TIMEOUT` (`Op::Sweep`). Close each connection whose receipt budget is
    /// spent. Cancel each recv and send whose clock has run out, and set its timed-out flag. When the cancelled op
    /// completes, it reads the flag to choose its close reason, or it resumes a transfer that made progress. The sweep
    /// re-arms itself while any connection still has a deadline.
    ///
    /// An idle read on a connection that still owes the peer a reply is not really idle, because the peer is waiting on
    /// the server. Its clock starts again instead of running out, and `restart_idle_clock` restarts it once more when
    /// the reply is sent.
    ///
    /// A cancel finds its op by `user_data`, and a re-armed op of the same connection has the same `user_data`. The
    /// cancel still cannot hit the re-armed op. The cancel is staged here, before any op that the rest of this reap
    /// stages, and the kernel issues the SQEs of one submission in order. If the op completed before the cancel was
    /// issued, the cancel finds nothing and fails with `-ENOENT`. That completion treats the flag as a timeout only if
    /// the read or send was incomplete, and then it closes or resumes as if its clock had fired.
    pub(crate) fn on_sweep(&mut self) -> errno::Result<()> {
        self.sweep_armed = false;
        if self.stopping() {
            return Ok(()); // the stop drain cancels what is left
        }
        let now = self.now;
        let idle = self.clocks.idle;
        // The idle refresh is a stamp. Stamps read the clock.
        let restamp = if idle.is_some() { mono_ns() } else { now };
        let mut live = false;
        // Stop after the last serving slot. `active` must never be too low. The debug check below verifies this.
        let active = self.table.active();
        let len = self.table.len() as u32;
        let mut seen = 0;
        let mut stopped_at = len;
        for slot in 0..len {
            if seen == active {
                stopped_at = slot;
                break;
            }
            let generation = self.table.generation_low(slot);
            let Some(conn) = self.table.get_conn_mut(slot) else {
                continue;
            };
            seen += 1;
            if conn.closing {
                continue;
            }
            #[cfg(feature = "net-server")]
            if conn.receipt_due != 0 {
                // The earlier of two expired clocks sets the close reason.
                let recv_earlier = conn.recving
                    && conn.recv_due != 0
                    && !conn.recv_timed_out
                    && conn.recv_due <= now
                    && conn.recv_due < conn.receipt_due;
                if conn.receipt_due <= now && !recv_earlier {
                    // The message is still arriving after its whole budget, so the peer is slower than the configured
                    // floor.
                    conn.receipt_due = 0;
                    self.close_conn(slot, generation, CloseReason::ReceiptTimeout)?;
                    continue;
                }
                live = true;
            }
            let mut cancel_recv = None;
            if conn.recving && conn.recv_due != 0 && !conn.recv_timed_out {
                if conn.recv_due > now {
                    live = true;
                } else if let Some(ns) = idle.filter(|_| conn.recv_idle && conn.owes_reply()) {
                    conn.recv_due = due(restamp, ns);
                    live = true;
                } else {
                    cancel_recv = Some(conn.recv_op);
                }
            }
            let mut cancel_send = false;
            if conn.sending && conn.send_due != 0 && !conn.send_timed_out {
                if conn.send_due > now {
                    live = true;
                } else {
                    cancel_send = true;
                }
            }
            // Set the flag only after the cancel is staged. Later sweeps skip a flagged connection.
            if let Some(op) = cancel_recv {
                self.cancel_op(pack(op, slot, generation))?;
                self.table.conn_mut(slot).recv_timed_out = true;
            }
            if cancel_send {
                self.cancel_op(pack(Op::Send, slot, generation))?;
                self.table.conn_mut(slot).send_timed_out = true;
            }
        }
        debug_assert!(
            (stopped_at..len).all(|s| self.table.get_conn(s).is_none()),
            "the sweep stopped at slot {stopped_at} of {len} with a serving slot unvisited: `active` undercounts"
        );
        if live {
            self.arm_sweep()?;
        }
        Ok(())
    }

    /// Cancel the op whose `user_data` is `target`.
    fn cancel_op(&mut self, target: u64) -> errno::Result<()> {
        self.stage(pack(Op::Cancel, 0, 0), move |sqe| {
            sqe.opcode = IORING_OP_ASYNC_CANCEL;
            sqe.fd = -1;
            sqe.addr = target;
        })
    }

    /// Cancel a parked read's pool-shortage retry timer, for a connection that is closing (see `close_conn`).
    #[cfg(feature = "net-server")]
    pub(crate) fn cancel_recv_retry(&mut self, slot: u32, generation: u32) -> errno::Result<()> {
        let armed = match self.table.get_conn_mut(slot) {
            Some(conn) if conn.recv_retry_armed => {
                conn.recv_retry_armed = false;
                true
            }
            _ => false,
        };
        if !armed {
            return Ok(());
        }
        self.cancel_op(pack(Op::RecvRetry, slot, generation))
    }

    /// Whether a read of the message being framed waits at `ServerConfig::held_cap` ([`hold_back`](Self::hold_back)).
    /// A message is let in at the cap once, before it first takes storage of the body pool, by the read of its placed
    /// body or by one that would promote what it has buffered. No later read of a message let in waits
    /// (`Connection::let_in`), since what it would wait on is its own bytes.
    #[cfg(feature = "net-server")]
    #[inline(always)]
    pub(super) fn read_waits(&mut self, slot: u32, place: bool, want: usize) -> errno::Result<bool> {
        // Without a cap, every read may go (`BodyPool::may_go`), so no read is held back.
        if !self.held_capped {
            return Ok(false);
        }
        self.read_waits_capped(slot, place, want)
    }

    /// The part of [`read_waits`](Self::read_waits) that runs when `held_cap` is set.
    #[cfg(feature = "net-server")]
    fn read_waits_capped(&mut self, slot: u32, place: bool, want: usize) -> errno::Result<bool> {
        let conn = self.table.conn(slot);
        if conn.let_in || !(place || conn.recv_outgrown_by(want)) {
            return Ok(false);
        }
        self.hold_back(slot)
    }

    /// Whether a read that would take storage of the body pool waits for the ring's held bytes to fall under
    /// `ServerConfig::held_cap`. It waits while they are at or past the cap, and behind any read or turn of the
    /// consumer's already held back, so that both go on in the order they came, and the server lets each go on in turn
    /// (`held_turn`). The connection keeps what it has buffered, and its receive buffer, and claims no storage until
    /// then. The budget of its message is retired, since handling is not clocked, and `submit_recv` stamps a fresh one
    /// as the read goes on, so only the peer's own time counts.
    #[cfg(feature = "net-server")]
    pub(super) fn hold_back(&mut self, slot: u32) -> errno::Result<bool> {
        if self.held_turn == Some(slot) {
            self.held_turn = None;
            return Ok(false);
        }
        if !self.table.conn(slot).read_held {
            let Some(pool) = self.body_pool.as_ref() else {
                return Ok(false);
            };
            let mut pool = pool.borrow_mut();
            if pool.may_go() {
                return Ok(false);
            }
            let read = crate::net::core::bodypool::HeldBack::Read {
                slot,
                generation: self.table.generation(slot),
            };
            pool.hold_back(read);
            drop(pool);
            self.table.conn_mut(slot).read_held = true;
        }
        self.retire_receipt(slot);
        Ok(true)
    }
}
