use super::*;

impl FsCore {
    // ---- off-loop offload: run a blocking job, deliver its result on-loop ----

    /// Register `deliver` (owner-scoped) for a new offload; returns its token.
    pub(super) fn register_offload(&mut self, owner: Owner, deliver: OffloadDeliver) -> u64 {
        let token = self.next_offload;
        self.next_offload = self.next_offload.wrapping_add(1);
        self.offload_reg.insert(
            token,
            OffloadEntry {
                owner,
                deliver,
                #[cfg(feature = "net-server")]
                lease: None,
            },
        );
        token
    }

    /// [`register_offload`](Self::register_offload) for a job that reads a leased recv buffer: `hold` is the job's
    /// share of the claim, kept with the continuation and dropped when the completion is taken.
    #[cfg(feature = "net-server")]
    pub(super) fn register_leased_offload(
        &mut self,
        owner: Owner,
        deliver: OffloadDeliver,
        hold: std::sync::Arc<LeaseHold>,
    ) -> u64 {
        let token = self.register_offload(owner, deliver);
        if let Some(e) = self.offload_reg.get_mut(&token) {
            e.lease = Some(hold);
        }
        token
    }

    /// A clone of the completion queue for a worker job to push its result onto.
    pub(super) fn completion_sink(&self) -> Arc<Mutex<VecDeque<PoolCompletion>>> {
        Arc::clone(&self.completions)
    }

    /// A clone of this reactor's shared offload pool, for minting an [`FsHandle`](super::FsHandle) that submits
    /// blocking work to the same pool off-loop.
    pub(crate) fn pool_handle(&self) -> Arc<SharedPool> {
        Arc::clone(&self.pool)
    }

    /// Queue `job` on this reactor's shared offload pool (spawned on first use) without waking a worker; the loop wakes
    /// the pool once per iteration ([`Self::flush_offloads`]). If a worker thread cannot be spawned the job runs inline
    /// rather than take the reactor down; see [`SharedPool::enqueue`].
    pub(super) fn submit_offload(&mut self, job: Box<dyn FnOnce() + Send>) {
        self.pool.enqueue(job);
        self.pending_offloads += 1;
    }

    /// Size the lookup lane. The host calls it before its loop runs, so the lane it replaces has spawned nothing.
    #[cfg(any(test, feature = "net-server"))]
    pub(crate) fn set_lookup_bounds(&mut self, bounds: OffloadBounds) {
        self.lookup = SharedPool::new(LOOKUP_WORKER, bounds);
    }

    /// Queue `job` on the lookup lane as [`Self::submit_offload`] queues on the file pool, or hand it back when the
    /// lane has no thread to run it ([`SharedPool::try_enqueue`]).
    pub(super) fn submit_lookup(&mut self, job: Job) -> Result<(), Job> {
        self.lookup.try_enqueue(job)?;
        self.pending_lookups += 1;
        Ok(())
    }

    /// Size the write lane, as [`Self::set_lookup_bounds`] sizes the lookup lane.
    #[cfg(any(test, feature = "net-server"))]
    pub(crate) fn set_write_bounds(&mut self, bounds: OffloadBounds) {
        self.write = SharedPool::new(WRITE_WORKER, bounds);
    }

    /// The write lane's bounds, for a test of where they came from.
    #[cfg(all(test, not(loom), feature = "net-server"))]
    pub(crate) fn write_bounds(&self) -> OffloadBounds {
        self.write.bounds()
    }

    /// Whether the write lane has a thread to take a write ([`SharedPool::ready`]), asked before the write's payload
    /// moves into its job.
    pub(super) fn write_ready(&self) -> bool {
        self.write.ready()
    }

    /// Queue `job` on the write lane, once [`Self::write_ready`] has said it may.
    pub(super) fn submit_write(&mut self, job: Job) {
        // `WRITE_FLOOR` and `ServerConfig::validate` keep the lane's floor at 1 or more. A lane that had a thread keeps
        // its floor, so the job is never handed back here.
        let _ = self.write.try_enqueue(job);
        self.pending_writes += 1;
    }

    /// Size the caller lane, as [`Self::set_lookup_bounds`] sizes the lookup lane.
    #[cfg(any(test, feature = "net-server"))]
    pub(crate) fn set_caller_bounds(&mut self, bounds: OffloadBounds) {
        self.caller = SharedPool::new(CALLER_WORKER, bounds);
    }

    /// The caller lane's bounds, for a test of where they came from.
    #[cfg(all(test, not(loom), feature = "net-server"))]
    pub(crate) fn caller_bounds(&self) -> OffloadBounds {
        self.caller.bounds()
    }

    /// Queue `job` on the caller lane, or hand it back, as [`Self::submit_lookup`] does.
    pub(super) fn submit_caller(&mut self, job: Job) -> Result<(), Job> {
        self.caller.try_enqueue(job)?;
        self.pending_callers += 1;
        Ok(())
    }

    /// Wake every pool for everything queued since the last flush, and return the soonest of their deadlines
    /// ([`WorkerPool::flush`]).
    ///
    /// The loop calls this every iteration right before it can block, and before its teardown drain, and bounds its
    /// sleep by the return (`Ring::submit_and_wait_for`), which also covers deadlines published by off-loop submitters
    /// ([`SharedPool::submit`]). An iteration that queued nothing skips the pool's lock until the deadline is due, and
    /// the deadline moves earlier only when the last claimed worker starts its job, so the check can run up to
    /// `OFFLOAD_WAKE_ALLOWANCE` late.
    ///
    /// [`WorkerPool::flush`]: crate::uring::offload_pool::WorkerPool::flush
    pub(crate) fn flush_offloads(&mut self) -> Option<std::time::Duration> {
        let file = std::mem::take(&mut self.pending_offloads);
        let lookups = std::mem::take(&mut self.pending_lookups);
        let writes = std::mem::take(&mut self.pending_writes);
        let callers = std::mem::take(&mut self.pending_callers);
        let file = flush_pool(&self.pool, file);
        let lookups = flush_pool(&self.lookup, lookups);
        let writes = flush_pool(&self.write, writes);
        let callers = flush_pool(&self.caller, callers);
        file.into_iter().chain(lookups).chain(writes).chain(callers).min()
    }

    /// Remove a **server-owned** extended attribute on the blocking pool, gated on the
    /// [`PrivilegedXattrs`](crate::uring_fs::PrivilegedXattrs) allowlist. Refuses anything unlisted with `EPERM`.
    ///
    /// io_uring has no remove opcode ([`remove_xattr_blocking`]), so the call runs on a pool thread under the reactor's
    /// own credentials, where the kernel cannot check it against a request identity. The allowlist keys the promotion
    /// on the name alone, as the `FSETXATTR` promotion in [`FsCore::submit_fd_meta`] is, so a caller can clear the
    /// metadata this reactor wrote and nothing else.
    pub(crate) fn remove_priv_xattr(&mut self, file: Arc<OwnedFd>, name: Cow<'static, CStr>, reply: ReplyTo) {
        if !self.priv_xattrs.permits(&name) {
            let _ = reply.send(FsOutcome::new(Err(Errno::EPERM), Vec::new(), None, None));
            return;
        }
        self.submit_offload(Box::new(move || {
            let raw = file.as_raw_fd();
            // SAFETY: the closure owns `file` for the syscall's duration, so `raw` is live; `name` is NUL-terminated.
            let res = retry_on_eintr(|| unsafe { libc::fremovexattr(raw, name.as_ptr()) }).map(|_| 0i32);
            let _ = reply.send(FsOutcome::new(res, Vec::new(), None, None));
        }));
    }

    /// Push every finished offload, paired with its owner and continuation, onto `out`. The caller fires each with a
    /// fresh owner-scoped [`FsConn`] once its borrow of the fs tables has ended (mirrors [`FsCore::on_cqe`]'s
    /// hand-back). Called from the loop's `TAG_WAKE` handler. The queue is swapped with a list kept for it, under the
    /// lock, so the workers' pushes and this drain keep the storage of both and a warm ring allocates neither.
    #[cfg_attr(not(feature = "net-server"), allow(dead_code))]
    pub(crate) fn take_pool_completions(&mut self, out: &mut Vec<PoolDelivery>) {
        // Every queued completion keeps its registry entry until it is taken here. An empty registry therefore means an
        // empty queue, and the drain, which runs at every wake, can skip the lock.
        if self.offload_reg.is_empty() {
            return;
        }
        {
            let mut q = self.completions.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::swap(&mut *q, &mut self.drained);
        }
        let mut drained = std::mem::take(&mut self.drained);
        for (token, any) in drained.drain(..) {
            if let Some(e) = self.offload_reg.remove(&token) {
                // The job is over, so its share of the recv claim ends here, on the reactor. The buffer surfaces only
                // from the last share, as in `on_cqe`.
                #[cfg(feature = "net-server")]
                if let Some(bid) = e
                    .lease
                    .and_then(std::sync::Arc::into_inner)
                    .and_then(|hold| hold.take_bid(&self.lease_returns))
                {
                    self.pool_releases.push(bid);
                }
                out.push((e.owner, e.deliver, any));
            }
        }
        self.drained = drained;
    }

    /// The finished offloads [`take_pool_completions`](Self::take_pool_completions) would push, in one list, for the
    /// tests.
    #[cfg(all(test, any(loom, feature = "net-server")))]
    pub(crate) fn pool_completions_for_test(&mut self) -> Vec<PoolDelivery> {
        let mut out = Vec::new();
        self.take_pool_completions(&mut out);
        out
    }

    /// Hand `release` each recv-pool buffer finished offload jobs, and shares dropped elsewhere, have released since
    /// the last call, for the net server to give back to its pool. Nothing on a host with no pool. The lists keep their
    /// storage, so a warm ring allocates nothing here.
    #[cfg(feature = "net-server")]
    pub(crate) fn release_pool_buffers(&mut self, mut release: impl FnMut(u16)) {
        self.pool_releases.drain(..).for_each(&mut release);
        self.lease_returns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .for_each(release);
    }

    /// The buffers [`release_pool_buffers`](Self::release_pool_buffers) would hand back, in one list, for the tests.
    #[cfg(all(test, feature = "net-server"))]
    pub(crate) fn take_pool_releases(&mut self) -> Vec<u16> {
        let mut out = Vec::new();
        self.release_pool_buffers(|bid| out.push(bid));
        out
    }

    /// The return road for a share minted against this core, the queue
    /// [`release_pool_buffers`](Self::release_pool_buffers) drains and the loop's wake.
    #[cfg(feature = "net-server")]
    pub(super) fn lease_returns(&self, wake: &Arc<crate::uring::wake::LoopShared>) -> LeaseReturns {
        LeaseReturns {
            queue: Arc::clone(&self.lease_returns),
            wake: Arc::clone(wake),
        }
    }
}

/// What a test makes each write of the write lane do. Empty outside tests, so a write carries nothing.
#[derive(Clone, Default)]
pub(crate) struct WriteSeam {
    #[cfg(test)]
    pub(crate) before: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) after: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) drop_fails: bool,
}

impl WriteSeam {
    pub(super) fn before_write(&self) {
        #[cfg(test)]
        if let Some(before) = &self.before {
            before();
        }
    }

    pub(super) fn after_post(&self) {
        #[cfg(test)]
        if let Some(after) = &self.after {
            after();
        }
    }

    pub(super) fn drop_fsetid(&self) -> Result<(), Errno> {
        #[cfg(test)]
        if self.drop_fails {
            return Err(Errno::EPERM);
        }
        crate::uring_fs::broker::drop_effective_fsetid()
    }
}

/// What a test makes a thread of the caller lane do. Empty outside tests.
#[derive(Clone, Copy, Default)]
pub(crate) struct CallerSeam {
    #[cfg(test)]
    pub(crate) unshare_fails: bool,
}

impl CallerSeam {
    pub(super) fn unshare_fs(self) -> std::io::Result<()> {
        #[cfg(test)]
        if self.unshare_fails {
            return Err(Errno::ENOMEM.into());
        }
        truenas_thread::unshare_fs()
    }
}
