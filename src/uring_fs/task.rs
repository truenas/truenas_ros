//! Awaitable operations and on-loop tasks over the callback facade.
//!
//! The callback facade stays the primitive. An op future is one submission whose delivery fills a slot instead of
//! running a chain, so the two styles compose, and submission stays the eager, on-ring path the callback form uses.
//! [`FsConn::fut`] wraps one submission, [`FsConn::offload_fut`] one offload, and [`FsConn::spawn`] starts a **task**,
//! a `'static` future polled inline on the loop thread through a [`TaskFs`]. "Poll" here is always [`Future::poll`],
//! never `poll(2)`.
//!
//! # Contract
//!
//! - **Submission is eager.** The op is in flight when [`FsConn::fut`] returns, polled or not. Dropping an [`FsFuture`]
//!   abandons the outcome and does not cancel the op.
//! - **A callback dropped unfired resolves the future** rather than leaving it pending. [`FsDone::was_refused`] says
//!   the errno is **this crate's**, so read it first, since `EBUSY` from a full op table is worth retrying and `EBUSY`
//!   from the kernel is not. A refusal **hands the payload back** ([`FsDone::into_bufs`]), and `ECANCELED` with
//!   `was_refused()` false means teardown alone.
//! - **A task's facade is a continuation facade**, fresh and owner-scoped for each poll. There is no external kill, so
//!   a task must end when its ops start failing or its source closes. A task whose awaits are all offloads sees
//!   neither, so it polls [`TaskFs::owner_is_gone`] and [`TaskFs::draining`] between awaits.
//! - **A task's facade carries no recv-buffer claim**, so [`pwritev2_from`](FsConn::pwritev2_from) from inside a task
//!   copies. Submit the write from the delivery's own callback and hand the [`FsFuture`] to the task to keep it
//!   zero-copy.
//! - **A panicking task is contained**, unwinding no further than the executor, and its [`JoinHandle`] answers
//!   [`JoinError::Panic`]. A callback that panics still takes the thread down.
//! - **A drain pass polls only what was queued when it began**, so a self-waking task cannot starve the ring. The task
//!   table and run queue are uncapped, so bound in-flight work at the request cap.

use std::cell::Cell;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::ptr::NonNull;
use std::rc::Rc;
use std::task::{Context, Poll};

use super::core::{FsConn, FsCore, FsDone, Owner, SinkInner};
use crate::errno::Errno;
use crate::uring::engine::Engine;
use crate::uring::task::{
    Fire, Slot, TaskHost, TaskId, Tasks, Took, boxed_task, park_in, poll_one, reach_in, tearing_down,
};
pub use crate::uring::task::{JoinError, JoinHandle};
pub(crate) use crate::uring::task::{drain, in_pass};

/// The boxed callback [`FsConn::fut`] hands its closure - pass it as any submit method's `on_done`. Dropping it unfired
/// resolves the future as `ECANCELED`, which is what a submit method's silent argument refusal turns into on this path.
pub type OnDone = Box<dyn FnOnce(FsDone, &mut FsConn<'_>)>;

/// The boxed callback [`FsConn::result_fut`] hands its closure - pass it as the `on_done` of any facade method whose
/// outcome is a [`crate::Result`] rather than an [`FsDone`] (the offload-backed metadata tails, and the two
/// directory-walk steps). Dropping it unfired resolves the future as `ECANCELED`, exactly as [`OnDone`] does.
pub type OnResult<T> = Box<dyn FnOnce(crate::Result<T>, &mut FsConn<'_>)>;

/// One submitted op's completion, as a future. Resolves to the same [`FsDone`] the callback form receives; a callback
/// dropped unfired resolves as a failed `ECANCELED` outcome instead of pending forever.
pub struct FsFuture(Rc<Slot<FsDone>>);

impl std::fmt::Debug for FsFuture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsFuture").finish_non_exhaustive()
    }
}

impl Future for FsFuture {
    type Output = FsDone;

    /// A second poll answers `ECANCELED` too, with [`FsDone::was_refused`] false, since polling a resolved future again
    /// is a caller bug.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<FsDone> {
        self.0.poll_take(cx).map(|took| match took {
            Took::Value(done) => done,
            Took::Gone | Took::Spent => FsDone::failed(Errno::ECANCELED),
        })
    }
}

/// One offloaded blocking job's outcome, as a future. Resolves to what the job returned; a delivery dropped unfired
/// resolves `ECANCELED`.
pub struct OffloadFuture<T>(Rc<Slot<crate::Result<T>>>);

impl<T> std::fmt::Debug for OffloadFuture<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OffloadFuture").finish_non_exhaustive()
    }
}

impl<T> Future for OffloadFuture<T> {
    type Output = crate::Result<T>;

    /// A second poll answers `ECANCELED` too; see [`FsFuture::poll`].
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<crate::Result<T>> {
        self.0.poll_take(cx).map(|took| match took {
            Took::Value(r) => r,
            Took::Gone | Took::Spent => Err(Errno::ECANCELED.into()),
        })
    }
}

// ---- the awaitable surface on the facade ----------------------------------

impl FsConn<'_> {
    /// Submit one op through `submit` and return its completion as a future. `submit` receives this facade and the
    /// boxed callback to pass as the op's `on_done`:
    ///
    /// ```no_run
    /// # use truenas_ros::uring_fs::{File, Personality, TaskFs};
    /// # async fn body(t: TaskFs, who: Personality, file: File) {
    /// let done = t.fut(|c, done| c.fsync(who, file.clone(), done)).await;
    /// let _ = done.result();
    /// # }
    /// ```
    ///
    /// Submission happens inside this call - the op is in flight when it returns, whether or not the future is ever
    /// polled - so two futures created back to back overlap on the ring. A `submit` that drops `on_done` without
    /// passing it anywhere resolves the future as `ECANCELED`.
    ///
    /// **`submit` submits exactly one op.** The reason sink staged here answers for the *first* submission the closure
    /// makes, and the future resolves with the outcome of the submission carrying `on_done`. Submit an extra op before
    /// or after the call, not inside it.
    pub fn fut(&mut self, submit: impl FnOnce(&mut FsConn<'_>, OnDone)) -> FsFuture {
        let slot = Slot::new();
        let fire = Fire(Some(Rc::clone(&slot)));
        // The sink carries why an op never reached the ring, which the callback form cannot say, since it drops
        // `on_done` for a full table, a refused argument and teardown alike.
        let reason = Rc::clone(&slot);
        // Saved and put back, because `submit` may itself contain a `fut`: assigning over the outer sink would leave
        // the outer op reporting teardown for its own refusal.
        let outer = self.stage_fail_sink(Rc::new(SinkInner::new(move |errno, bufs| {
            reason.fill_refused(FsDone::refused_with(errno, bufs));
        })));
        submit(self, Box::new(move |done, _conn| fire.fire(done)));
        // No submission armed the sink, so `submit` handed nothing to the core, as the facade's own argument checks do.
        // That is the defect the core reports as `EINVAL`.
        if !self.restore_fail_sink(outer) {
            slot.fill(Some(FsDone::refused_with(Errno::EINVAL, Vec::new())));
        }
        FsFuture(slot)
    }

    /// [`offload_result`](Self::offload_result) as a future: run `job` on the blocking pool and resolve with its result
    /// on-loop. The job contract is [`offload`](Self::offload)'s, unchanged - this is for the opcode-less blocking
    /// tail, never for an op the ring serves.
    pub fn offload_fut<T, J>(&mut self, job: J) -> OffloadFuture<T>
    where
        J: FnOnce() -> crate::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let slot = Slot::new();
        let fire = Fire(Some(Rc::clone(&slot)));
        self.offload_result(job, move |r, _conn| fire.fire(r));
        OffloadFuture(slot)
    }

    /// Submit one op through `submit` and return its outcome as a future, as [`fut`](Self::fut) does for the facade
    /// methods whose callback carries a [`crate::Result`] instead of an [`FsDone`] (both `fstatfs` forms, `flistxattr`,
    /// `fremovexattr`, the ZFS attribute pair, `copy_file_range`, and the `open_dir`/`next_batch` walk).
    ///
    /// ```no_run
    /// # use truenas_ros::uring_fs::{File, TaskFs};
    /// # async fn body(t: TaskFs, file: File) -> truenas_ros::Result<()> {
    /// let st = t.result_fut(|c, cb| c.fstatfs(file.clone(), cb)).await?;
    /// # let _ = st;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Submission is eager and one op per call, as for [`fut`](Self::fut). A refusal of `open_dir`'s ring `open`
    /// resolves with its errno, and a method delivered through the offload pool resolves `ECANCELED` on a refusal, as
    /// [`offload_fut`](Self::offload_fut) does.
    pub fn result_fut<T, S>(&mut self, submit: S) -> OffloadFuture<T>
    where
        S: FnOnce(&mut FsConn<'_>, OnResult<T>),
        T: 'static,
    {
        let slot = Slot::new();
        let fire = Fire(Some(Rc::clone(&slot)));
        let reason = Rc::clone(&slot);
        // A frame of its own, or a submission inside another future's `submit` would fill that future's slot with its
        // own refusal. An unarmed sink is ordinary here, since most of these methods never reach the op table.
        let outer = self.stage_fail_sink(Rc::new(SinkInner::new(move |errno, _bufs| {
            reason.fill_refused(Err(errno.into()));
        })));
        submit(self, Box::new(move |r, _conn| fire.fire(r)));
        self.restore_fail_sink(outer);
        OffloadFuture(slot)
    }

    /// Start a task: `body` builds the future from the [`TaskFs`] it will submit through, and the task is polled once
    /// inline before this returns, so its first ops are on the ring when the caller resumes. `body` itself runs inside
    /// that first poll, so it may submit while assembling the future.
    ///
    /// A task ends by returning, with no external kill (see the module's contract). The returned [`JoinHandle`]
    /// resolves with the task's output, and dropping it detaches, so it is not `#[must_use]`.
    pub fn spawn<F, Fut, T>(&mut self, body: F) -> JoinHandle<T>
    where
        F: FnOnce(TaskFs) -> Fut + 'static,
        Fut: Future<Output = T> + 'static,
        T: 'static,
    {
        // `body` runs inside the first poll, since a facade is parked only for the extent of a poll, and ops submitted
        // while assembling the future need one.
        let (task, panicked, handle) = boxed_task(move || body(TaskFs::new()));
        let (fs, eng, owner) = self.split();
        let id = fs.tasks.insert(&eng.shared, owner, task, panicked);
        poll_one(fs, eng, id);
        handle
    }

    /// Poll every task woken since the last delivery. The delivery points call this themselves; it exists for a
    /// callback that woke a task by hand - fed a queue the task awaits, say - and wants it run now rather than at the
    /// next completion.
    pub fn run_woken(&mut self) {
        let (fs, eng, _) = self.split();
        drain(fs, eng);
    }
}

// ---- the facade a task submits through ------------------------------------

std::thread_local! {
    /// The facade of the poll in progress, parked by [`with_current`] for [`TaskFs`] to reach. `None` outside a poll.
    static CURRENT: Cell<Option<NonNull<FsConn<'static>>>> =
        const { Cell::new(None) };

    /// Which task that poll is running. Set and cleared with [`CURRENT`], by [`with_current`] alone.
    ///
    /// A [`TaskFs`] is refused during any other task's poll. Without that, an op written in one task's terms is stamped
    /// another's owner, so the wrong connection's teardown sweep cancels it and the right one leaves its descriptor
    /// parked.
    static CURRENT_TASK: Cell<Option<TaskId>> = const { Cell::new(None) };
}

/// Restore [`CURRENT_TASK`] on scope exit, a panic included - the pair of `Restore` for the id that travels with the
/// parked facade.
struct RestoreTask(Option<TaskId>);

impl Drop for RestoreTask {
    #[inline]
    fn drop(&mut self) {
        CURRENT_TASK.with(|c| c.set(self.0));
    }
}

/// Park `conn`, and the id of the task it is being polled for, for the duration of `f`.
#[inline]
fn with_current<R>(conn: &mut FsConn<'_>, task: TaskId, f: impl FnOnce() -> R) -> R {
    // The lifetime is erased for storage only: the pointer is taken back out strictly inside `f`'s dynamic extent,
    // where `conn` is still exclusively this frame's.
    let ptr = NonNull::from(conn).cast::<FsConn<'static>>();
    let _task = RestoreTask(CURRENT_TASK.with(|c| c.replace(Some(task))));
    park_in(&CURRENT, ptr, f)
}

/// Reach the poll's parked facade **on behalf of `who`**. `None` outside a poll, and `None` when the running poll is
/// some other task's - a handle that left its body. The pointer is *taken* for the call, so a nested reach sees an
/// empty cell rather than a second `&mut` to the same facade.
fn with_conn<R>(who: Option<TaskId>, f: impl FnOnce(&mut FsConn<'_>) -> R) -> Option<R> {
    if who.is_none() || CURRENT_TASK.with(|c| c.get()) != who {
        return None;
    }
    // The `'static` in the cell is storage-only: `f` is generic over the facade's lifetime, so the reference cannot
    // escape it.
    reach_in(&CURRENT, f)
}

/// A task's handle to the facade of whichever poll is running it.
///
/// Handed to the task body by [`FsConn::spawn`], and its methods work only while that task is being polled. Calling one
/// out of turn, or from a handle moved into `'static` state and picked up during another task's poll, debug-asserts,
/// and in release it is refused as a submission that cannot happen. At teardown a destructor of the "submit on drop"
/// shape reaches it legitimately, and there the call is refused quietly.
pub struct TaskFs {
    /// `None` is unreachable - a body is built inside its own first poll - and fails every method closed if it ever is
    /// not.
    task: Option<TaskId>,
    _on_loop: PhantomData<Rc<()>>,
}

impl std::fmt::Debug for TaskFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskFs").finish_non_exhaustive()
    }
}

/// The slot a [`TaskFs`] call answers with when it cannot reach a facade. Teardown is [`Slot::gone`], `ECANCELED` with
/// `was_refused` false, the signal a consumer winds down on. Use out of turn is a caller's bug, and reporting it as
/// teardown would shut a healthy server down, so `refused` names the caller instead.
fn no_facade<V>(refused: impl FnOnce() -> V) -> Rc<Slot<V>> {
    if tearing_down() {
        Slot::gone()
    } else {
        Slot::ready(refused())
    }
}

impl TaskFs {
    fn new() -> TaskFs {
        TaskFs {
            task: CURRENT_TASK.with(|c| c.get()),
            _on_loop: PhantomData,
        }
    }

    /// [`FsConn::fut`] against the running poll's facade.
    ///
    /// Using this handle outside its own task's poll submits nothing and resolves `EINVAL` with [`FsDone::was_refused`]
    /// true; the same misuse at teardown resolves `ECANCELED` instead, which is this module's one meaning for "the
    /// reactor is going away".
    pub fn fut(&self, submit: impl FnOnce(&mut FsConn<'_>, OnDone)) -> FsFuture {
        match with_conn(self.task, |conn| conn.fut(submit)) {
            Some(f) => f,
            None => {
                debug_assert!(
                    tearing_down(),
                    "TaskFs::fut with no facade: outside its task's poll, or nested inside a call already holding it"
                );
                FsFuture(no_facade(|| FsDone::refused_with(Errno::EINVAL, Vec::new())))
            }
        }
    }

    /// [`FsConn::offload_fut`] against the running poll's facade.
    ///
    /// Misuse resolves `EINVAL` and teardown `ECANCELED`, as [`fut`](Self::fut) does - the errno is the whole
    /// distinction here, since a [`crate::Result`] carries no provenance bit.
    pub fn offload_fut<T, J>(&self, job: J) -> OffloadFuture<T>
    where
        J: FnOnce() -> crate::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        match with_conn(self.task, |conn| conn.offload_fut(job)) {
            Some(f) => f,
            None => {
                debug_assert!(
                    tearing_down(),
                    "TaskFs::offload_fut with no facade: outside its task's poll, or nested inside a call already holding it"
                );
                OffloadFuture(no_facade(|| Err(Errno::EINVAL.into())))
            }
        }
    }

    /// [`FsConn::result_fut`] against the running poll's facade.
    ///
    /// Misuse resolves `EINVAL` and teardown `ECANCELED`; see [`offload_fut`](Self::offload_fut).
    pub fn result_fut<T, S>(&self, submit: S) -> OffloadFuture<T>
    where
        S: FnOnce(&mut FsConn<'_>, OnResult<T>),
        T: 'static,
    {
        match with_conn(self.task, |conn| conn.result_fut(submit)) {
            Some(f) => f,
            None => {
                debug_assert!(
                    tearing_down(),
                    "TaskFs::result_fut with no facade: outside its task's poll, or nested inside a call already holding it"
                );
                OffloadFuture(no_facade(|| Err(Errno::EINVAL.into())))
            }
        }
    }

    /// [`FsConn::owner_is_gone`] against the running poll's facade - the wind-down signal for a task whose awaits never
    /// fail.
    ///
    /// A task awaiting only offloads never sees an op fail, so it would keep running for a dead connection and hold a
    /// graceful drain open. Poll this between awaits and return. With no facade (outside this task's poll, or nested
    /// inside a call already holding it) it answers the teardown state and **never guesses "gone"**, since a wrong
    /// `true` abandons work for a live connection.
    pub fn owner_is_gone(&self) -> bool {
        match with_conn(self.task, |conn| conn.owner_is_gone()) {
            Some(gone) => gone,
            None => {
                debug_assert!(
                    tearing_down(),
                    "TaskFs::owner_is_gone with no facade: outside its task's poll, or nested inside a call already holding it"
                );
                tearing_down()
            }
        }
    }

    /// [`FsConn::draining`] against the running poll's facade, the server-side half of the wind-down pair, which ends a
    /// task holding a graceful drain open from a connection that is fine. Never `true` on a standalone host. With no
    /// facade it answers the teardown state, as [`owner_is_gone`](Self::owner_is_gone) does.
    pub fn draining(&self) -> bool {
        match with_conn(self.task, |conn| conn.draining()) {
            Some(draining) => draining,
            None => {
                debug_assert!(
                    tearing_down(),
                    "TaskFs::draining with no facade: outside its task's poll, or nested inside a call already holding it"
                );
                tearing_down()
            }
        }
    }

    /// [`FsConn::spawn`] against the running poll's facade: the child task shares this task's owner and is polled once
    /// inline. The handle lets the spawning task await the child's output - two children spawned back to back run their
    /// ops concurrently, and awaiting both is a join.
    pub fn spawn<F, Fut, T>(&self, body: F) -> JoinHandle<T>
    where
        F: FnOnce(TaskFs) -> Fut + 'static,
        Fut: Future<Output = T> + 'static,
        T: 'static,
    {
        match with_conn(self.task, |conn| conn.spawn(body)) {
            Some(handle) => handle,
            None => {
                debug_assert!(
                    tearing_down(),
                    "TaskFs::spawn with no facade: outside its task's poll, or nested inside a call already holding it"
                );
                JoinHandle(Slot::gone())
            }
        }
    }
}

// ---- the executor's host --------------------------------------------------

/// The fs reactor hosts its tasks, and each poll runs against a fresh owner-scoped facade.
impl TaskHost for FsCore {
    type Meta = Owner;
    type Ctx = Engine;

    fn tasks(&mut self) -> &mut Tasks<Owner> {
        &mut self.tasks
    }

    #[inline]
    fn with_facade<R>(&mut self, eng: &mut Engine, owner: Owner, id: TaskId, poll: impl FnOnce() -> R) -> R {
        let mut conn = FsConn::new(self, eng, owner);
        with_current(&mut conn, id, poll)
    }
}

// ---- tests ----------------------------------------------------------------

#[cfg(all(test, not(loom)))]
mod tests;
