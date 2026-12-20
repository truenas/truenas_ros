//! The executor under on-loop tasks: completion slots and join handles, the scoped pointer a poll parks its facade in,
//! the task table with its run queue, and the drain pass. A host hands each poll its facade through [`TaskHost`].

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::ptr::NonNull;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use crate::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use crate::sync::{Arc, Mutex};
use crate::uring::wake::LoopShared;

// ---- completion slots -----------------------------------------------------

/// One completion slot: filled at most once by a [`Fire`], read at most once by its future.
enum SlotState<V> {
    /// Unfired; the waker parked by the most recent poll, if any.
    Pending(Option<Waker>),
    /// A staged reason sink's refusal, parked until the callback route settles it, since a real completion supersedes
    /// it and the callback dropping unfired adopts it. **Do not settle `Ready` straight from the sink**, or a refusal
    /// from another submission answers for an op still in flight, and its real completion (a fresh `File` included) is
    /// dropped.
    Refused(V, Option<Waker>),
    /// Fired; the next poll takes it.
    Ready(V),
    /// The callback was dropped unfired (a refused submission, or teardown): resolve rather than pend forever.
    Gone,
    /// Read; nothing left. A poll after readiness resolves as [`Gone`] rather than parking a waker nothing will ever
    /// wake.
    Spent,
}

pub(crate) struct Slot<V>(RefCell<SlotState<V>>);

impl<V> Slot<V> {
    pub(crate) fn new() -> Rc<Slot<V>> {
        Rc::new(Slot(RefCell::new(SlotState::Pending(None))))
    }

    /// A slot born resolved-as-gone: teardown took the submission, and there is nothing to say about it beyond that.
    pub(crate) fn gone() -> Rc<Slot<V>> {
        Rc::new(Slot(RefCell::new(SlotState::Gone)))
    }

    /// A slot born already holding `v`, for an answer settled before any op could exist - see `uring_fs::task`'s
    /// `no_facade`.
    pub(crate) fn ready(v: V) -> Rc<Slot<V>> {
        Rc::new(Slot(RefCell::new(SlotState::Ready(v))))
    }

    /// Fill through the callback route (`None` = the callback dropped unfired) and wake whoever parked.
    pub(crate) fn fill(&self, landed: Option<V>) {
        let woken = {
            let mut s = self.0.borrow_mut();
            let (next, waker) = match (std::mem::replace(&mut *s, SlotState::Spent), landed) {
                // A real answer is final, and a taken slot stays taken.
                (cur @ (SlotState::Ready(_) | SlotState::Spent), _) => {
                    *s = cur;
                    return;
                }
                // `Gone` is not final: a refused submission drops its callback (which lands as `Gone`) and reports its
                // errno through the waiter's sink, in either order, and the errno is the better answer.
                (SlotState::Gone, Some(v)) => (SlotState::Ready(v), None),
                (SlotState::Gone, None) => {
                    *s = SlotState::Gone;
                    return;
                }
                // The callback route settles a parked refusal: a real completion supersedes it - the op the caller
                // awaited answers for itself - and the callback dropping unfired adopts it.
                (SlotState::Refused(_, w), Some(v)) => (SlotState::Ready(v), w),
                (SlotState::Refused(r, w), None) => (SlotState::Ready(r), w),
                (SlotState::Pending(w), Some(v)) => (SlotState::Ready(v), w),
                (SlotState::Pending(w), None) => (SlotState::Gone, w),
            };
            *s = next;
            waker
        };
        if let Some(w) = woken {
            w.wake();
        }
    }

    /// Park a staged reason sink's refusal (see [`SlotState::Refused`]). The first refusal wins, and a slot already
    /// `Gone` takes the reason at once, the callback route having ended.
    pub(crate) fn fill_refused(&self, v: V) {
        let mut s = self.0.borrow_mut();
        match &*s {
            SlotState::Pending(_) => {
                let SlotState::Pending(w) = std::mem::replace(&mut *s, SlotState::Spent) else {
                    unreachable!("matched Pending above");
                };
                *s = SlotState::Refused(v, w);
            }
            SlotState::Gone => *s = SlotState::Ready(v),
            SlotState::Refused(..) | SlotState::Ready(_) | SlotState::Spent => {}
        }
    }

    /// Fill as [`fill`](Self::fill) does, or hand `v` back when the future was dropped first.
    #[cfg(feature = "net-client-async")]
    pub(crate) fn try_fill(&self, v: V) -> Result<(), V> {
        if matches!(&*self.0.borrow(), SlotState::Spent) {
            return Err(v);
        }
        self.fill(Some(v));
        Ok(())
    }

    /// Take a value that landed and that no poll has taken.
    #[cfg(feature = "net-client-async")]
    pub(crate) fn take_landed(&self) -> Option<V> {
        let mut s = self.0.borrow_mut();
        match std::mem::replace(&mut *s, SlotState::Spent) {
            SlotState::Ready(v) => Some(v),
            other => {
                *s = other;
                None
            }
        }
    }

    /// Give up on the outcome, for a future dropped before it resolved, so a later fill wakes no one and drops what it
    /// lands.
    pub(crate) fn abandon(&self) {
        // Bound rather than dropped in place, so the old state's destructor runs after the borrow is released.
        let _old = std::mem::replace(&mut *self.0.borrow_mut(), SlotState::Spent);
    }

    #[inline]
    pub(crate) fn poll_take(&self, cx: &mut Context<'_>) -> Poll<Took<V>> {
        let mut s = self.0.borrow_mut();
        match std::mem::replace(&mut *s, SlotState::Spent) {
            SlotState::Ready(v) => Poll::Ready(Took::Value(v)),
            SlotState::Gone => Poll::Ready(Took::Gone),
            SlotState::Spent => Poll::Ready(Took::Spent),
            SlotState::Pending(_) => {
                *s = SlotState::Pending(Some(cx.waker().clone()));
                Poll::Pending
            }
            SlotState::Refused(v, _) => {
                *s = SlotState::Refused(v, Some(cx.waker().clone()));
                Poll::Pending
            }
        }
    }
}

/// What a poll took out of a slot. Three outcomes, because the two empty ones need different answers: nothing ever
/// landed, against an earlier poll having taken what did.
pub(crate) enum Took<V> {
    Value(V),
    /// The filler was dropped unfired - a refused submission with no reason to report, or teardown.
    Gone,
    /// A previous poll took the outcome. A slot is not a broadcast.
    Spent,
}

/// The filling half of a slot: firing consumes it; dropping it unfired fills [`SlotState::Gone`], so the future
/// resolves either way.
pub(crate) struct Fire<V>(pub(crate) Option<Rc<Slot<V>>>);

impl<V> Fire<V> {
    pub(crate) fn fire(mut self, v: V) {
        if let Some(s) = self.0.take() {
            s.fill(Some(v));
        }
    }
}

impl<V> Drop for Fire<V> {
    fn drop(&mut self) {
        if let Some(s) = self.0.take() {
            s.fill(None);
        }
    }
}

/// Why a task, or a job that a loop offloaded, produced no output.
#[derive(Debug)]
#[non_exhaustive]
pub enum JoinError {
    /// The task or the job panicked. The payload is what it unwound with, as [`catch_unwind`](std::panic::catch_unwind)
    /// yields it.
    ///
    /// **Keep panic-on-drop guards out of task state.** The poll's unwind drops the future's state, and a `Drop` that
    /// panics during an unwind aborts the process before any guard in this crate can run.
    Panic(Box<dyn std::any::Any + Send>),
    /// The task or the job produced no output and never will, since it was dropped at teardown, or a task handle's
    /// `spawn` called out of turn in a release build never ran its body. A job's future answers it too when it is
    /// polled again after it resolved.
    Dropped,
    /// This handle already yielded the task's output, so the caller polled a resolved handle.
    Consumed,
    /// No worker thread could take a client loop's job, so it never ran. The loop does not run it on its own thread,
    /// where a job that blocks would stall everything else on the loop.
    Refused,
}

impl std::fmt::Display for JoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JoinError::Panic(_) => f.write_str("the task or the job panicked"),
            JoinError::Dropped => f.write_str("the task or the job produced no output and never will"),
            JoinError::Consumed => f.write_str("this join handle was already consumed"),
            JoinError::Refused => f.write_str("no worker thread could take the job"),
        }
    }
}

impl std::error::Error for JoinError {}

/// A spawned task's output, as a future.
///
/// Resolves `Ok` with what the task returned, [`JoinError`] when it produced nothing, and [`JoinError::Consumed`] when
/// polled again. Dropping the handle detaches, and the task runs to completion with its output dropped unread. **A
/// detached task's panic has no programmatic recipient** beyond the default panic hook, so keep the handle for work
/// whose failure has to be acted on.
pub struct JoinHandle<T>(pub(crate) Rc<Slot<Result<T, JoinError>>>);

impl<T> std::fmt::Debug for JoinHandle<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinHandle").finish_non_exhaustive()
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = Result<T, JoinError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<T, JoinError>> {
        self.0.poll_take(cx).map(|took| match took {
            Took::Value(out) => out,
            Took::Gone => Err(JoinError::Dropped),
            Took::Spent => Err(JoinError::Consumed),
        })
    }
}

/// Box a task whose future `body` builds, answering the future the table polls, the sink that answers the task's
/// handle when a poll unwinds, and that handle. `body` runs inside the first poll.
pub(crate) fn boxed_task<B, Fut, T>(body: B) -> (Pin<Box<dyn Future<Output = ()>>>, PanicSink, JoinHandle<T>)
where
    B: FnOnce() -> Fut + 'static,
    Fut: Future<Output = T> + 'static,
    T: 'static,
{
    let slot = Slot::new();
    let fire = Fire(Some(Rc::clone(&slot)));
    // Type-erased so the entry, which cannot name `T`, can still answer this handle when its poll unwinds.
    let panicked: PanicSink = {
        let slot = Rc::clone(&slot);
        Box::new(move |payload| {
            slot.fill(Some(Err(JoinError::Panic(payload))));
        })
    };
    let task: Pin<Box<dyn Future<Output = ()>>> = Box::pin(async move {
        let fut = body();
        fire.fire(Ok(fut.await));
    });
    (task, panicked, JoinHandle(slot))
}

// ---- the scoped pointer a poll parks its facade in ------------------------

std::thread_local! {
    /// Set while a [`Tasks`] table is dropping the futures still parked in it, so a destructor that reaches a task's
    /// handle (`TaskFs`, `TaskLoop`) is answered rather than asserted at. See [`Tasks::drop`].
    static TEARDOWN: Cell<bool> = const { Cell::new(false) };
}

/// Restore [`TEARDOWN`] on scope exit, a panic included.
struct RestoreTeardown(bool);

impl Drop for RestoreTeardown {
    fn drop(&mut self) {
        TEARDOWN.with(|c| c.set(self.0));
    }
}

/// Whether a [`Tasks`] table is dropping its pending futures right now.
pub(crate) fn tearing_down() -> bool {
    TEARDOWN.with(|c| c.get())
}

/// The cell a scoped pointer parks in.
pub(crate) type ParkCell<T> = std::thread::LocalKey<Cell<Option<NonNull<T>>>>;

/// Restore a park cell on scope exit, a panic included: a panicking task unwinds through the host loop, and the cell
/// must not keep naming a facade that died with this frame.
struct Restore<T: ?Sized + 'static>(&'static ParkCell<T>, Option<NonNull<T>>);

impl<T: ?Sized + 'static> Drop for Restore<T> {
    fn drop(&mut self) {
        self.0.with(|c| c.set(self.1));
    }
}

/// Park `ptr` in `cell` for the dynamic extent of `f`.
///
/// Generic over the parked type so the protocol can be exercised without an io_uring ring: every test that reaches it
/// through `FsConn` builds a real one, and Miri aborts on `io_uring_setup` rather than taking the skip path, which
/// would leave the only `unsafe` in this module unvalidated by it.
pub(crate) fn park_in<T: ?Sized + 'static, R>(cell: &'static ParkCell<T>, ptr: NonNull<T>, f: impl FnOnce() -> R) -> R {
    let _restore = Restore(cell, cell.with(|c| c.replace(Some(ptr))));
    f()
}

/// Reach whatever `cell` holds, for the extent of `f`. `None` when nothing is parked.
///
/// **The pointer is taken for the call**, so a nested reach finds an empty cell rather than deriving a second live
/// `&mut` to the same value, and the guard puts it back however `f` ends.
///
/// **`T` must not carry a lifetime, and this does not check it.** The bound is `T: 'static`, which `FsConn<'static>`
/// satisfies, so `f` here may be instantiated at a single concrete lifetime and can return a borrow that outlives the
/// value. `uring_fs::task`'s `with_conn` is what makes the facade safe, by taking `impl FnOnce(&mut FsConn<'_>) -> R` -
/// which desugars higher-ranked - and every reach of its `CURRENT` goes through it. Reaching the cell directly is a
/// use-after-free from safe code.
pub(crate) fn reach_in<T: ?Sized + 'static, R>(cell: &'static ParkCell<T>, f: impl FnOnce(&mut T) -> R) -> Option<R> {
    cell.with(|c| {
        let ptr = c.take()?;
        let _restore = Restore(cell, Some(ptr));
        // SAFETY: `ptr` was parked by `park_in` around a call that is still on this thread's stack, so the value it
        // names outlives this borrow; the `take` above makes this the only live reference derived from it, and `f` is
        // generic over the borrow's lifetime so the reference cannot escape.
        let val = unsafe { &mut *ptr.as_ptr() };
        Some(f(val))
    })
}

/// Park `host` itself in `cell`, as `dyn Any`, for the extent of `f`, for a host that is its own facade.
///
/// `H: Any` is `'static` with no lifetime erased, so [`reach_any`] can hand it to safe code. Fill the cell only through
/// here, since a pointer parked another way can name a type whose lifetime was erased to park it.
pub(crate) fn park_any<H: Any, R>(cell: &'static ParkCell<dyn Any>, host: &mut H, f: impl FnOnce() -> R) -> R {
    let any: &mut (dyn Any + 'static) = host;
    park_in(cell, NonNull::from(any), f)
}

/// Reach the host that [`park_any`] parked in `cell`, for the extent of `f`. `None` when nothing is parked, and when
/// the host there is not an `H`.
pub(crate) fn reach_any<H: Any, R>(cell: &'static ParkCell<dyn Any>, f: impl FnOnce(&mut H) -> R) -> Option<R> {
    reach_in(cell, |any| any.downcast_mut::<H>().map(f)).flatten()
}

// ---- the task table and its run queue -------------------------------------

/// A task's slot and the incarnation of it this handle names.
///
/// Not packed into a `u64`, since no task id reaches `user_data`, and a `Waker` is exactly the long-retained handle a
/// full-width generation keeps from aliasing a later task (see [`SlotEntry`](crate::uring::slots::SlotEntry)).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct TaskId {
    pub(crate) idx: u32,
    pub(crate) generation: u64,
}

/// What a waker reaches: the run queue, its emptiness hint, and the loop's wake eventfd for an off-loop wake.
pub(crate) struct RunShared {
    /// Woken task ids, in wake order.
    pub(crate) queue: Mutex<VecDeque<TaskId>>,
    /// Queue-length hint, so the per-completion drain check is one relaxed load instead of a lock acquisition.
    pub(crate) ready: AtomicUsize,
    /// Set for the extent of a [`drain`] pass, so a wake inside a pass leaves the poke to it. Written only through
    /// [`RunShared::begin_pass`] and [`PassGuard`].
    ///
    /// **Every access is the loop thread's, so all three are `Relaxed` and no ordering is claimed.** The one read
    /// ([`wake_task`]) sits behind `off_loop() ||`, which keeps an off-loop waker from reaching it. A change that lets
    /// another thread read this flag must bring the ordering *and* a loom model with it.
    draining: AtomicBool,
    /// The loop's shared flags and wake eventfd.
    pub(crate) wake: Arc<LoopShared>,
    /// The loop thread, recorded at first spawn.
    #[cfg(not(loom))]
    loop_thread: std::thread::ThreadId,
    /// The model's stand-in for the thread check. Keep it settable, since a value fixed at `true` would leave the
    /// on-loop branch of [`wake_task`] unreachable from every model.
    #[cfg(loom)]
    model_off_loop: bool,
}

impl RunShared {
    /// Mark a drain pass live, answering what was there before so [`PassGuard`] can put it back.
    ///
    /// A nested pass must not un-mark the outer one, or the outer pass's remaining deliveries poke the loop for work it
    /// is about to do.
    fn begin_pass(&self) -> bool {
        self.draining.swap(true, Ordering::Relaxed)
    }

    /// Whether the caller is off the loop thread. Under loom there is no thread identity to read, so a model states
    /// which side it is exercising; both are modelled.
    fn off_loop(&self) -> bool {
        #[cfg(loom)]
        {
            self.model_off_loop
        }
        #[cfg(not(loom))]
        {
            std::thread::current().id() != self.loop_thread
        }
    }

    /// Pop the next woken task id, if any.
    ///
    /// The count is **published from under the lock**, never adjusted by a delta. A delta drifts whenever a push and
    /// its count land apart, and a nested pass can spend count an outer pass's budget was sampled from, so the
    /// subtraction that finds nothing left wraps to `usize::MAX`, which [`drain`] samples as the entry bound that
    /// returns this thread to the ring. Storing the length the lock holder can see cannot wrap and cannot contradict a
    /// push it already observed.
    pub(crate) fn take_ready(&self) -> Option<TaskId> {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let id = q.pop_front()?;
        self.ready.store(q.len(), Ordering::Release);
        Some(id)
    }
}

/// One task's waker target. [`std::task::Wake`] wants `std::sync::Arc` specifically, so that is what holds it; the
/// fields go through `crate::sync` like every cross-thread protocol here, so the loom models can drive [`wake_task`]
/// itself.
pub(crate) struct TaskWake {
    pub(crate) id: TaskId,
    /// Wake-dedup edge: set by the wake that enqueues, cleared by [`poll_window`] just before the task runs.
    pub(crate) queued: AtomicBool,
    pub(crate) run: Arc<RunShared>,
}

impl std::task::Wake for TaskWake {
    fn wake(self: std::sync::Arc<Self>) {
        wake_task(&self);
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        wake_task(self);
    }
}

/// Wake one task: enqueue its id exactly once per wake edge, and poke the loop unless a drain pass is already running
/// to collect it. Returns whether this call enqueued (a dedup-skipped wake returns `false`).
///
/// **The discriminant is whether a pass is running, not which thread the wake came from.** An on-loop wake outside a
/// pass is otherwise scheduled by nothing, and the `queued` edge then latches, so the task is unreachable for good.
/// Push under the lock, then poke, as `finish_offload` does, or the loop can wake, find nothing and park again. A
/// skipped wake is covered by a poll of this task that starts after this call returns.
pub(crate) fn wake_task(w: &TaskWake) -> bool {
    if w.queued.swap(true, Ordering::AcqRel) {
        return false;
    }
    {
        let mut q = w.run.queue.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(w.id);
        // Published from under the lock, so the count can never disagree with a push the lock holder has already made -
        // see `take_ready`.
        w.run.ready.store(q.len(), Ordering::Release);
    }
    if w.run.off_loop() || !w.run.draining.load(Ordering::Relaxed) {
        w.run.wake.wake.poke();
    }
    true
}

/// Run one poll inside the task's window. The dedup edge clears strictly *before* `poll`, so a wake landing mid-poll
/// enqueues a fresh pass instead of vanishing into a poll already past the state it announced.
///
/// **A swap, not a store, because this is the acquire half of the dedup edge.** A deduped wake takes no lock, so the
/// swap is all that orders what the waker published before waking. No in-tree waker leaves the loop thread, but the
/// public [`Waker`] surface allows an off-loop one. **The Miri lane owns this edge**
/// (`miri_a_deduped_wake_publishes_what_it_wrote`), since x86's TSO hides a weakened spelling from native runs, so do
/// not retire that lane.
pub(crate) fn poll_window<R>(w: &TaskWake, poll: impl FnOnce() -> R) -> R {
    w.queued.swap(false, Ordering::AcqRel);
    poll()
}

/// Answers a task's [`JoinHandle`] when its poll unwinds; type-erased because the table cannot name a task's output
/// type.
pub(crate) type PanicSink = Box<dyn FnOnce(Box<dyn std::any::Any + Send>)>;

pub(crate) struct TaskEntry<M> {
    fut: Pin<Box<dyn Future<Output = ()>>>,
    on_panic: Option<PanicSink>,
    /// What the host builds the task's facade from ([`TaskHost::with_facade`]).
    meta: M,
    wake: std::sync::Arc<TaskWake>,
    waker: Waker,
}

pub(crate) struct TaskSlot<M> {
    /// Bumped at retire, so a stale waker's id misses and its wake is inert - the run queue may hold ids for tasks
    /// already gone.
    generation: u64,
    /// `None` while free *or* while the entry is out being polled; the free list is what distinguishes the two.
    pub(crate) entry: Option<TaskEntry<M>>,
}

/// The reactor's tasks, each with the `M` its [`TaskHost`] keeps. A field of each host (`FsCore`, `ClientLoop`), so
/// every host that fires callbacks can drain the woken ones with the same borrows.
pub(crate) struct Tasks<M> {
    pub(crate) slots: Vec<TaskSlot<M>>,
    pub(crate) free: Vec<u32>,
    /// Live tasks - inserted, not yet retired. Shared with an embedding host so its drain can see work a connection
    /// table cannot: a task can be pending with no connection and no op in flight, which is invisible to a check that
    /// counts connections.
    pub(crate) live: Rc<Cell<usize>>,
    /// Lazily built at the first spawn: the queue needs the engine's wake eventfd, which `FsCore::new` does not see.
    pub(crate) run: Option<Arc<RunShared>>,
}

impl<M> Drop for Tasks<M> {
    /// Drop the still-pending futures inside a [`TEARDOWN`] mark.
    ///
    /// A destructor here runs with no poll on the stack, so a submit-on-drop guard reaches its task's handle with
    /// nothing parked. That is the documented teardown, not misuse, and an assert there would be a second panic that
    /// aborts a teardown which is itself an unwind. Parking a facade is not possible, since `tasks` is the last field
    /// of its host and what a facade borrows has dropped before it. Each task drops under its own guard, and a payload
    /// goes to its join handle as [`poll_one`] does.
    fn drop(&mut self) {
        let _restore = RestoreTeardown(TEARDOWN.with(|c| c.replace(true)));
        // Explicit, because the field's own drop glue runs *after* this returns - by then the mark is cleared.
        for slot in &mut self.slots {
            let Some(mut entry) = slot.entry.take() else {
                continue;
            };
            // Held back so the sink survives its own entry's unwind, and dropped unfired otherwise - the future's
            // `Fire` has already answered the handle by then.
            let sink = entry.on_panic.take();
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(entry)));
            if let (Err(payload), Some(sink)) = (unwound, sink) {
                // Guarded on the same rule as `poll_one`'s: filling a detached handle's slot releases the last share of
                // it, so the payload's own disposal must not unwind either.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(payload)));
            }
        }
    }
}

impl<M> Tasks<M> {
    pub(crate) fn new() -> Tasks<M> {
        Tasks {
            slots: Vec::new(),
            free: Vec::new(),
            live: Rc::new(Cell::new(0)),
            run: None,
        }
    }

    pub(crate) fn insert(
        &mut self,
        shared: &Arc<LoopShared>,
        meta: M,
        fut: Pin<Box<dyn Future<Output = ()>>>,
        on_panic: PanicSink,
    ) -> TaskId {
        let run = self.run.get_or_insert_with(|| {
            Arc::new(RunShared {
                queue: Mutex::new(VecDeque::new()),
                ready: AtomicUsize::new(0),
                draining: AtomicBool::new(false),
                wake: Arc::clone(shared),
                // The first spawn happens on the loop thread (spawns come through a facade, and facades exist only
                // there), so this records the loop.
                #[cfg(not(loom))]
                loop_thread: std::thread::current().id(),
                #[cfg(loom)]
                model_off_loop: false,
            })
        });
        let idx = self.free.pop().unwrap_or_else(|| {
            self.slots.push(TaskSlot {
                generation: 0,
                entry: None,
            });
            (self.slots.len() - 1) as u32
        });
        let id = TaskId {
            idx,
            generation: self.slots[idx as usize].generation,
        };
        let wake = std::sync::Arc::new(TaskWake {
            id,
            queued: AtomicBool::new(false),
            run: Arc::clone(run),
        });
        let waker = Waker::from(std::sync::Arc::clone(&wake));
        self.live.set(self.live.get() + 1);
        self.slots[idx as usize].entry = Some(TaskEntry {
            fut,
            on_panic: Some(on_panic),
            meta,
            wake,
            waker,
        });
        id
    }

    /// A handle on the live-task count, for a host whose drain must wait for tasks as well as connections.
    pub(crate) fn gauge(&self) -> Rc<Cell<usize>> {
        Rc::clone(&self.live)
    }

    /// Take the entry out for a poll; `None` for a stale id (the task retired and its slot moved on) or one already
    /// out.
    fn take_if(&mut self, id: TaskId) -> Option<TaskEntry<M>> {
        let s = self.slots.get_mut(id.idx as usize)?;
        if s.generation != id.generation {
            return None;
        }
        s.entry.take()
    }

    /// Re-enqueue `id` when its slot is the live tenant but currently out for a poll. A retired slot fails the
    /// generation test (`retire` bumps it) and a free slot cannot match a minted id, so this fires only for the
    /// mid-poll case.
    fn requeue_if_busy(&self, id: TaskId) {
        let busy = self
            .slots
            .get(id.idx as usize)
            .is_some_and(|s| s.generation == id.generation && s.entry.is_none());
        if !busy {
            return;
        }
        let Some(run) = self.run.as_ref() else {
            return;
        };
        let mut q = run.queue.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(id);
        run.ready.store(q.len(), Ordering::Release);
    }

    fn put_back(&mut self, idx: u32, entry: TaskEntry<M>) {
        self.slots[idx as usize].entry = Some(entry);
    }

    fn retire(&mut self, idx: u32) {
        self.live.set(self.live.get().saturating_sub(1));
        let s = &mut self.slots[idx as usize];
        debug_assert!(s.entry.is_none(), "retiring a task still in its slot");
        s.generation = s.generation.wrapping_add(1);
        self.free.push(idx);
    }
}

/// What the drain pass needs from the host that runs it: the task table, and the facade each poll submits through.
pub(crate) trait TaskHost {
    /// What the table keeps per task for [`with_facade`](Self::with_facade).
    type Meta: Copy;
    /// The rest of what a facade borrows. It travels beside the host rather than inside a struct with it, so that
    /// each reaches the pass as an argument of its own and keeps the `noalias` of one.
    type Ctx;

    fn tasks(&mut self) -> &mut Tasks<Self::Meta>;

    /// Run `poll` with a fresh facade for task `id` parked where the task can reach it.
    fn with_facade<R>(&mut self, ctx: &mut Self::Ctx, meta: Self::Meta, id: TaskId, poll: impl FnOnce() -> R) -> R;
}

/// Puts the drain-pass mark back however the pass ends, an unwinding poll included: a flag left set would silence every
/// later wake's poke, and a flag cleared by a *nested* pass would put the outer pass's remaining deliveries back to
/// poking. See [`RunShared::begin_pass`].
struct PassGuard(Arc<RunShared>, bool);

impl Drop for PassGuard {
    fn drop(&mut self) {
        self.0.draining.store(self.1, Ordering::Relaxed);
    }
}

/// Run one delivery point's callbacks inside a drain pass, then poll the tasks they woke.
///
/// **The mark and the drain are one call because they are one invariant**, since a delivery point that marked a pass
/// and did not drain would swallow the wake. Marking *before* the callbacks lets a completion that wakes its task skip
/// the eventfd write, CQE and re-arm the callback form never pays.
pub(crate) fn in_pass<H: TaskHost>(host: &mut H, ctx: &mut H::Ctx, deliver: impl FnOnce(&mut H, &mut H::Ctx)) {
    // Without `ManuallyDrop`, an unwind out of the `tasks` call would have to drop `deliver`. The drop flag for that
    // makes every pass copy `deliver` before it calls it.
    let deliver = std::mem::ManuallyDrop::new(deliver);
    // `None` where the reactor has never spawned a task, and there no task wake can arrive. One clone, not a clone per
    // guard: this runs once per CQE in both hosts, and the `Arc` is genuinely cross-thread, so a redundant refcount
    // pair here is two locked RMWs on the delivery hot path - the same cost the poll loop avoids by caching its waker.
    let _pass = host.tasks().run.clone().map(|run| {
        let prev = run.begin_pass();
        PassGuard(run, prev)
    });
    std::mem::ManuallyDrop::into_inner(deliver)(host, ctx);
    drain(host, ctx);
}

/// Poll woken tasks, each with a fresh owner-scoped facade, bounded to what was queued when the pass began, so a task
/// that re-wakes itself waits for the next pass and the ring is not starved. Work left behind the bound pokes the
/// loop's wake eventfd, since a wake with nothing left in flight would otherwise wait on a completion that never comes.
pub(crate) fn drain<H: TaskHost>(host: &mut H, ctx: &mut H::Ctx) {
    let Some(run) = host.tasks().run.clone() else {
        return;
    };
    let mut budget = run.ready.load(Ordering::Acquire);
    if budget == 0 {
        return;
    }
    let prev = run.begin_pass();
    let _pass = PassGuard(run, prev);
    while budget > 0 {
        let Some(id) = host.tasks().run.as_ref().and_then(|r| r.take_ready()) else {
            return;
        };
        budget -= 1;
        poll_one(host, ctx, id);
    }
    if let Some(run) = host.tasks().run.as_ref()
        && run.ready.load(Ordering::Acquire) != 0
    {
        // An on-loop poke. The pushes are this thread's and already made, the eventfd counts, and the hosts keep its
        // READ armed, so the next wait completes at once and the leftover runs.
        run.wake.wake.poke();
    }
}

/// Poll one task. The entry is held out of the table for the poll, so
/// the facade the task submits through can borrow the tables freely;
/// a task that completes retires its slot, one that pends goes back.
pub(crate) fn poll_one<H: TaskHost>(host: &mut H, ctx: &mut H::Ctx, id: TaskId) {
    let idx = id.idx;
    let Some(mut entry) = host.tasks().take_if(id) else {
        // The slot's tenant is out being polled by a re-entrant drain. That poll already cleared the dedup edge, so
        // this id is the only record of the wake, and it goes back rather than being consumed.
        host.tasks().requeue_if_busy(id);
        return;
    };
    // Disjoint field borrows: the context reads the cached waker and the window reads the wake edge while the poll
    // borrows the future - no waker clone (and no refcount traffic) per poll.
    let mut cx = Context::from_waker(&entry.waker);
    // The entry is out of the table for the poll, so an unwinding future would otherwise leave the slot neither
    // occupied nor free, never reused, its generation never bumped, and `retire`'s own guard unable to see it.
    let poll = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let done = poll_window(&entry.wake, || {
            host.with_facade(ctx, entry.meta, id, || entry.fut.as_mut().poll(&mut cx))
        });
        // With the handle detached, the panic sink holds the last share of the output's slot, so releasing it runs the
        // output's destructor. Release it here under the guard, or a panicking `Drop` takes the reactor thread down.
        if done.is_ready() {
            drop(entry.on_panic.take());
        }
        done
    }));
    match poll {
        Ok(Poll::Ready(())) => host.tasks().retire(idx),
        Ok(Poll::Pending) => host.tasks().put_back(idx, entry),
        Err(payload) => {
            // Two guards, delivery first, as `Tasks::drop` does. Filling a detached handle's slot releases its last
            // share, so the payload's disposal must not unwind, and a guard shared with the future's destructors could
            // swallow `sink(payload)` and resolve the handle `Dropped` for work that panicked.
            let sink = entry.on_panic.take();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if let Some(sink) = sink {
                    sink(payload);
                }
            }));
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                drop(entry);
            }));
            host.tasks().retire(idx);
        }
    }
}

// loom models of the wake protocol, driving the shipping functions. Liveness models assert delivery counts, which stay
// green under `Relaxed`, so `loom_a_deduped_wake_publishes_what_it_wrote` carries a payload across the edge. A new
// ordering site needs a model of that second kind.
#[cfg(all(test, loom))]
mod loom_tests;

// ---- tests ----------------------------------------------------------------

#[cfg(all(test, not(loom)))]
mod tests;
