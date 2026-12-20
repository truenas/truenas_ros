//! Tasks on the loop thread.
//!
//! [`ClientLoop::spawn`] starts a task, a `'static` future that the loop polls on its own thread, and the task reaches
//! the loop through the [`TaskLoop`] it is handed. A task awaits the future forms of the loop's operations, which the
//! operations' callbacks fill.
//!
//! - **A task ends by returning**, since nothing kills it, so a task must end when its operations start failing.
//! - **A panicking task is contained**, unwinding no further than the loop, and its [`JoinHandle`] answers
//!   [`JoinError::Panic`](super::JoinError::Panic). A callback that panics still unwinds out of the turn.
//! - **A pass polls only the tasks woken before its drain began**, so a task that wakes itself cannot starve the ring.
//! - **A task still pending when the loop drops is dropped without being polled again.**

use super::fut::{ConnectFuture, JobFuture, ReplyFuture, Sleep};
use super::{ClientLoop, InTurn};
use crate::errno::Errno;
use crate::net::client::{ConnId, ConnectOpts};
use crate::net::core::protocol::{Framing, ServerAddr};
pub use crate::uring::task::JoinHandle;
use crate::uring::task::{
    Slot, TaskHost, TaskId, Tasks, boxed_task, drain, park_any, poll_one, reach_any, tearing_down,
};
use std::any::Any;
use std::cell::Cell;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::time::Duration;

std::thread_local! {
    /// The loop of the poll in progress, parked by its [`TaskHost::with_facade`] for [`TaskLoop`] to reach. `None`
    /// outside a poll.
    static CURRENT_LOOP: Cell<Option<NonNull<dyn Any>>> = const { Cell::new(None) };

    /// Which loop and which of its tasks that poll is running, since a task id is unique only within its table and two
    /// loops can share a thread.
    static CURRENT_LOOP_TASK: Cell<Option<(u64, TaskId)>> = const { Cell::new(None) };
}

/// Restore [`CURRENT_LOOP_TASK`] on scope exit, a panic included.
struct RestoreLoopTask(Option<(u64, TaskId)>);

impl Drop for RestoreLoopTask {
    fn drop(&mut self) {
        CURRENT_LOOP_TASK.with(|c| c.set(self.0));
    }
}

/// The loop hosts its tasks, and each poll parks the loop itself where the task's [`TaskLoop`] can reach it.
impl<U: 'static, F> TaskHost for ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    type Meta = ();
    type Ctx = ();

    fn tasks(&mut self) -> &mut Tasks<()> {
        &mut self.tasks
    }

    fn with_facade<R>(&mut self, _: &mut (), _: (), id: TaskId, poll: impl FnOnce() -> R) -> R {
        let _in_turn = InTurn::mark(&self.in_turn);
        let _task = RestoreLoopTask(CURRENT_LOOP_TASK.with(|c| c.replace(Some((self.loop_id, id)))));
        park_any(&CURRENT_LOOP, self, poll)
    }
}

impl<U: 'static, F> ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    /// Start a task. `body` builds the future from the [`TaskLoop`] that the task reaches the loop through. The loop
    /// polls the task once before this returns, so its first operations are under way when the caller resumes. `body`
    /// runs inside that first poll. Outside a turn, a host that drives the loop with [`turn_ready`](Self::turn_ready)
    /// calls [`flush`](Self::flush) after it, as after any operation it starts.
    ///
    /// The task ends by returning. The [`JoinHandle`] resolves with its output, and dropping the handle detaches the
    /// task, so it is not `#[must_use]`.
    pub fn spawn<B, Fut, T>(&mut self, body: B) -> JoinHandle<T>
    where
        B: FnOnce(TaskLoop<U, F>) -> Fut + 'static,
        Fut: Future<Output = T> + 'static,
        T: 'static,
    {
        let (task, panicked, handle) = boxed_task(move || body(TaskLoop::new()));
        let id = self.tasks.insert(&self.shared, (), task, panicked);
        poll_one(self, &mut (), id);
        handle
    }

    /// Poll every task woken since the last pass. A turn polls the tasks that its callbacks wake before it returns, so
    /// this is for code outside a turn that woke a task, by settling a [`oneshot`](super::oneshot) for one, and wants
    /// it to run now. What the tasks start is only staged until a turn or a [`flush`](Self::flush) submits it.
    pub fn run_woken(&mut self) {
        drain(self, &mut ());
    }
}

/// A task's way to its loop.
///
/// [`ClientLoop::spawn`] hands it to the task's body, and it reaches the loop only while that task is being polled.
/// Used out of turn, or by another task that it was moved to, it debug-asserts, and a release build refuses the call as
/// each method says. At teardown a destructor may reach it legitimately, and there the call is refused quietly.
pub struct TaskLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    /// The loop and the task it belongs to. `None` cannot happen, since a body is built inside its own first poll, and
    /// it refuses every call if it ever does.
    task: Option<(u64, TaskId)>,
    /// `!Send` and `!Sync`, as the loop is.
    _loop: PhantomData<*mut ClientLoop<U, F>>,
}

impl<U, F> std::fmt::Debug for TaskLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskLoop").finish_non_exhaustive()
    }
}

/// What a [`TaskLoop`] answers in place of an operation it could not start. At teardown it is `ECANCELED`, the one
/// meaning of "the loop is going away", and otherwise `EINVAL`, since use out of turn is the caller's bug.
fn refused() -> io::Error {
    if tearing_down() {
        Errno::ECANCELED.into()
    } else {
        Errno::EINVAL.into()
    }
}

impl<U: 'static, F> TaskLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    fn new() -> Self {
        TaskLoop {
            task: CURRENT_LOOP_TASK.with(|c| c.get()),
            _loop: PhantomData,
        }
    }

    /// Run `f` with the loop and answer what it returns, or `None` outside this task's poll.
    ///
    /// The loop is taken for the call, so a `with` nested inside another finds no loop, and
    /// [`turn`](ClientLoop::turn) and [`run`](ClientLoop::run) refuse to run inside it.
    pub fn with<R>(&self, f: impl FnOnce(&mut ClientLoop<U, F>) -> R) -> Option<R> {
        let reached = if self.task.is_some() && CURRENT_LOOP_TASK.with(|c| c.get()) == self.task {
            reach_any(&CURRENT_LOOP, f)
        } else {
            None
        };
        debug_assert!(
            reached.is_some() || tearing_down(),
            "TaskLoop with no loop: outside its task's poll, or nested inside a call already holding it"
        );
        reached
    }

    /// [`ClientLoop::sleep`] on this task's loop.
    ///
    /// # Errors
    ///
    /// Refused, it answers [`Errno::EINVAL`], or [`Errno::ECANCELED`] at teardown.
    pub fn sleep(&self, after: Duration) -> io::Result<Sleep> {
        self.with(|event_loop| event_loop.sleep(after)).ok_or_else(refused)
    }

    /// [`ClientLoop::offload_fut`] on this task's loop. Refused, the job does not run, and the future resolves
    /// [`JoinError::Dropped`](super::JoinError::Dropped).
    pub fn offload_fut<T: Send + 'static>(&self, job: impl FnOnce() -> T + Send + 'static) -> JobFuture<T> {
        self.with(|event_loop| event_loop.offload_fut(job))
            .unwrap_or_else(JobFuture::gone)
    }

    /// [`ClientLoop::connect_fut`] on this task's loop.
    ///
    /// # Errors
    ///
    /// Those of [`ClientLoop::connect_fut`]. Refused, it answers [`Errno::EINVAL`], or [`Errno::ECANCELED`] at
    /// teardown.
    pub fn connect_fut(&self, addr: ServerAddr, opts: ConnectOpts, state: U) -> io::Result<ConnectFuture> {
        self.with(|event_loop| event_loop.connect_fut(addr, opts, state))
            .unwrap_or_else(|| Err(refused()))
    }

    /// [`ClientLoop::request_fut`] on this task's loop.
    ///
    /// # Errors
    ///
    /// Those of [`ClientLoop::request_fut`]. Refused, it answers [`Errno::EINVAL`], or [`Errno::ECANCELED`] at
    /// teardown.
    pub fn request_fut(&self, conn: ConnId, pdu: Vec<u8>) -> io::Result<ReplyFuture> {
        let mut pdu = Some(pdu);
        let sent = self.with(|event_loop| event_loop.request_fut(conn, pdu.take().unwrap_or_default()));
        sent.unwrap_or_else(|| {
            // A refused PDU is scrubbed whatever the loop's setting, which teardown may already have taken.
            if let Some(mut pdu) = pdu {
                crate::scrub::scrub_vec(&mut pdu);
            }
            Err(refused())
        })
    }

    /// [`ClientLoop::spawn`] on this task's loop. The child is polled once inline, so two children spawned back to back
    /// run their operations concurrently, and awaiting both is a join. Refused, the body never runs, and the handle
    /// answers [`JoinError::Dropped`](super::JoinError::Dropped).
    pub fn spawn<B, Fut, T>(&self, body: B) -> JoinHandle<T>
    where
        B: FnOnce(TaskLoop<U, F>) -> Fut + 'static,
        Fut: Future<Output = T> + 'static,
        T: 'static,
    {
        self.with(|event_loop| event_loop.spawn(body))
            .unwrap_or_else(|| JoinHandle(Slot::gone()))
    }
}
