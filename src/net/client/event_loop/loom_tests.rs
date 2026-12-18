use super::reply::pair;
use super::*;
use crate::sync::atomic::{AtomicBool, AtomicU64};
use crate::uring::wake::WakeHandle;
use std::future::Future;
use std::task::{Context, Poll, Waker};

type Frame = fn(&[u8], &mut ()) -> Framing;

/// Run a model under a preemption bound rather than exhaustively, as the crate's other models do.
fn bounded_model(f: impl Fn() + Sync + Send + 'static) {
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(3);
    b.check(f);
}

/// A handle, its loop's inbox and the loop's shared flags.
type Rig = (LoopHandle<(), Frame>, Arc<Inbox<(), Frame>>, Arc<LoopShared>);

/// A handle with its loop's inbox and shared flags, and no ring, whose wake follows the park protocol as the loop's
/// does.
fn handle() -> Rig {
    let inbox = Arc::new(Mutex::new(Some(VecDeque::new())));
    let shared = Arc::new(LoopShared {
        stop: AtomicBool::new(false),
        graceful: AtomicBool::new(false),
        grace_ms: AtomicU64::new(0),
        wake: WakeHandle::new().expect("the model's wake never fails"),
        #[cfg(feature = "net-server")]
        handed: crate::sync::atomic::AtomicUsize::new(0),
    });
    shared.wake.activate();
    let h = LoopHandle {
        inbox: Arc::clone(&inbox),
        shared: Arc::clone(&shared),
        pool: SharedPool::new(JOB_WORKER, OffloadBounds { floor: 1, ceiling: 1 }),
    };
    (h, inbox, shared)
}

/// The work queued in `inbox` now, taken as the loop's drain takes it.
fn take(inbox: &Inbox<(), Frame>) -> usize {
    inbox
        .lock()
        .unwrap()
        .as_mut()
        .map_or(0, |queue| queue.drain(..).count())
}

/// Work that a handle submits while the loop parks is run, whichever comes first. The loop drains its inbox, parks,
/// and on `Block` waits for the wake's read as the ring does, so a submit that queued its work without waking the
/// loop leaves the model waiting for good.
#[test]
fn loom_submitted_work_is_never_lost() {
    bounded_model(|| {
        let (h, inbox, shared) = handle();
        let submitter = loom::thread::spawn(move || {
            h.submit(|_| {}).expect("the loop is running");
        });
        let mut ran = 0;
        loop {
            ran += take(&inbox);
            if ran == 1 {
                break;
            }
            match shared.wake.park() {
                Park::Block => {
                    shared.wake.drain();
                    shared.wake.unpark_awake();
                }
                Park::Drain => {}
            }
        }
        submitter.join().unwrap();
    });
}

/// A submit's answer agrees with the inbox: work it accepted is queued, and work it refused is not.
#[test]
fn loom_a_submit_after_stop_is_refused() {
    bounded_model(|| {
        let (h, inbox, shared) = handle();
        // The stop runs on its own thread, or there is one interleaving and nothing about when the flag becomes
        // visible is under test.
        let stopper = {
            let shared = Arc::clone(&shared);
            loom::thread::spawn(move || shared.request_stop())
        };
        let accepted = h.submit(|_| {}).is_ok();
        stopper.join().unwrap();
        assert_eq!(accepted, take(&inbox) == 1, "submit's answer and the inbox disagree");
    });
}

/// A submit that races the loop's drop is either refused or queued where the drop finds it, so no call it carries is
/// left waiting on a queue that nothing will drain.
#[test]
fn loom_a_submit_racing_the_drop_is_refused_or_dropped() {
    bounded_model(|| {
        let (h, inbox, _shared) = handle();
        let closer = {
            let inbox = Arc::clone(&inbox);
            loom::thread::spawn(move || inbox.lock().unwrap().take().map_or(0, |queue| queue.len()))
        };
        let accepted = h.submit(|_| {}).is_ok();
        let dropped = closer.join().unwrap();
        // Nothing drains the inbox once the loop is gone, so accepted work must be what the drop took.
        assert_eq!(usize::from(accepted), dropped, "an accepted submit was lost");
        assert!(inbox.lock().unwrap().is_none(), "a submit reopened the inbox");
    });
}

/// An answer sent on another thread reaches a caller blocked in `wait`. A send that wakes before it stores the
/// answer leaves the caller asleep for good.
#[test]
fn loom_an_answer_reaches_a_waiting_caller() {
    bounded_model(|| {
        let (reply, pending) = pair::<u32>();
        let sender = loom::thread::spawn(move || reply.send(7));
        assert_eq!(pending.wait(), Ok(7));
        sender.join().unwrap();
    });
}

/// A reply dropped unsent on another thread answers a waiting caller with `Dropped`, rather than leaving it waiting.
#[test]
fn loom_a_dropped_reply_answers_dropped() {
    bounded_model(|| {
        let (reply, pending) = pair::<u32>();
        let dropper = loom::thread::spawn(move || drop(reply));
        assert_eq!(pending.wait(), Err(Dropped));
        dropper.join().unwrap();
    });
}

/// An answer that the caller drops untaken reaches the reclaim once, whether the drop comes before the answer or after
/// it. A drop that lets an answer it holds go with it, or a send that stores an answer for a caller who has gone, loses
/// what the answer holds open.
#[test]
fn loom_an_untaken_answer_is_reclaimed_once() {
    bounded_model(|| {
        let (reply, pending) = pair::<u64>();
        let reclaimed = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&reclaimed);
        let pending = pending.reclaim_with(move |value| {
            seen.fetch_add(value, crate::sync::atomic::Ordering::SeqCst);
        });
        let sender = loom::thread::spawn(move || reply.send(7));
        drop(pending);
        sender.join().unwrap();
        assert_eq!(reclaimed.load(crate::sync::atomic::Ordering::SeqCst), 7);
    });
}

/// The waker of [`block_on`]: a flag the wake sets under a lock, with a condvar for the poller to sleep on.
/// `std::task::Wake` wants `std::sync::Arc`, so that holds it, and the lock and condvar are the model's.
struct Flag {
    woken: Mutex<bool>,
    ready: crate::sync::Condvar,
}

impl std::task::Wake for Flag {
    fn wake(self: std::sync::Arc<Self>) {
        *self.woken.lock().unwrap() = true;
        self.ready.notify_all();
    }
}

/// Poll `fut` until it is ready, sleeping after each pending poll until a wake arrives.
fn block_on<T>(fut: impl Future<Output = T>) -> T {
    let flag = std::sync::Arc::new(Flag {
        woken: Mutex::new(false),
        ready: crate::sync::Condvar::new(),
    });
    let waker = Waker::from(std::sync::Arc::clone(&flag));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        if let Poll::Ready(value) = fut.as_mut().poll(&mut cx) {
            return value;
        }
        let mut woken = flag.woken.lock().unwrap();
        while !*woken {
            woken = flag.ready.wait(woken).unwrap();
        }
        *woken = false;
    }
}

/// An answer sent on another thread wakes a caller that polls, whichever comes first. A poll that parks its waker
/// after the answer was looked for, or a send that takes the waker before it stores the answer, loses the wake.
#[test]
fn loom_an_answer_wakes_a_polling_caller() {
    bounded_model(|| {
        let (reply, pending) = pair::<u32>();
        let sender = loom::thread::spawn(move || reply.send(7));
        assert_eq!(block_on(pending), Ok(7));
        sender.join().unwrap();
    });
}
