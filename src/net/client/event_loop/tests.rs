//! The loop's pool, whose workers only a test can make retire in good time, and the cases that read the loop's own
//! state.

use super::*;
use crate::net::client::ClientConfig;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::thread;

type Frame = fn(&[u8], &mut ()) -> Framing;

/// How long a case waits before it gives up.
const PATIENCE: Duration = Duration::from_secs(10);

/// A framer for a loop that opens no connection.
fn no_streams(_: &[u8], _: &mut ()) -> Framing {
    Framing::Invalid
}

/// Offload a job, turn the loop until the job answers, and give the thread it ran on.
fn ran_on(event_loop: &mut ClientLoop<(), Frame>) -> thread::ThreadId {
    let answer = Rc::new(Cell::new(None));
    let seen = Rc::clone(&answer);
    event_loop.offload(
        || thread::current().id(),
        move |_, outcome| seen.set(Some(outcome.expect("the job returned"))),
    );
    let give_up = Instant::now() + PATIENCE;
    loop {
        if let Some(thread) = answer.get() {
            return thread;
        }
        assert!(Instant::now() < give_up, "the job never answered");
        event_loop.turn(Some(Duration::from_millis(10))).expect("turn");
    }
}

/// A loop whose pool has no floor keeps no worker while it is idle. It has none before the first job and none once
/// that job's worker has idled past the timeout, and a job after that still runs off the loop. This catches a floor
/// raised to 1 on its way to the pool, which keeps a thread for the life of the loop.
#[test]
fn a_pool_with_no_floor_keeps_no_worker_while_idle() {
    let opts = LoopOptions {
        pool: OffloadBounds { floor: 0, ceiling: 1 },
        ..LoopOptions::default()
    };
    let mut event_loop = match ClientLoop::with_options(ClientConfig::default(), no_streams as Frame, opts) {
        Ok(event_loop) => event_loop,
        Err(crate::Error::Errno(e)) if crate::uring::setup_unavailable(e) => return,
        Err(e) => panic!("loop: {e}"),
    };
    Arc::get_mut(&mut event_loop.pool)
        .expect("no handle shares the pool yet")
        .set_idle_timeout(Duration::from_millis(20));
    let looper = thread::current().id();

    assert_eq!(event_loop.pool.workers(), None, "a worker before the first job");
    assert_ne!(ran_on(&mut event_loop), looper, "the first job ran on the loop");
    assert_eq!(
        event_loop.pool.workers(),
        Some(1),
        "the first job spawned other than one worker"
    );
    let give_up = Instant::now() + PATIENCE;
    while event_loop.pool.workers() != Some(0) {
        assert!(Instant::now() < give_up, "a worker stayed past the idle timeout");
        thread::sleep(Duration::from_millis(5));
    }
    assert_ne!(
        ran_on(&mut event_loop),
        looper,
        "a job after every worker retired ran on the loop"
    );
}

/// A loop with the default configuration, or `None` where io_uring is unavailable.
fn new_loop() -> Option<ClientLoop<(), Frame>> {
    match ClientLoop::new(ClientConfig::default(), no_streams as Frame) {
        Ok(event_loop) => Some(event_loop),
        Err(crate::Error::Errno(e)) if crate::uring::setup_unavailable(e) => None,
        Err(e) => panic!("loop: {e}"),
    }
}

/// Whether the ring of `event_loop` reads ready within `wait`, as a host polling it would see.
fn readable_within(event_loop: &ClientLoop<(), Frame>, wait: Duration) -> bool {
    use std::os::fd::{AsFd, AsRawFd};
    let mut polled = libc::pollfd {
        fd: event_loop.as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `polled` is one valid `pollfd`, and the call reads only that many.
    let n = unsafe { libc::poll(&mut polled, 1, wait.as_millis() as libc::c_int) };
    assert!(n >= 0, "poll: {}", io::Error::last_os_error());
    n > 0
}

/// The errno a turn was refused with, or `None` for a turn that ran.
fn refusal(turned: crate::Result<()>) -> Option<Errno> {
    match turned {
        Ok(()) => None,
        Err(crate::Error::Errno(e)) => Some(e),
        Err(e) => panic!("a turn failed: {e}"),
    }
}

/// A waker that counts its wakes.
struct Count(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

fn counting() -> (Arc<Count>, Waker) {
    let count = Arc::new(Count(std::sync::atomic::AtomicUsize::new(0)));
    (Arc::clone(&count), Waker::from(count))
}

/// A turn that a callback starts is refused with `EDEADLK`, `run` and `turn_ready` included, and the loop turns again
/// once the callback returns. Without the refusal a nested turn would wait in the ring for work that only its caller's
/// return can bring.
#[test]
fn a_turn_inside_the_loop_is_refused() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    event_loop.timer(Duration::ZERO, move |event_loop| {
        // Stopped first, so that a `run` let through returns rather than hangs.
        event_loop.stop();
        log.borrow_mut().extend([
            refusal(event_loop.turn(Some(Duration::ZERO))),
            refusal(event_loop.turn_ready()),
            refusal(event_loop.run()),
        ]);
    });
    event_loop.turn(Some(Duration::ZERO)).expect("the outer turn");
    assert_eq!(*seen.borrow(), [Some(Errno::EDEADLK); 3], "a turn ran inside the loop");
    event_loop
        .turn(Some(Duration::ZERO))
        .expect("a turn once the refused ones returned");
}

/// A sleep dropped before it fires takes its timer with it, so the loop does not wake at its deadline. This catches a
/// dropped sleep whose timer stays set until it fires.
#[test]
fn a_dropped_sleep_leaves_no_timer_armed() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    let (wakes, waker) = counting();
    drop(event_loop.sleep(Duration::from_secs(3600)));
    let mut short = std::pin::pin!(event_loop.sleep(Duration::from_millis(1)));
    let give_up = Instant::now() + PATIENCE;
    while short.as_mut().poll(&mut Context::from_waker(&waker)).is_pending() {
        assert!(Instant::now() < give_up, "the short sleep never fired");
        event_loop.turn(Some(Duration::from_millis(10))).expect("turn");
    }
    assert_eq!(
        wakes.0.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the short sleep's timer did not wake its waker once"
    );
    assert!(event_loop.timers.is_empty(), "a dropped sleep left its timer set");
}

/// A loop driven only by `turn_ready` keeps one ring timer armed for its earliest timer, so a host that polls the ring
/// wakes for it. An earlier timer replaces the one in flight, and the ring stays quiet once a turn has reaped what the
/// replacement cancelled. This catches a timer that only bounds a wait the embedded loop never makes, a replaced ring
/// timer left in the kernel, and a cancelled one taken for one that fired, which re-arms without end.
#[test]
fn turn_ready_arms_a_ring_timer_for_the_earliest_timer() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    event_loop.turn_ready().expect("an idle turn");
    assert_eq!(event_loop.client.ring_timer(), None, "an idle loop armed a ring timer");
    event_loop.timer(Duration::from_secs(3600), |_| ());
    event_loop.turn_ready().expect("a turn with a timer set");
    let armed = event_loop.client.ring_timer().expect("no ring timer for the timer");
    let settled = event_loop.client.core.engine.inflight;
    event_loop.timer(Duration::from_secs(7200), |_| ());
    event_loop.turn_ready().expect("a turn with a later timer set");
    assert_eq!(
        event_loop.client.ring_timer(),
        Some(armed),
        "a later timer moved the ring timer"
    );
    for i in 1..=40 {
        event_loop.timer(Duration::from_secs(3600 - 60 * i), |_| ());
        event_loop.turn_ready().expect("a turn with an earlier timer set");
    }
    assert!(
        event_loop.client.ring_timer().is_some_and(|at| at < armed),
        "an earlier timer did not arm an earlier ring timer"
    );
    event_loop.turn_ready().expect("a turn that reaps the last replacement");
    assert_eq!(
        event_loop.client.core.engine.inflight, settled,
        "40 earlier timers left more ops in flight than one did"
    );
    assert!(
        !readable_within(&event_loop, Duration::from_millis(50)),
        "the ring read ready with no timer due"
    );
}

/// A ring timer that fires inside `turn` leaves none armed, so a later `flush` arms one for the next timer. This
/// catches a fired ring timer that only `turn_ready` spends, after which every deadline looks covered and a host that
/// waits on the ring never wakes for a timer.
#[test]
fn a_ring_timer_fired_in_a_turn_lets_a_later_flush_arm() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    event_loop.timer(Duration::from_millis(20), |_| ());
    event_loop.flush().expect("a flush that arms a ring timer");
    assert!(
        event_loop.client.ring_timer().is_some(),
        "the flush armed no ring timer"
    );
    let give_up = Instant::now() + PATIENCE;
    while event_loop.client.ring_timer().is_some() {
        assert!(Instant::now() < give_up, "the ring timer never fired in a turn");
        event_loop.turn(Some(Duration::from_millis(10))).expect("a turn");
    }
    event_loop.timer(Duration::from_secs(3600), |_| ());
    event_loop.flush().expect("a flush after the ring timer fired");
    assert!(
        event_loop.client.ring_timer().is_some(),
        "the flush after a fired ring timer armed none"
    );
}

/// A settled value reaches the awaiting task once, and a `Settle` dropped unsettled resolves its future as gone. This
/// catches a settle that wakes no one, a value taken twice, and a dropped `Settle` that leaves its future pending.
#[test]
fn a_oneshot_settles_once_and_answers_gone_without_a_value() {
    let (wakes, waker) = counting();
    let mut cx = Context::from_waker(&waker);

    let (settle, mut settled) = oneshot::<u32>();
    assert!(
        Pin::new(&mut settled).poll(&mut cx).is_pending(),
        "resolved before it was settled"
    );
    settle.settle(7);
    assert_eq!(
        wakes.0.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "settling woke no one"
    );
    assert_eq!(Pin::new(&mut settled).poll(&mut cx), Poll::Ready(Ok(7)));
    assert_eq!(
        Pin::new(&mut settled).poll(&mut cx),
        Poll::Ready(Err(Gone)),
        "a second poll took the value again"
    );

    let (settle, mut settled) = oneshot::<u32>();
    assert!(
        Pin::new(&mut settled).poll(&mut cx).is_pending(),
        "resolved before it was settled"
    );
    drop(settle);
    assert_eq!(
        wakes.0.load(std::sync::atomic::Ordering::Relaxed),
        2,
        "a dropped settle woke no one"
    );
    assert_eq!(Pin::new(&mut settled).poll(&mut cx), Poll::Ready(Err(Gone)));
}

/// A future dropped before its value comes wakes no task when the value comes. This catches a dropped `Settled` that
/// leaves its waker behind, which polls a task that has moved on, as the cancelled timer of every abandoned sleep
/// would.
#[test]
fn a_dropped_settled_wakes_no_task() {
    let (wakes, waker) = counting();
    let (settle, mut settled) = oneshot::<u32>();
    assert!(
        Pin::new(&mut settled)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(settled);
    settle.settle(7);
    assert_eq!(
        wakes.0.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a value for a dropped future woke its task"
    );
}
