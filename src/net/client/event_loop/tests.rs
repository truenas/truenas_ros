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

/// Cancelling the last timer cancels the ring timer armed for it, so a host that waits on the ring is not woken at a
/// deadline that is gone. This catches a ring timer left in the kernel for a cancelled timer.
#[test]
fn cancelling_the_last_timer_cancels_its_ring_timer() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    let timer = event_loop.timer(Duration::from_millis(200), |_| ());
    event_loop.flush().expect("a flush that arms a ring timer");
    assert!(
        event_loop.client.ring_timer().is_some(),
        "the flush armed no ring timer"
    );
    assert!(event_loop.cancel_timer(timer), "the timer was not set");
    event_loop.flush().expect("a flush after the cancel");
    assert_eq!(
        event_loop.client.ring_timer(),
        None,
        "the ring timer outlived its timer"
    );
    // The cancelled ring timer completes at once, and this turn takes the completion.
    event_loop.turn_ready().expect("a turn");
    assert!(
        !readable_within(&event_loop, Duration::from_millis(400)),
        "the ring woke for a cancelled timer"
    );
}

/// A job that no worker thread can take is refused, and `done` hears so in a later turn, so the job never runs on the
/// loop thread. A blocking job is refused with `EAGAIN` and never runs. This catches a job run inline, which stalls
/// the loop for as long as the job blocks.
#[test]
fn a_job_that_no_worker_can_take_is_refused() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    event_loop.pool.back_off();
    let job_ran = Arc::new(AtomicBool::new(false));
    let answer = Rc::new(Cell::new(None));
    let (ran, seen) = (Arc::clone(&job_ran), Rc::clone(&answer));
    event_loop.offload(
        move || ran.store(true, Ordering::Relaxed),
        move |_, outcome| seen.set(Some(matches!(outcome, Err(JoinError::Refused)))),
    );
    assert_eq!(answer.get(), None, "done ran before offload returned");
    event_loop.turn(Some(Duration::ZERO)).expect("a turn");
    assert_eq!(answer.get(), Some(true), "done did not hear the refusal");
    let ran = Arc::clone(&job_ran);
    let blocking = event_loop
        .handle()
        .run_blocking(move || ran.store(true, Ordering::Relaxed));
    assert!(
        matches!(blocking, Err(crate::Error::Errno(Errno::EAGAIN))),
        "the blocking job was not refused"
    );
    assert!(!job_ran.load(Ordering::Relaxed), "a job ran on the loop thread");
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

/// Poll `fut` once with a waker that does nothing.
fn poll_once<T>(fut: impl Future<Output = T>) -> Poll<T> {
    std::pin::pin!(fut).poll(&mut Context::from_waker(Waker::noop()))
}

/// A task's handle that left its task reaches no loop outside a poll, and none during another task's poll, where it
/// would otherwise act for the wrong task. This is the debug half, where the refusal asserts.
#[cfg(debug_assertions)]
#[test]
fn a_task_loop_used_outside_its_own_poll_asserts() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    let stash: Rc<RefCell<Option<TaskLoop<(), Frame>>>> = Rc::new(RefCell::new(None));
    let keep = Rc::clone(&stash);
    drop(event_loop.spawn(move |task_loop| async move {
        *keep.borrow_mut() = Some(task_loop);
    }));
    let smuggled = stash.borrow_mut().take().expect("the first task ran");
    let outside = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| smuggled.with(|_| ())));
    assert!(outside.is_err(), "a handle reached its loop outside any poll");
    let other = event_loop.spawn(move |_own| async move { smuggled.with(|_| ()) });
    assert!(
        matches!(poll_once(other), Poll::Ready(Err(JoinError::Panic(_)))),
        "a handle reached its loop during another task's poll"
    );
}

/// This is the release half, where nothing asserts. The refusal itself has to hold, and it blames the caller rather
/// than teardown.
#[cfg(not(debug_assertions))]
#[test]
fn a_task_loop_used_outside_its_own_poll_is_refused() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    let stash: Rc<RefCell<Option<TaskLoop<(), Frame>>>> = Rc::new(RefCell::new(None));
    let keep = Rc::clone(&stash);
    drop(event_loop.spawn(move |task_loop| async move {
        *keep.borrow_mut() = Some(task_loop);
    }));
    let smuggled = stash.borrow_mut().take().expect("the first task ran");
    assert!(
        smuggled.with(|_| ()).is_none(),
        "a handle reached its loop outside any poll"
    );
    assert_eq!(
        smuggled.sleep(Duration::ZERO).err().and_then(|e| e.raw_os_error()),
        Some(libc::EINVAL),
        "a sleep out of turn was not refused"
    );
    let nowhere = ServerAddr::Tcp("127.0.0.1:9".parse().expect("an address"));
    match smuggled.connect_fut(nowhere, ConnectOpts::default(), ()) {
        Err(e) => assert_eq!(
            e.raw_os_error(),
            Some(libc::EINVAL),
            "a refusal out of turn read as teardown"
        ),
        Ok(_) => panic!("a handle dialed outside any poll"),
    }
    let other = event_loop.spawn(move |_own| async move { smuggled.with(|_| ()).is_none() });
    assert!(
        matches!(poll_once(other), Poll::Ready(Ok(true))),
        "a handle reached its loop during another task's poll"
    );
}

/// A callback's wake inside a pass is polled before the pass ends, and leaves no poke behind, so the next park may
/// block. This catches delivery outside a pass, which still runs the task but costs the loop a turn without a wait for
/// every wake.
#[test]
fn a_wake_inside_a_pass_does_not_poke_the_loop() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    let (settle, settled) = oneshot::<u32>();
    let seen = Rc::new(Cell::new(None));
    let out = Rc::clone(&seen);
    drop(event_loop.spawn(move |_| async move { out.set(Some(settled.await)) }));
    event_loop.timer(Duration::ZERO, move |_| settle.settle(7));
    // Awake, as a turn is before it delivers anything.
    event_loop.shared.wake.unpark_awake();
    event_loop.run_ready().expect("run_ready");
    assert_eq!(
        seen.get(),
        Some(Ok(7)),
        "the woken task did not run in the pass that woke it"
    );
    assert_eq!(
        event_loop.shared.wake.park(),
        Park::Block,
        "a wake inside a pass poked the loop"
    );
    event_loop.shared.wake.unpark_awake();
}

/// The tasks still pending when the loop drops are dropped with it, and none runs on. This catches a teardown that
/// leaks a pending task, and one that polls a task whose sleep its timer's drop resolved.
#[test]
fn pending_tasks_drop_with_the_loop_unrun() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    let held = Rc::new(());
    let ran = Rc::new(Cell::new(false));
    let (hold, out) = (Rc::clone(&held), Rc::clone(&ran));
    let handle = event_loop.spawn(move |task_loop| async move {
        let _hold = hold;
        task_loop.sleep(Duration::from_secs(3600)).expect("a sleep").await;
        out.set(true);
    });
    event_loop.turn(Some(Duration::ZERO)).expect("turn");
    assert_eq!(Rc::strong_count(&held), 2, "the task ended early");
    drop(event_loop);
    assert_eq!(Rc::strong_count(&held), 1, "a pending task outlived its loop");
    assert!(!ran.get(), "a pending task ran on as its loop dropped");
    assert!(
        matches!(poll_once(handle), Poll::Ready(Err(JoinError::Dropped))),
        "the handle of a task dropped with its loop did not answer Dropped"
    );
}

/// A submit that the kernel refuses for want of memory leaves what it staged behind, and `flush` and `turn_ready` say
/// so with `EAGAIN` rather than leave the host waiting on a descriptor that nothing will make ready. A flush once the
/// kernel takes the work again succeeds. This catches a host told that all went out while its operations sit staged.
#[test]
fn a_submit_that_the_kernel_refuses_answers_eagain() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    // Its ring timer is what the flush stages.
    event_loop.timer(Duration::from_secs(60), |_| {});
    event_loop.client.core.engine.stage_seam.refuse_submits = u32::MAX;
    assert_eq!(refusal(event_loop.flush()), Some(Errno::EAGAIN), "a flush");
    assert_eq!(refusal(event_loop.turn_ready()), Some(Errno::EAGAIN), "a turn_ready");
    event_loop.client.core.engine.stage_seam.refuse_submits = 0;
    event_loop.flush().expect("a flush that the kernel takes");
    assert_eq!(
        event_loop.client.core.engine.ring.staged_count(),
        0,
        "the flush left work staged"
    );
}

/// Accept on `listener` while turning `event_loop`, since a turn is what submits the dial.
fn accept_turning(
    event_loop: &mut ClientLoop<(), Frame>,
    listener: &std::os::unix::net::UnixListener,
) -> std::os::unix::net::UnixStream {
    listener.set_nonblocking(true).expect("nonblocking");
    let give_up = Instant::now() + PATIENCE;
    loop {
        match listener.accept() {
            Ok((sock, _)) => {
                sock.set_nonblocking(true).expect("nonblocking");
                return sock;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("accept: {e}"),
        }
        assert!(Instant::now() < give_up, "the dial never arrived");
        event_loop.turn(Some(Duration::from_millis(10))).expect("turn");
    }
}

/// Whether the peer of `sock` closes while `event_loop` turns, within the case's patience.
fn closed_turning(event_loop: &mut ClientLoop<(), Frame>, sock: &mut std::os::unix::net::UnixStream) -> bool {
    use std::io::Read;
    let give_up = Instant::now() + PATIENCE;
    while Instant::now() < give_up {
        match sock.read(&mut [0u8; 64]) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return true,
            Err(e) => panic!("read: {e}"),
        }
        event_loop.turn(Some(Duration::from_millis(10))).expect("turn");
    }
    false
}

/// A dial whose future is dropped closes its connection once it is up, whether the future went before the dial landed
/// or after, holding the connection untaken. This catches a connection left up with nobody holding it, which keeps its
/// socket and a pool slot for the life of the loop.
#[test]
fn a_dropped_connect_future_closes_its_connection() {
    // It waits for bytes that never come, so only a close ends a connection.
    fn holds(_: &[u8], _: &mut ()) -> Framing {
        Framing::Need(1)
    }
    let mut event_loop = match ClientLoop::new(ClientConfig::default(), holds as Frame) {
        Ok(event_loop) => event_loop,
        Err(crate::Error::Errno(e)) if crate::uring::setup_unavailable(e) => return,
        Err(e) => panic!("loop: {e}"),
    };
    let dir = crate::tempdir().expect("tempdir");
    let path = dir.path().join("dial.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
    let dial = || ServerAddr::Unix(path.clone());
    drop(
        event_loop
            .connect_fut(dial(), ConnectOpts::default(), ())
            .expect("a dial"),
    );
    let mut before = accept_turning(&mut event_loop, &listener);
    assert!(
        closed_turning(&mut event_loop, &mut before),
        "a future dropped before its dial landed left the connection up"
    );
    let held = event_loop
        .connect_fut(dial(), ConnectOpts::default(), ())
        .expect("a dial");
    let conn = held.conn();
    let mut after = accept_turning(&mut event_loop, &listener);
    let give_up = Instant::now() + PATIENCE;
    while !event_loop.is_open(conn) {
        assert!(Instant::now() < give_up, "the dial never came up");
        event_loop.turn(Some(Duration::from_millis(10))).expect("turn");
    }
    drop(held);
    assert!(
        closed_turning(&mut event_loop, &mut after),
        "a future dropped holding its connection left it up"
    );
}

/// A framer that panics leaves its connection closed as malformed, and the loop runs the connection's close callback
/// once the host turns it again. This catches a connection left open with no read in flight, whose requests and close
/// are then never answered.
#[test]
fn a_framer_that_panics_closes_its_connection() {
    use std::io::Write;
    fn panics(buf: &[u8], _: &mut ()) -> Framing {
        if buf.is_empty() {
            return Framing::Need(1);
        }
        panic!("the framer's own panic")
    }
    let mut event_loop = match ClientLoop::new(ClientConfig::default(), panics as Frame) {
        Ok(event_loop) => event_loop,
        Err(crate::Error::Errno(e)) if crate::uring::setup_unavailable(e) => return,
        Err(e) => panic!("loop: {e}"),
    };
    let dir = crate::tempdir().expect("tempdir");
    let path = dir.path().join("framer.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
    let conn = event_loop
        .connect(ServerAddr::Unix(path.clone()), ConnectOpts::default(), (), |_, up| {
            up.expect("the dial");
        })
        .expect("a dial");
    let closed = Rc::new(Cell::new(None));
    let seen = Rc::clone(&closed);
    event_loop.on_close(conn, move |_, reason| seen.set(Some(reason)));
    let mut sock = accept_turning(&mut event_loop, &listener);
    sock.write_all(b"bytes the framer panics over").expect("write");
    let give_up = Instant::now() + PATIENCE;
    while std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        event_loop.turn(Some(Duration::from_millis(10)))
    }))
    .is_ok()
    {
        assert!(Instant::now() < give_up, "the framer never ran");
    }
    while closed.get().is_none() {
        assert!(Instant::now() < give_up, "the connection's close never ran");
        event_loop.turn(Some(Duration::from_millis(10))).expect("turn");
    }
    assert_eq!(closed.get(), Some(CloseReason::Malformed));
}

/// Work queued behind a callback that panics inside `run` still runs once the host that caught the panic flushes and
/// waits on the descriptor. This catches a run that unwinds with the loop awake, which the flush then parks with no
/// wake, so the work waits for a completion that never comes.
#[test]
fn work_behind_a_panic_in_run_wakes_its_host() {
    let Some(mut event_loop) = new_loop() else {
        return;
    };
    let handle = event_loop.handle();
    let inner = handle.clone();
    handle
        .submit(move |_| {
            // Queued while the turn runs, so the turn's next delivery reaches them after it has taken the wake.
            inner
                .submit(|_| panic!("the first piece of work panics"))
                .expect("a submit");
            inner.submit(|event_loop| event_loop.stop()).expect("a submit");
        })
        .expect("a submit");
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| event_loop.run()));
    assert!(unwound.is_err(), "the work's panic did not reach the host");
    event_loop.flush().expect("a flush");
    let give_up = Instant::now() + PATIENCE;
    while !event_loop.is_stopped() {
        assert!(
            readable_within(&event_loop, give_up.saturating_duration_since(Instant::now())),
            "the host never woke for the work behind the panic"
        );
        event_loop.turn(Some(Duration::ZERO)).expect("a turn");
        event_loop.flush().expect("a flush");
    }
}
