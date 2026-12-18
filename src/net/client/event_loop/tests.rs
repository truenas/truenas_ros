//! The loop's pool, whose workers only a test can make retire in good time, and the cases that read the loop's own
//! state.

use super::*;
use crate::net::client::ClientConfig;
use std::cell::RefCell;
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

/// A loop driven only by `turn_ready` keeps one ring timer armed for its earliest timer, so a host that polls the ring
/// wakes for it. An earlier timer replaces the one in flight, and the ring stays quiet once a turn has reaped what the
/// replacement canceled. This catches a timer that only bounds a wait the embedded loop never makes, a replaced ring
/// timer left in the kernel, and a canceled one taken for one that fired, which re-arms without end.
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

/// Canceling the last timer cancels the ring timer armed for it, so a host that waits on the ring is not woken at a
/// deadline that is gone. This catches a ring timer left in the kernel for a canceled timer.
#[test]
fn canceling_the_last_timer_cancels_its_ring_timer() {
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
    // The canceled ring timer completes at once, and this turn takes the completion.
    event_loop.turn_ready().expect("a turn");
    assert!(
        !readable_within(&event_loop, Duration::from_millis(400)),
        "the ring woke for a canceled timer"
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
