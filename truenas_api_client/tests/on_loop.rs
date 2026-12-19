//! The API client on a client loop (`on_loop`), against the scripted mock middlewared of `support/mod.rs`. A case
//! whose loop runs on the test thread runs it until the mock's scripts have finished, so a script that waits for the
//! client to end a connection sees the client end it rather than the loop drop it.
//!
//! The cases need io_uring and skip without it, unless `TRUENAS_ROS_REQUIRE_IO_URING=1`.
#![cfg(feature = "loop")]

#[allow(dead_code)] // the mock's helpers that only the pump's suite uses
mod support;

use serde_json::json;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixListener;
use std::rc::Rc;
use std::sync::mpsc;
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};
use support::{Mock, Wire, serve, serve_one};
use truenas_api_client::on_loop::{
    ApiConn, ApiFramer, ApiHandle, ApiLoop, ApiLoopExt, ClientConfig, ClientLoop, Dropped, Framing, LoopHandle,
    LoopOptions, Pending, WsState, api_loop, attach, frame,
};
use truenas_api_client::{ApiConfig, ApiError, ApiEvent, AttachError, SessionOpts, params};
use truenas_ros::net::ServerAddr;
use truenas_ros::net::client::{ConnectOpts, oneshot};

/// How long a case waits before it gives up.
const PATIENCE: Duration = Duration::from_secs(10);

/// The case-default config against `mock`'s socket.
fn config(mock: &Mock) -> ApiConfig {
    ApiConfig {
        socket_path: mock.path.clone(),
        connect_timeout: Some(PATIENCE),
        ..ApiConfig::default()
    }
}

/// Whether `err` says that io_uring is unavailable, which is a skip unless CI armed the REQUIRE variable.
fn unavailable(err: &std::io::Error) -> bool {
    let skip = matches!(
        err.raw_os_error(),
        Some(libc::EPERM | libc::ENOSYS | libc::EACCES | libc::ENOMEM)
    );
    assert!(
        !skip || std::env::var_os("TRUENAS_ROS_REQUIRE_IO_URING").is_none(),
        "TRUENAS_ROS_REQUIRE_IO_URING set but io_uring unavailable: {err}"
    );
    skip
}

/// A loop that carries the client alone, or `None` where io_uring is unavailable.
fn loop_or_skip(cfg: ApiConfig) -> Option<(ApiLoop, ApiHandle<WsState, ApiFramer>)> {
    match api_loop(cfg, LoopOptions::default()) {
        Ok(built) => Some(built),
        Err(ApiError::Io(err)) if unavailable(&err) => None,
        Err(err) => panic!("api_loop: {err}"),
    }
}

/// A loop under the host configuration `host` with nothing attached, or `None` where io_uring is unavailable.
fn host_loop_or_skip<U, F>(host: ClientConfig, framer: F) -> Option<ClientLoop<U, F>>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    match ClientLoop::with_options(host, framer, LoopOptions::default()) {
        Ok(lp) => Some(lp),
        Err(truenas_ros::Error::Errno(errno)) if unavailable(&errno.into()) => None,
        Err(err) => panic!("ClientLoop::with_options: {err}"),
    }
}

/// Stops a loop after [`PATIENCE`], so a case that waits for something that never comes fails rather than hangs. It
/// stops the loop from a timer, which panics, and from a thread through a handle, so neither a broken timer nor a
/// broken wake leaves the case hanging alone.
struct Watchdog {
    done: Option<mpsc::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        drop(self.done.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn watchdog<U: 'static, F>(lp: &mut ClientLoop<U, F>) -> Watchdog
where
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    lp.timer(PATIENCE, |lp| {
        lp.stop();
        panic!("the case did not finish in time");
    });
    let handle = lp.handle();
    let (done, wait) = mpsc::channel::<()>();
    let thread = thread::spawn(move || {
        if wait.recv_timeout(PATIENCE) == Err(mpsc::RecvTimeoutError::Timeout) {
            handle.stop();
        }
    });
    Watchdog {
        done: Some(done),
        thread: Some(thread),
    }
}

/// Stops a loop when it drops, however the case ends.
struct StopOnDrop<U, F>(LoopHandle<U, F>)
where
    F: FnMut(&[u8], &mut U) -> Framing;

impl<U, F> Drop for StopOnDrop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Stop the loop of `handle` once `served` returns, which joins the case's servers, and hand back how they ended.
fn stop_when_served<U, F>(handle: LoopHandle<U, F>, served: impl FnOnce() + Send + 'static) -> thread::JoinHandle<()>
where
    U: 'static,
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    thread::spawn(move || {
        let _stop = StopOnDrop(handle);
        served();
    })
}

/// Join a thread and carry its panic into the case.
fn join<T>(thread: thread::JoinHandle<T>) -> T {
    thread.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Turn `lp` until a turn waits out its whole wait, so that what the end of a case left in the ring, such as a
/// connection's close, has run.
fn settle<U: 'static, F>(lp: &mut ClientLoop<U, F>)
where
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    let wait = Duration::from_millis(100);
    let quiet = (0..20).any(|_| {
        let at = Instant::now();
        lp.turn(Some(wait)).expect("turn");
        at.elapsed() >= wait
    });
    assert!(quiet, "the loop never went quiet");
}

/// Block for `pending`, from a thread that is not the loop's, for at most [`PATIENCE`].
fn wait_within<R: Send + 'static>(pending: Pending<R>) -> Result<R, Dropped> {
    let (answered, answer) = mpsc::channel();
    thread::spawn(move || {
        let _ = answered.send(pending.wait());
    });
    answer.recv_timeout(PATIENCE).expect("the loop never answered")
}

/// The end of a script whose client closes the session: the client's close frame, then the end of the connection.
fn end(w: &mut Wire) {
    w.expect_close();
    assert!(
        w.closed_within(PATIENCE),
        "the client held the connection open after its close"
    );
}

/// A session that answers one `core.ping` and is then closed by the client.
fn ping_then_close(mut w: Wire) {
    w.accept_session("/api/current");
    let (id, _) = w.expect_call("core.ping");
    w.respond_ok(&id, json!("pong"));
    end(&mut w);
}

/// A loop on its own thread, built there, whose handle comes back to the caller, or `None` where io_uring is
/// unavailable. The loop's thread reports its thread id with it.
fn loop_thread(cfg: ApiConfig) -> Option<(ApiHandle<WsState, ApiFramer>, libc::pid_t, thread::JoinHandle<()>)> {
    let (built, handle) = mpsc::channel();
    let looper = thread::spawn(move || {
        let Some((mut lp, api)) = loop_or_skip(cfg) else {
            let _ = built.send(None);
            return;
        };
        // SAFETY: gettid cannot fail.
        let tid = unsafe { libc::gettid() };
        built.send(Some((api, tid))).expect("the case's thread");
        lp.run().expect("run");
    });
    match handle.recv().expect("the loop's thread") {
        Some((api, tid)) => Some((api, tid, looper)),
        None => {
            join(looper);
            None
        }
    }
}

/// A waker that writes an eventfd, the wake a host executor polls beside the loop's ring.
struct EventWake(std::os::fd::OwnedFd);

impl EventWake {
    fn new() -> EventWake {
        // SAFETY: eventfd returns a fresh descriptor or -1.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        assert!(fd >= 0, "eventfd: {}", std::io::Error::last_os_error());
        // SAFETY: a fresh descriptor that nothing else owns.
        EventWake(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) })
    }

    /// Whether a wake landed since the last call.
    fn take(&self) -> bool {
        let mut count = 0u64;
        // SAFETY: reads 8 bytes into a valid u64 from a non-blocking eventfd.
        let n = unsafe { libc::read(self.0.as_raw_fd(), (&raw mut count).cast(), size_of::<u64>()) };
        n == size_of::<u64>() as isize
    }
}

impl std::task::Wake for EventWake {
    fn wake(self: std::sync::Arc<Self>) {
        let one = 1u64;
        // SAFETY: writes 8 bytes from a valid u64 to the eventfd.
        unsafe { libc::write(self.0.as_raw_fd(), (&raw const one).cast(), size_of::<u64>()) };
    }
}

/// Wait in `poll(2)` until one of `fds` reads ready, failing the case if none does by `give_up`. Every caller waits for
/// a wake that must come, so a wait that runs out is a lost wake, not a slow one.
fn wait_readable(fds: &[i32], give_up: Instant) {
    let mut polled: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let left = give_up.saturating_duration_since(Instant::now());
    assert!(!left.is_zero(), "the host was never woken");
    // SAFETY: `polled` is a valid array of `pollfd` of the length passed.
    let n = unsafe {
        libc::poll(
            polled.as_mut_ptr(),
            polled.len() as libc::nfds_t,
            left.as_millis() as i32,
        )
    };
    assert!(n >= 0, "poll: {}", std::io::Error::last_os_error());
    assert!(n > 0, "nothing woke the host by its deadline");
}

/// A host executor in its smallest form, driving an embedded loop: it polls one future, and between polls it waits in
/// `poll(2)` on the loop's ring and its own wake, and turns the loop with `turn_ready` whenever the ring reads ready.
fn drive<T>(lp: &RefCell<ApiLoop>, fut: impl Future<Output = T>) -> T {
    let wake = std::sync::Arc::new(EventWake::new());
    let waker = Waker::from(std::sync::Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    let ring = lp.borrow().as_fd().as_raw_fd();
    let host = wake.0.as_raw_fd();
    let give_up = Instant::now() + PATIENCE;
    loop {
        if let Poll::Ready(value) = fut.as_mut().poll(&mut cx) {
            return value;
        }
        loop {
            lp.borrow_mut().turn_ready().expect("turn_ready");
            if wake.take() {
                break;
            }
            wait_readable(&[ring, host], give_up);
            if wake.take() {
                break;
            }
        }
    }
}

/// Turn an embedded loop until it is stopped.
fn drive_until_stopped(lp: &RefCell<ApiLoop>) {
    let ring = lp.borrow().as_fd().as_raw_fd();
    let give_up = Instant::now() + PATIENCE;
    loop {
        lp.borrow_mut().turn_ready().expect("turn_ready");
        if lp.borrow().is_stopped() {
            return;
        }
        wait_readable(&[ring], give_up);
    }
}

/// An open and a call through the callback forms, where each callback starts the next operation, and then through the
/// future forms, which a host executor polls while it drives the loop with `turn_ready`. This catches a callback that
/// runs while the driver is borrowed, an answer routed to the wrong callback, and a future that resolves with something
/// other than what its callback would have been given.
#[test]
fn open_and_call_through_callbacks_and_through_futures() {
    let mock = serve(vec![Box::new(ping_then_close), Box::new(ping_then_close)]);
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    let (chained, chain_done) = oneshot::<()>();
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        lp.api_call(sid, "core.ping", &params!(), move |lp, answered| {
            log.borrow_mut()
                .push(answered.expect("the call").decode::<String>().expect("a string"));
            lp.api_close(sid);
            chained.settle(());
        })
        .expect("the call");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    let lp = RefCell::new(lp);
    let pong = drive(&lp, async {
        chain_done.await.expect("the callbacks ran");
        let open = lp.borrow_mut().api_open_fut(SessionOpts::default());
        let sid = open.await?;
        let call = lp.borrow_mut().api_call_fut(sid, "core.ping", &params!());
        let pong = call.await?;
        lp.borrow_mut().api_close(sid);
        pong.decode::<String>()
    });
    drive_until_stopped(&lp);
    assert_eq!(*seen.borrow(), ["pong"]);
    assert_eq!(pong.expect("the futures' calls"), "pong");
    drop(lp);
    join(served);
}

/// An open and a call that the host's own code starts outside any turn go out once it calls `flush`, and the host
/// then only waits for the ring to read ready before each `turn_ready`. This catches a dial, or the timer that defers
/// an answer, that waits for a turn which nothing brings.
#[test]
fn a_flush_hands_the_kernel_what_the_host_started() {
    let mock = serve_one(ping_then_close);
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        lp.api_call(sid, "core.ping", &params!(), move |lp, answered| {
            log.borrow_mut()
                .push(answered.expect("the call").decode::<String>().expect("a string"));
            lp.api_close(sid);
            lp.stop();
        })
        .expect("the call");
    })
    .expect("the open");
    lp.flush().expect("flush");
    let ring = lp.as_fd().as_raw_fd();
    let give_up = Instant::now() + PATIENCE;
    while !lp.is_stopped() {
        wait_readable(&[ring], give_up);
        lp.turn_ready().expect("turn_ready");
    }
    assert_eq!(*seen.borrow(), ["pong"]);
    let served = stop_when_served(lp.handle(), move || mock.join());
    let lp = RefCell::new(lp);
    drive_until_stopped(&lp);
    drop(lp);
    join(served);
}

/// Compiles only for a value that threads may share and copy.
fn shared_across_threads<T: Clone + Send + Sync>(_: &T) {}

/// Another thread opens a session and calls on it through the handle, blocking for one answer and taking the other in
/// a callback, which runs on the loop thread, and subscribes with callbacks of its own. This catches a handle whose
/// call never answers, a `call_with` whose callback is never run, one run off the loop thread, and a `subscribe_with`
/// whose callbacks hear nothing.
#[test]
fn a_handle_calls_from_another_thread() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        let (id, _) = w.expect_call("core.ping");
        w.respond_ok(&id, json!("pong"));
        let (id, params) = w.expect_call("core.echo");
        w.respond_ok(&id, params[0].clone());
        let (id, params) = w.expect_call("core.subscribe");
        assert_eq!(params, json!(["pool.query"]));
        w.respond_ok(&id, json!("sub-1"));
        w.send_notification(
            "collection_update",
            json!({ "msg": "added", "collection": "pool.query", "id": 5 }),
        );
        end(&mut w);
    });
    let Some((api, tid, looper)) = loop_thread(config(&mock)) else {
        return;
    };
    shared_across_threads(&api);
    let _stop = StopOnDrop(api.loop_handle().clone());
    let sid = wait_within(api.open(SessionOpts::default()))
        .expect("answered")
        .expect("the open");
    let pong = wait_within(api.call(sid, "core.ping", &params!()))
        .expect("answered")
        .expect("the call");
    assert_eq!(pong.decode::<String>().expect("a string"), "pong");
    let (answered, answer) = mpsc::channel();
    api.call_with(sid, "core.echo", &params!("back"), move |echoed| {
        // SAFETY: gettid cannot fail.
        let _ = answered.send((echoed.and_then(|r| r.decode::<String>()), unsafe { libc::gettid() }));
    });
    let (echoed, ran_on) = answer.recv_timeout(PATIENCE).expect("call_with never answered");
    assert_eq!(echoed.expect("the echo"), "back");
    assert_eq!(ran_on, tid, "call_with ran its callback off the loop thread");
    let (updated, update) = mpsc::channel();
    let (subscribed, subscription) = mpsc::channel();
    api.subscribe_with(
        sid,
        "pool.query",
        move |changed| {
            let _ = updated.send(changed.id);
        },
        move |sub| {
            let _ = subscribed.send(sub.is_ok());
        },
    );
    assert!(
        subscription
            .recv_timeout(PATIENCE)
            .expect("subscribe_with never answered"),
        "the subscription failed"
    );
    assert_eq!(update.recv_timeout(PATIENCE).expect("no update"), Some(json!(5)));
    api.close(sid);
    mock.join();
    api.loop_handle().stop();
    join(looper);
}

/// A close that the server starts on a session with no call outstanding reaches the session's close handler, with the
/// server's reason. This catches a ready session whose close is reported to no handler.
#[test]
fn a_close_by_the_server_reaches_the_close_handler() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        w.send_close(1000, "bye");
        w.expect_close();
        assert!(
            w.closed_within(PATIENCE),
            "the client held the connection open after the close"
        );
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(None));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        lp.api_on_closed(sid, move |lp, reason| {
            *log.borrow_mut() = Some((reason, lp.api_is_open(sid)));
            lp.stop();
        });
    })
    .expect("the open");
    lp.run().expect("run");
    assert_eq!(*seen.borrow(), Some(("peer closed (1000: bye)".to_owned(), false)));
    // The handler runs once the connection has closed, so the mock has its end with the loop still alive.
    mock.join();
}

/// A call that the server never answers fails at its timeout, which a timer of the loop fires with nothing else
/// arriving. This catches a session whose deadline sets no timer.
#[test]
fn a_call_times_out_from_a_timer() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        w.expect_call("slow.method");
        end(&mut w);
    });
    let timeout = Duration::from_millis(200);
    let Some((mut lp, _api)) = loop_or_skip(ApiConfig {
        call_timeout: Some(timeout),
        ..config(&mock)
    }) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(None));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        let called = Instant::now();
        lp.api_call(sid, "slow.method", &params!(), move |lp, answered| {
            *log.borrow_mut() = Some((format!("{:?}", answered.err()), called.elapsed()));
            lp.api_close(sid);
        })
        .expect("the call");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    let (answer, took) = seen.borrow_mut().take().expect("the call was answered");
    assert_eq!(answer, format!("{:?}", Some(ApiError::Timeout)));
    assert!(took >= timeout, "the call timed out after {took:?}");
    drop(lp);
    join(served);
}

/// A `-32000` holds the call for a backoff and then sends it again from the backlog. The backoff gets its clock only
/// from the expiry that follows each frame, so this catches a frame that is not followed by one, which leaves the
/// backlog held with no timer to release it.
#[test]
fn a_refusal_for_too_many_calls_releases_the_backlog_after_its_backoff() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        let (id, _) = w.expect_call("pool.create");
        w.respond_err(&id, -32000, "Too many concurrent calls", None);
        let (again, _) = w.expect_call("pool.create");
        assert_eq!(again, id, "the call went out again as itself");
        w.respond_ok(&again, json!(7));
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(None));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        let called = Instant::now();
        lp.api_call(sid, "pool.create", &params!(), move |lp, answered| {
            let id = answered.expect("the call").decode::<u32>().expect("a number");
            *log.borrow_mut() = Some((id, called.elapsed()));
            lp.api_close(sid);
        })
        .expect("the call");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    let (id, took) = seen.borrow_mut().take().expect("the call was answered");
    assert_eq!(id, 7);
    // The first backoff is at least half of its 100 ms window.
    assert!(
        took >= Duration::from_millis(50),
        "the call went out again after {took:?}"
    );
    drop(lp);
    join(served);
}

/// Queued items go out at the bulk tick with no flush asked for: the first at once, since the tick starts due, and the
/// next a tick after the first went. A flush sends the third at once. This catches a queue that no timer flushes, one
/// that flushes each item as it is queued, and a flush that waits for the tick.
#[test]
fn the_bulk_tick_flushes_what_is_queued() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        for item in 1..=3 {
            let (id, params) = w.expect_call("core.bulk");
            assert_eq!(params, json!(["a.method", [[item]]]));
            w.respond_ok(&id, json!([{ "result": item * 10, "error": null }]));
        }
        end(&mut w);
    });
    let tick = Duration::from_millis(300);
    let Some((mut lp, _api)) = loop_or_skip(ApiConfig {
        bulk_tick: tick,
        ..config(&mock)
    }) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        lp.api_queue_bulk(sid, "a.method", &params!(1), move |lp, first| {
            log.borrow_mut()
                .push((first.expect("the first item").decode::<u32>().expect("a number"), None));
            let queued = Instant::now();
            lp.api_queue_bulk(sid, "a.method", &params!(2), move |lp, second| {
                let second = second.expect("the second item").decode::<u32>().expect("a number");
                log.borrow_mut().push((second, Some(queued.elapsed())));
                let queued = Instant::now();
                lp.api_queue_bulk(sid, "a.method", &params!(3), move |lp, third| {
                    let third = third.expect("the third item").decode::<u32>().expect("a number");
                    log.borrow_mut().push((third, Some(queued.elapsed())));
                    lp.api_close(sid);
                })
                .expect("the third item");
                lp.api_flush_bulk();
            })
            .expect("the second item");
        })
        .expect("the first item");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    let seen = seen.borrow();
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert_eq!((seen[0].0, seen[1].0, seen[2].0), (10, 20, 30));
    let waited = seen[1].1.expect("timed");
    assert!(
        waited >= tick / 2,
        "the second item went out {waited:?} after it was queued"
    );
    let flushed = seen[2].1.expect("timed");
    assert!(
        flushed < tick / 2,
        "the flushed item went out {flushed:?} after it was queued"
    );
    drop(lp);
    join(served);
}

/// An open whose upgrade is never answered fails once at its timeout, the close handler set on it never runs, and the
/// client ends the connection itself with nothing sent after the upgrade request (RFC 6455 §4.1). This catches an open
/// that no timer bounds, a timed-out open that is reported a second time when its connection closes, and a close frame
/// sent ahead of the `101`.
#[test]
fn an_open_that_times_out_is_answered_once() {
    let mock = serve_one(|mut w: Wire| {
        w.refuse_upgrade("");
        assert!(
            w.closed_within(PATIENCE),
            "the client held open a connection whose upgrade it gave up on"
        );
    });
    let limit = Duration::from_millis(300);
    let Some((mut lp, _api)) = loop_or_skip(ApiConfig {
        connect_timeout: Some(limit),
        ..config(&mock)
    }) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    let opened = Instant::now();
    let sid = lp
        .api_open(SessionOpts::default(), move |_, answer| {
            log.borrow_mut()
                .push(format!("open: {:?} after {}", answer.err(), opened.elapsed() >= limit));
        })
        .expect("the open");
    let log = Rc::clone(&seen);
    lp.api_on_closed(sid, move |_, reason| log.borrow_mut().push(format!("closed: {reason}")));
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    settle(&mut lp);
    assert_eq!(
        *seen.borrow(),
        [format!("open: {:?} after true", Some(ApiError::Timeout))]
    );
    assert!(!lp.api_is_open(sid), "a session whose open failed is still open");
    drop(lp);
    join(served);
}

/// An open on an endpoint that pins an API version waits out a setup slower than `connect_timeout`, since middlewared
/// loads an older version on its first call. This catches an open timer that a pinned endpoint does not lengthen.
#[test]
fn a_pinned_endpoint_waits_out_a_slow_setup() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_upgrade("/api/v27.0.0");
        let (id, _) = w.expect_call("core.set_options");
        thread::sleep(Duration::from_secs(1));
        w.respond_ok(
            &id,
            json!({ "legacy_jobs": false, "private_methods": false, "py_exceptions": false }),
        );
        let (id, _) = w.expect_call("core.ping");
        w.respond_ok(&id, json!("pong"));
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(ApiConfig {
        endpoint: "/api/v27.0.0".into(),
        connect_timeout: Some(Duration::from_millis(100)),
        pinned_connect_timeout: Some(PATIENCE),
        ..config(&mock)
    }) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open waits out the slow setup");
        lp.api_call(sid, "core.ping", &params!(), move |lp, answered| {
            log.borrow_mut()
                .push(answered.expect("the call").decode::<String>().expect("a string"));
            lp.api_close(sid);
        })
        .expect("the call");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    assert_eq!(*seen.borrow(), ["pong"]);
    drop(lp);
    join(served);
}

/// An open that the caller closes before its dial completes answers once, after `api_close` returns, and the connection
/// that the dial opens later is closed with nothing sent on it. This catches a dial that comes up for a session that
/// has gone and is left open, and a close that answers the open before it returns.
#[test]
fn an_open_closed_while_it_dials_closes_the_connection_its_dial_opens() {
    let mock = serve_one(|mut w: Wire| {
        assert!(
            w.closed_within(PATIENCE),
            "the client held open a connection that no session serves"
        );
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    let sid = lp
        .api_open(SessionOpts::default(), move |_, answer| {
            log.borrow_mut().push(format!("{:?}", answer.err()));
        })
        .expect("the open");
    lp.api_on_closed(sid, |_, reason| panic!("the close handler ran: {reason}"));
    // Before any turn, so the dial has not even been submitted.
    lp.api_close(sid);
    assert!(
        seen.borrow().is_empty(),
        "the open was answered before api_close returned"
    );
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    settle(&mut lp);
    let closed = ApiError::Closed {
        reason: "the session was closed before it was ready".into(),
    };
    assert_eq!(*seen.borrow(), [format!("{:?}", Some(closed))]);
    drop(lp);
    join(served);
}

/// An open answers once when the session closes during its setup, whether the server closes it or the caller does,
/// and the close handler set on it never runs. This catches a close before ready that reaches the close handler and
/// not the open, and a close by the caller that the open hears as a later transport close.
#[test]
fn a_close_during_setup_answers_the_open_once() {
    let server_closes = |mut w: Wire| {
        w.accept_upgrade("/api/current");
        w.expect_call("core.set_options");
        w.send_close(1001, "going away");
        end(&mut w);
    };
    let caller_closes = |mut w: Wire| {
        w.accept_upgrade("/api/current");
        w.expect_call("core.set_options");
        // The caller's event handler closes the session as this arrives.
        w.send_notification("setup.underway", json!({}));
        end(&mut w);
    };
    let mock = serve(vec![Box::new(server_closes), Box::new(caller_closes)]);
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    let first = lp
        .api_open(SessionOpts::default(), move |lp, answer| {
            log.borrow_mut().push(format!("first: {:?}", answer.err()));
            let log = Rc::clone(&log);
            let second = lp
                .api_open(SessionOpts::default(), move |_, answer| {
                    log.borrow_mut().push(format!("second: {:?}", answer.err()));
                })
                .expect("the second open");
            lp.api_on_event(second, move |lp, _| lp.api_close(second));
            lp.api_on_closed(second, |_, reason| {
                panic!("the second session's close handler ran: {reason}")
            });
        })
        .expect("the first open");
    lp.api_on_closed(first, |_, reason| {
        panic!("the first session's close handler ran: {reason}")
    });
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    settle(&mut lp);
    let closed = |reason: &str| {
        format!(
            "{:?}",
            Some(ApiError::Closed {
                reason: reason.to_owned()
            })
        )
    };
    assert_eq!(
        *seen.borrow(),
        [
            format!("first: {}", closed("peer closed (1001: going away)")),
            format!("second: {}", closed("the session was closed before it was ready")),
        ]
    );
    drop(lp);
    join(served);
}

/// A subscription's handler takes each update for its collection, from the first state that an event source sends
/// before the subscribe's answer until the subscription ends, and the session's event handler takes an update that no
/// subscription does. This catches a pending subscription that misses its first state, a handler that does not go back
/// after it runs, one that outlives its unsubscribe, and an update that no subscription takes reaching no one.
#[test]
fn a_subscription_takes_its_updates_until_it_ends() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        let update = |id: u32| json!({ "msg": "changed", "collection": "pool.query", "id": id });
        let (id, params) = w.expect_call("core.subscribe");
        assert_eq!(params, json!(["pool.query"]));
        w.send_notification("collection_update", update(1));
        w.respond_ok(&id, json!("sub-1"));
        w.send_notification("collection_update", update(2));
        let (id, params) = w.expect_call("core.unsubscribe");
        assert_eq!(params, json!(["sub-1"]));
        w.respond_ok(&id, json!(null));
        w.send_notification("collection_update", update(3));
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        let sub = Rc::new(Cell::new(None));
        let (heard, ended, said) = (Rc::clone(&log), Rc::clone(&log), Rc::clone(&log));
        let (unsubscribing, subscribed) = (Rc::clone(&sub), Rc::clone(&sub));
        lp.api_on_event(sid, move |lp, event| {
            match event {
                ApiEvent::CollectionUpdate { update, .. } => said.borrow_mut().push(format!("event {:?}", update.id)),
                other => panic!("an event that no subscription takes: {other:?}"),
            }
            lp.api_close(sid);
        });
        lp.api_subscribe(
            sid,
            "pool.query",
            move |lp, update| {
                heard.borrow_mut().push(format!("update {:?}", update.id));
                if update.id == Some(json!(2)) {
                    let sub = unsubscribing.get().expect("subscribed by now");
                    let ended = Rc::clone(&ended);
                    lp.api_unsubscribe(sid, sub, move |_, done| {
                        done.expect("the unsubscribe");
                        ended.borrow_mut().push("unsubscribed".to_owned());
                    })
                    .expect("the unsubscribe");
                }
            },
            move |_, sub| {
                subscribed.set(Some(sub.expect("the subscribe")));
                log.borrow_mut().push("subscribed".to_owned());
            },
        )
        .expect("the subscribe");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    let id = |id: u32| Some(json!(id));
    assert_eq!(
        *seen.borrow(),
        [
            format!("update {:?}", id(1)),
            "subscribed".to_owned(),
            format!("update {:?}", id(2)),
            "unsubscribed".to_owned(),
            format!("event {:?}", id(3)),
        ]
    );
    drop(lp);
    join(served);
}

/// A subscription to `*` takes the updates of every collection, which middlewared sends under their own names. This
/// catches a wildcard that is matched as a collection name.
#[test]
fn a_wildcard_subscription_takes_every_collection() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        let (id, params) = w.expect_call("core.subscribe");
        assert_eq!(params, json!(["*"]));
        w.respond_ok(&id, json!("sub-1"));
        w.send_notification(
            "collection_update",
            json!({ "msg": "changed", "collection": "pool.query", "id": 1 }),
        );
        w.send_notification(
            "collection_update",
            json!({ "msg": "added", "collection": "core.get_jobs", "id": 2 }),
        );
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        lp.api_on_event(sid, |_, event| {
            panic!("an event that the wildcard did not take: {event:?}")
        });
        lp.api_subscribe(
            sid,
            "*",
            move |lp, update| {
                log.borrow_mut().push(format!("{} {:?}", update.collection, update.id));
                if update.id == Some(json!(2)) {
                    lp.api_close(sid);
                }
            },
            |_, sub| {
                sub.expect("the subscribe");
            },
        )
        .expect("the subscribe");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    assert_eq!(
        *seen.borrow(),
        [
            format!("pool.query {:?}", Some(json!(1))),
            format!("core.get_jobs {:?}", Some(json!(2))),
        ]
    );
    drop(lp);
    join(served);
}

/// A subscription that middlewared ends (`notify_unsubscribed`) takes no more updates, and the session's event handler
/// hears the end with the server's error. This catches a subscription that outlives the server's end of it.
#[test]
fn a_subscription_that_the_server_ends_takes_no_more_updates() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        let update = |id: u32| json!({ "msg": "changed", "collection": "pool.query", "id": id });
        let (id, _) = w.expect_call("core.subscribe");
        w.respond_ok(&id, json!("sub-1"));
        w.send_notification("collection_update", update(1));
        w.send_notification(
            "notify_unsubscribed",
            json!({
                "collection": "pool.query",
                "error": {
                    "error": 5,
                    "errname": "EIO",
                    "reason": "the event source failed",
                    "trace": null,
                    "extra": null,
                },
            }),
        );
        w.send_notification("collection_update", update(2));
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        let said = Rc::clone(&log);
        lp.api_on_event(sid, move |lp, event| match event {
            ApiEvent::SubscriptionEnded { collection, error, .. } => {
                let reason = error.as_ref().and_then(|e| e["reason"].as_str()).map(str::to_owned);
                said.borrow_mut().push(format!("ended {collection}: {reason:?}"));
            }
            ApiEvent::CollectionUpdate { update, .. } => {
                said.borrow_mut().push(format!("event {:?}", update.id));
                lp.api_close(sid);
            }
            other => panic!("an event that the case does not expect: {other:?}"),
        });
        lp.api_subscribe(
            sid,
            "pool.query",
            move |_, update| {
                assert_eq!(
                    update.id,
                    Some(json!(1)),
                    "an update reached the subscription that the server ended"
                );
                log.borrow_mut().push(format!("update {:?}", update.id));
            },
            |_, sub| {
                sub.expect("the subscribe");
            },
        )
        .expect("the subscribe");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    assert_eq!(
        *seen.borrow(),
        [
            format!("update {:?}", Some(json!(1))),
            format!("ended pool.query: {:?}", Some("the event source failed")),
            format!("event {:?}", Some(json!(2))),
        ]
    );
    drop(lp);
    join(served);
}

/// `attach` refuses a loop whose configuration cannot carry the client, naming the rule, an endpoint that the client
/// does not speak, and a second client on one loop. This catches each rule that it does not check.
#[test]
fn attach_refuses_a_loop_that_cannot_carry_the_client() {
    let api = ApiConfig::default();
    let fits = api.client_config();
    let minute = Some(Duration::from_secs(60));
    for (host, rule) in [
        (ClientConfig::default(), AttachError::MatchReplies),
        (
            ClientConfig {
                max_reply_bytes: api.max_message_bytes - 1,
                ..fits
            },
            AttachError::MaxReplyBytes,
        ),
        (
            ClientConfig {
                idle_timeout: minute,
                ..fits
            },
            AttachError::IdleTimeout,
        ),
        (
            ClientConfig {
                response_timeout: minute,
                ..fits
            },
            AttachError::ResponseTimeout,
        ),
    ] {
        let Some(mut lp) = host_loop_or_skip(host, frame as ApiFramer) else {
            return;
        };
        match attach(&mut lp, api.clone()) {
            Err(ApiError::Attach(why)) => assert_eq!(why, rule),
            Err(err) => panic!("refused for {err} rather than {rule:?}"),
            Ok(_) => panic!("attached to a loop that breaks {rule:?}"),
        }
    }
    // Without reply matching every frame arrives unmatched, as a push does.
    let unmatched = ClientConfig {
        expect_server_push: false,
        match_replies: false,
        ..fits
    };
    let Some(mut lp) = host_loop_or_skip(unmatched, frame as ApiFramer) else {
        return;
    };
    let old = ApiConfig {
        endpoint: "/api/v25.04.0".into(),
        ..api.clone()
    };
    assert!(matches!(
        attach(&mut lp, old),
        Err(ApiError::UnsupportedApiVersion { .. })
    ));
    attach(&mut lp, api.clone()).expect("a loop without reply matching");
    match attach(&mut lp, api) {
        Err(ApiError::Attach(why)) => assert_eq!(why, AttachError::AlreadyAttached),
        other => panic!("a second client attached: {other:?}"),
    }
}

/// A host's connection state, with an arm for a protocol of its own.
enum HostConn {
    Api(WsState),
    Line,
}

impl ApiConn for HostConn {
    fn api_conn(ws: WsState) -> Self {
        HostConn::Api(ws)
    }
}

type HostFramer = fn(&[u8], &mut HostConn) -> Framing;

/// The host's framer: an API connection's frames, and a line protocol's lines.
fn host_frame(buf: &[u8], conn: &mut HostConn) -> Framing {
    match conn {
        HostConn::Api(ws) => frame(buf, ws),
        HostConn::Line => match buf.iter().position(|&b| b == b'\n') {
            Some(at) => Framing::Complete {
                header_len: at + 1,
                body_len: 0,
            },
            None if buf.is_empty() => Framing::More,
            None if buf.len() > 1024 => Framing::Invalid,
            None => Framing::MoreInMessage,
        },
    }
}

/// A host whose connection state has an arm for a line protocol of its own carries an API session beside a line
/// connection, and the session's close leaves the line connection working. The driver holds the client to
/// `max_sessions` whatever room the host's pool has. This catches a driver that takes another open past
/// `max_sessions`.
#[test]
fn a_host_shares_its_loop_with_another_protocol() {
    let mock = serve_one(ping_then_close);
    let dir = truenas_ros::tempdir().expect("tempdir");
    let line_path = dir.path().join("line.sock");
    let listener = UnixListener::bind(&line_path).expect("bind the line socket");
    let line_server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut writer = stream.try_clone().expect("clone");
        let mut lines = Vec::new();
        for line in BufReader::new(stream).lines() {
            let line = line.expect("a line");
            writer
                .write_all(format!("{}\n", line.to_uppercase()).as_bytes())
                .expect("echo");
            lines.push(line);
        }
        lines
    });
    let api = ApiConfig {
        max_sessions: 1,
        ..config(&mock)
    };
    let host = ClientConfig {
        pool_size: 8,
        ..api.client_config()
    };
    let Some(mut lp) = host_loop_or_skip(host, host_frame as HostFramer) else {
        return;
    };
    attach(&mut lp, api).expect("attach");
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    // The session opens once the line connection is up, so the line is there when the session's call writes to it.
    let line = lp
        .connect(
            ServerAddr::Unix(line_path),
            ConnectOpts::default(),
            HostConn::Line,
            move |lp, up| {
                let line = up.expect("the line connection");
                lp.send(line, b"hello\n".to_vec()).expect("send");
                lp.api_open(SessionOpts::default(), move |lp, opened| {
                    let sid = opened.expect("the open");
                    lp.api_call(sid, "core.ping", &params!(), move |lp, answered| {
                        log.borrow_mut()
                            .push(answered.expect("the call").decode::<String>().expect("a string"));
                        lp.api_close(sid);
                        lp.send(line, b"again\n".to_vec()).expect("send");
                    })
                    .expect("the call");
                })
                .expect("the open");
                match lp.api_open(SessionOpts::default(), |_, _| panic!("a refused open answered")) {
                    Err(ApiError::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "{err}"),
                    other => panic!("an open past max_sessions was taken: {other:?}"),
                }
            },
        )
        .expect("dial the line server");
    let log = Rc::clone(&seen);
    lp.on_message(line, move |lp, message| {
        let text = String::from_utf8(message.header).expect("a line");
        log.borrow_mut().push(text.trim_end().to_owned());
        if text == "AGAIN\n" {
            lp.close(line);
        }
    });
    let served = stop_when_served(lp.handle(), move || {
        mock.join();
        assert_eq!(join(line_server), ["hello", "again"]);
    });
    lp.run().expect("run");
    let mut seen = seen.borrow().clone();
    seen.sort();
    assert_eq!(seen, ["AGAIN", "HELLO", "pong"]);
    drop(lp);
    join(served);
}

/// Dropping the loop answers a handle's call that it still owed `Dropped`, and runs a `call_with` callback that it
/// still held with `ApiError::Closed`. This catches a driver that outlives its loop, and a guarded callback dropped
/// with no answer.
#[test]
fn dropping_the_loop_answers_what_it_owes() {
    let (arrived, both_arrived) = mpsc::channel();
    let mock = serve_one(move |mut w: Wire| {
        w.accept_session("/api/current");
        w.expect_call("slow.one");
        w.expect_call("slow.two");
        arrived.send(()).expect("the case's thread");
        // The loop drops rather than closing, so the connection ends with no close frame.
        assert!(w.closed_within(PATIENCE), "the dropped loop left its connection open");
    });
    let Some((api, _, looper)) = loop_thread(config(&mock)) else {
        return;
    };
    let _stop = StopOnDrop(api.loop_handle().clone());
    let sid = wait_within(api.open(SessionOpts::default()))
        .expect("answered")
        .expect("the open");
    let owed = api.call(sid, "slow.one", &params!());
    let (answered, answer) = mpsc::channel();
    api.call_with(sid, "slow.two", &params!(), move |result| {
        let _ = answered.send(result);
    });
    both_arrived
        .recv_timeout(PATIENCE)
        .expect("the calls reached the server");
    api.loop_handle().stop();
    join(looper);
    assert_eq!(wait_within(owed).err(), Some(Dropped));
    match answer.recv_timeout(PATIENCE).expect("call_with never answered") {
        Err(ApiError::Closed { .. }) => {}
        other => panic!("call_with answered {other:?}"),
    }
    mock.join();
}

/// The voluntary context switches of the calling thread so far.
fn voluntary_switches() -> i64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: `usage` is a valid out-pointer for getrusage.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()) };
    assert_eq!(rc, 0, "getrusage: {}", std::io::Error::last_os_error());
    // SAFETY: getrusage succeeded, so `usage` is initialized.
    unsafe { usage.assume_init() }.ru_nvcsw
}

/// A loop with a session open and nothing in flight waits in its ring for as long as it is asked to and sleeps once,
/// after an open, a call and a bulk item have each armed a timer and been answered. Each of those timers would fire
/// inside the wait if it were left armed. This catches a timer left armed once nothing waits on it, such as an open's
/// after the open is answered, a call's deadline after its answer, or a tick with nothing queued.
#[test]
fn an_idle_loop_with_a_session_open_does_not_wake() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        let (id, _) = w.expect_call("core.ping");
        w.respond_ok(&id, json!("pong"));
        let (id, _) = w.expect_call("core.bulk");
        w.respond_ok(&id, json!([{ "result": 1, "error": null }]));
        end(&mut w);
    });
    let window = Duration::from_secs(2);
    let cfg = ApiConfig {
        connect_timeout: Some(window / 2),
        call_timeout: Some(window / 4),
        bulk_tick: Duration::from_millis(20),
        ..config(&mock)
    };
    let Some((mut lp, _api)) = loop_or_skip(cfg) else {
        return;
    };
    let session = Rc::new(Cell::new(None));
    let idle = Rc::clone(&session);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        lp.api_call(sid, "core.ping", &params!(), move |lp, answered| {
            answered.expect("the call");
            lp.api_queue_bulk(sid, "a.method", &params!(1), move |_, item| {
                item.expect("the item");
                idle.set(Some(sid));
            })
            .expect("the item");
        })
        .expect("the call");
    })
    .expect("the open");
    let started = Instant::now();
    let sid = loop {
        if let Some(sid) = session.get() {
            break sid;
        }
        assert!(started.elapsed() < PATIENCE, "the session never went idle");
        lp.turn(Some(PATIENCE)).expect("turn");
    };
    // The last answers' own sends may still complete, so the loop settles before it is timed.
    settle(&mut lp);
    let switches = voluntary_switches();
    let at = Instant::now();
    lp.turn(Some(window)).expect("turn");
    let (waited, slept) = (at.elapsed(), voluntary_switches() - switches);
    assert!(waited >= window, "the idle loop woke after {waited:?}");
    assert!(slept <= 1, "the idle loop slept {slept} times in {waited:?}");
    lp.api_close(sid);
    let _watchdog = watchdog(&mut lp);
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    drop(lp);
    join(served);
}

/// A call whose frame the transport refuses fails its session, and its callback runs after `api_call` has returned,
/// while the caller still holds a borrow that the callback takes. This catches an operation that delivers what it
/// caused before it returns.
#[test]
fn a_send_that_the_loop_refuses_is_answered_after_the_call_returns() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        assert!(
            w.closed_within(PATIENCE),
            "the client held open a session that it could not send on"
        );
    });
    let api = config(&mock);
    let host = ClientConfig {
        max_send_backlog: 16 * 1024,
        ..api.client_config()
    };
    let Some(mut lp) = host_loop_or_skip(host, frame as ApiFramer) else {
        return;
    };
    attach(&mut lp, api).expect("attach");
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let returned = Rc::new(Cell::new(false));
    let (log, after) = (Rc::clone(&seen), Rc::clone(&returned));
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        let held = log.borrow_mut();
        let (log2, after2) = (Rc::clone(&log), Rc::clone(&after));
        lp.api_call(
            sid,
            "big.method",
            &params!("x".repeat(32 * 1024)),
            move |_, answered| {
                log2.borrow_mut()
                    .push(format!("returned first: {}, {:?}", after2.get(), answered.err()));
            },
        )
        .expect("the call");
        after.set(true);
        drop(held);
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    let seen = seen.borrow();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(
        seen[0].starts_with("returned first: true, Some(Closed { reason: \"send failed: "),
        "{}",
        seen[0]
    );
    drop(lp);
    join(served);
}

/// A caller that stops awaiting an open can still name the session, use it and close it. This catches an open future
/// that holds the only name for a session the loop goes on to open, which would serve and hold its `max_sessions`
/// slot for the life of the loop with nothing able to close it.
#[test]
fn a_dropped_open_future_leaves_its_session_nameable() {
    let mock = serve_one(ping_then_close);
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let open = lp.api_open_fut(SessionOpts::default());
    let session = open.session().expect("the open future named no session");
    // The host gave up on the answer, as one racing the open against a deadline of its own does.
    drop(open);
    let lp = RefCell::new(lp);
    // Nothing awaits the open, so the host waits for the session to serve before it calls on it.
    let pong = drive(&lp, async {
        loop {
            let nap = lp.borrow_mut().sleep(Duration::from_millis(20));
            nap.await;
            let call = lp.borrow_mut().api_call_fut(session, "core.ping", &params!());
            match call.await {
                Err(ApiError::Closed { .. }) => continue,
                answer => break answer,
            }
        }
    });
    assert_eq!(
        pong.expect("a call on the session the dropped future named")
            .decode::<String>()
            .expect("a string"),
        "pong"
    );
    lp.borrow_mut().api_close(session);
    let served = stop_when_served(lp.borrow().handle(), move || mock.join());
    drive_until_stopped(&lp);
    assert!(
        !lp.borrow().api_is_open(session),
        "the session the dropped future named did not close"
    );
    drop(lp);
    join(served);
}

/// A callback that panics loses nothing else once the host has caught the panic and runs the loop again. The event
/// handler that panicked hears the next event, and the answers queued behind one that panicked still run. This catches
/// a handler dropped in the unwind, a session whose connection lost its message handler there, and a panic that
/// strands the rest of the driver's queue until another operation happens to arm its delivery.
#[test]
fn a_callback_that_panics_loses_nothing_else() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        w.send_notification("one", json!([]));
        w.send_notification("two", json!([]));
        w.expect_call("core.ping");
        w.expect_call("core.ping");
        // One close fails both calls and ends the session, which queues three answers at once.
        w.send_close(1000, "bye");
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        let closed = Rc::clone(&log);
        lp.api_on_closed(sid, move |lp, _| {
            closed.borrow_mut().push("closed");
            lp.stop();
        });
        lp.api_on_event(sid, move |lp, event| {
            let ApiEvent::Notification { method, .. } = event else {
                return;
            };
            assert_ne!(method, "one", "the handler panics on its first event");
            log.borrow_mut().push("two");
            lp.api_call(sid, "core.ping", &params!(), |_, _| panic!("the first answer panics"))
                .expect("the first ping");
            let second = Rc::clone(&log);
            lp.api_call(sid, "core.ping", &params!(), move |_, answer| {
                assert!(answer.is_err(), "the close answered the second ping");
                second.borrow_mut().push("second");
            })
            .expect("the second ping");
        });
    })
    .expect("the open");
    for whose in ["the handler's", "the answer's"] {
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lp.run()));
        assert!(unwound.is_err(), "{whose} panic did not reach the host");
    }
    lp.run().expect("run");
    assert_eq!(*seen.borrow(), ["two", "second", "closed"]);
    drop(lp);
    mock.join();
}
