//! The client's callback loop, against an in-process `net::server` that echoes length-prefixed messages, and a std UDP
//! socket for datagrams. A loop runs on the thread that made it, so a case with a server runs the loop on a spawned
//! thread while the server serves on the test thread.
//!
//! The cases need io_uring and skip without it, unless `TRUENAS_ROS_REQUIRE_IO_URING=1`.
#![cfg(all(target_os = "linux", feature = "net-client-async", feature = "net-server"))]

use std::cell::RefCell;
use std::net::{SocketAddrV4, TcpListener};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};
use truenas_ros::net::client::{ClientConfig, ClientLoop, ConnectOpts, Dropped, Stopped};
use truenas_ros::net::server::{Endian, PrefixWidth, Server, ServerAddr, ShutdownHandle, length_prefixed};
use truenas_ros::net::{ClientAddr, CloseReason, Framing};
use truenas_ros::{Errno, Error};

type Frame = fn(&[u8], &mut ()) -> Framing;
type Loop = ClientLoop<(), Frame>;

/// How long a case waits before it gives up.
const PATIENCE: Duration = Duration::from_secs(10);

/// The replies' framer: a 4-byte big-endian length, then the body.
fn frame_reply(buf: &[u8], state: &mut ()) -> Framing {
    truenas_ros::net::length_prefix_header::<()>(PrefixWidth::U32, Endian::Big, false)(buf, state)
}

/// `payload` behind its 4-byte big-endian length.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut pdu = (payload.len() as u32).to_be_bytes().to_vec();
    pdu.extend_from_slice(payload);
    pdu
}

fn unavailable(err: &Error) -> bool {
    let skip = matches!(
        err,
        Error::Errno(Errno::EPERM | Errno::ENOSYS | Errno::EACCES | Errno::ENOMEM)
    );
    assert!(
        !skip || std::env::var_os("TRUENAS_ROS_REQUIRE_IO_URING").is_none(),
        "TRUENAS_ROS_REQUIRE_IO_URING set but io_uring unavailable: {err}"
    );
    skip
}

/// A loop under `config`, or `None` where io_uring is unavailable.
fn new_loop(config: ClientConfig) -> Option<Loop> {
    match ClientLoop::new(config, frame_reply as Frame) {
        Ok(event_loop) => Some(event_loop),
        Err(err) if unavailable(&err) => None,
        Err(err) => panic!("loop: {err}"),
    }
}

/// Stops a loop after [`PATIENCE`], so a case that waits for something that never comes fails rather than hangs. It
/// stops the loop both from a timer and from a thread through a handle, so neither a broken timer nor a broken wake
/// leaves the case hanging alone.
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

fn watchdog(event_loop: &mut Loop) -> Watchdog {
    event_loop.timer(PATIENCE, |event_loop| {
        event_loop.stop();
        panic!("the case did not finish in time");
    });
    let handle = event_loop.handle();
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

struct ShutdownOnDrop(ShutdownHandle);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// Serve `handler` on loopback and run `body` on a thread of its own with the server's address.
fn with_server<H>(handler: H, body: impl FnOnce(SocketAddrV4) + Send + 'static)
where
    H: FnMut(&[u8], &[u8], &ClientAddr) -> Option<Vec<u8>>,
{
    let addr = ServerAddr::Tcp("127.0.0.1:0".parse().unwrap());
    let mut server = match Server::bind([addr], length_prefixed(PrefixWidth::U32, Endian::Big, false, handler)) {
        Ok(server) => server,
        Err(err) if unavailable(&err) => return,
        Err(err) => panic!("bind: {err}"),
    };
    let ServerAddr::Tcp(v4) = server.local_addrs().remove(0) else {
        panic!("a TCP listener");
    };
    let stop = server.shutdown_handle();
    let client = thread::spawn(move || {
        let _stop = ShutdownOnDrop(stop);
        body(v4);
    });
    server.serve_forever().expect("serve");
    client.join().expect("the client thread");
}

fn echo(_header: &[u8], body: &[u8], _peer: &ClientAddr) -> Option<Vec<u8>> {
    Some(frame(body))
}

/// A connect's callback runs with the connection, and a reply's callback can send the next request, whose reply
/// reaches its own callback. This catches a connect or reply that runs no callback, a reply routed to another
/// request's callback, and a callback that cannot start the next operation.
#[test]
fn requests_chain_through_callbacks() {
    with_server(echo, |addr| {
        let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
            return;
        };
        let _watchdog = watchdog(&mut event_loop);
        let seen = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&seen);
        event_loop
            .connect(
                ServerAddr::Tcp(addr),
                ConnectOpts::default(),
                (),
                move |event_loop, up| {
                    let conn = up.expect("connected");
                    let log2 = Rc::clone(&log);
                    event_loop
                        .request(conn, frame(b"one"), move |event_loop, reply| {
                            log2.borrow_mut().push(reply.expect("a reply").body.to_vec());
                            event_loop
                                .request(conn, frame(b"two"), move |event_loop, reply| {
                                    log2.borrow_mut().push(reply.expect("a reply").body.to_vec());
                                    event_loop.stop();
                                })
                                .unwrap();
                        })
                        .unwrap();
                },
            )
            .unwrap();
        event_loop.run().unwrap();
        assert_eq!(*seen.borrow(), [b"one".to_vec(), b"two".to_vec()]);
    });
}

/// A connect that fails runs its callback with the errno. This catches a failed connect that runs no callback.
#[test]
fn a_failed_connect_runs_its_callback() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let refused = TcpListener::bind("127.0.0.1:0").unwrap();
    let std::net::SocketAddr::V4(addr) = refused.local_addr().unwrap() else {
        unreachable!("bound v4");
    };
    drop(refused);
    let seen = Rc::new(RefCell::new(None));
    let log = Rc::clone(&seen);
    event_loop
        .connect(
            ServerAddr::Tcp(addr),
            ConnectOpts::default(),
            (),
            move |event_loop, up| {
                *log.borrow_mut() = Some(up);
                event_loop.stop();
            },
        )
        .unwrap();
    event_loop.run().unwrap();
    assert_eq!(*seen.borrow(), Some(Err(Errno::ECONNREFUSED)));
}

/// A loop that a callback stops returns from `run`. This catches a stop from the loop's own thread that leaves the
/// loop parked in the ring, which the watchdog's handle would otherwise rescue, since a handle's stop pokes the wake.
#[test]
fn a_stop_from_a_callback_returns_from_run() {
    // The loop thread sends whether it ran, so a skip is told apart from a hang.
    let (done, wait) = mpsc::channel::<bool>();
    let runner = thread::spawn(move || {
        let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
            let _ = done.send(false);
            return;
        };
        // The timer is due when `run` first turns, and a timer fires with no poke behind it.
        event_loop.timer(Duration::ZERO, |event_loop| event_loop.stop());
        event_loop.run().expect("run");
        let _ = done.send(true);
    });
    let answer = wait.recv_timeout(PATIENCE);
    assert_ne!(
        answer,
        Err(mpsc::RecvTimeoutError::Timeout),
        "run() did not return after a callback stopped the loop"
    );
    if let Err(panic) = runner.join() {
        std::panic::resume_unwind(panic);
    }
}

/// What was set on a connection that never comes up goes when its connect fails. This catches a failed connect that
/// keeps the handlers set on its id, which then hold what they captured for the life of the loop.
#[test]
fn a_failed_connect_drops_what_was_set_on_it() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let refused = TcpListener::bind("127.0.0.1:0").unwrap();
    let std::net::SocketAddr::V4(addr) = refused.local_addr().unwrap() else {
        unreachable!("bound v4");
    };
    drop(refused);
    let conn = event_loop
        .connect(ServerAddr::Tcp(addr), ConnectOpts::default(), (), |event_loop, up| {
            assert_eq!(up, Err(Errno::ECONNREFUSED));
            event_loop.stop();
        })
        .unwrap();
    let held = Rc::new(());
    let (closing, messaging) = (Rc::clone(&held), Rc::clone(&held));
    event_loop.on_close(conn, move |_, _| drop(closing));
    event_loop.on_message(conn, move |_, _| {
        let _ = &messaging;
    });
    assert_eq!(Rc::strong_count(&held), 3, "the handlers were refused");
    event_loop.run().unwrap();
    assert_eq!(
        Rc::strong_count(&held),
        1,
        "a failed connect kept the handlers set on its id"
    );
}

/// A close callback set on the connection that `connect` returned runs when that connection closes. This catches a
/// loop that drops the callback because the connection is still connecting, which it is until the connect callback
/// runs, and which no error or return value reports.
#[test]
fn a_close_callback_set_before_the_connect_completes_still_runs() {
    with_server(echo, |addr| {
        let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
            return;
        };
        let _watchdog = watchdog(&mut event_loop);
        let seen = Rc::new(RefCell::new(None));
        let log = Rc::clone(&seen);
        let conn = event_loop
            .connect(ServerAddr::Tcp(addr), ConnectOpts::default(), (), |event_loop, up| {
                let conn = up.expect("the connect");
                event_loop.close(conn);
            })
            .unwrap();
        event_loop.on_close(conn, move |event_loop, reason| {
            *log.borrow_mut() = Some(reason);
            event_loop.stop();
        });
        event_loop.run().unwrap();
        assert_eq!(*seen.borrow(), Some(CloseReason::ShuttingDown));
    });
}

/// A message handler set on the connection that `connect` returned receives that connection's messages. This catches
/// a loop that drops the handler because the connection is still connecting, as it dropped the close callback.
#[test]
fn a_message_handler_set_before_the_connect_completes_still_runs() {
    with_server(echo, |addr| {
        let Some(mut event_loop) = new_loop(ClientConfig {
            expect_server_push: true,
            ..ClientConfig::default()
        }) else {
            return;
        };
        let _watchdog = watchdog(&mut event_loop);
        let seen = Rc::new(RefCell::new(0usize));
        let count = Rc::clone(&seen);
        let conn = event_loop
            .connect(ServerAddr::Tcp(addr), ConnectOpts::default(), (), |event_loop, up| {
                let conn = up.expect("the connect");
                event_loop.send(conn, frame(b"ping")).expect("send");
            })
            .unwrap();
        event_loop.on_message(conn, move |event_loop, message| {
            *count.borrow_mut() += 1;
            assert_eq!(message.body.as_ref(), b"ping");
            event_loop.stop();
        });
        event_loop.run().unwrap();
        assert_eq!(
            *seen.borrow(),
            1,
            "the handler set before the connect came up saw no message"
        );
    });
}

/// A connection that closes fails each request it still owes, in the order they were sent, and then runs its close
/// callback. This catches a close that drops the callbacks of its requests unrun, and one that runs no close callback.
#[test]
fn a_close_fails_the_requests_it_owes() {
    with_server(
        |_: &[u8], _: &[u8], _: &ClientAddr| None,
        |addr| {
            let Some(mut event_loop) = new_loop(ClientConfig {
                max_in_flight: 2,
                ..ClientConfig::default()
            }) else {
                return;
            };
            let _watchdog = watchdog(&mut event_loop);
            let seen = Rc::new(RefCell::new(Vec::new()));
            let log = Rc::clone(&seen);
            event_loop
                .connect(
                    ServerAddr::Tcp(addr),
                    ConnectOpts::default(),
                    (),
                    move |event_loop, up| {
                        let conn = up.expect("connected");
                        for word in ["first", "second"] {
                            let log = Rc::clone(&log);
                            event_loop
                                .request(conn, frame(word.as_bytes()), move |_, reply| {
                                    log.borrow_mut().push(format!("{word}: {:?}", reply.err()));
                                })
                                .unwrap();
                        }
                        let log = Rc::clone(&log);
                        event_loop.on_close(conn, move |event_loop, reason| {
                            log.borrow_mut().push(format!("closed: {reason:?}"));
                            event_loop.stop();
                        });
                        event_loop.close(conn);
                    },
                )
                .unwrap();
            event_loop.run().unwrap();
            let reason = CloseReason::ShuttingDown;
            assert_eq!(
                *seen.borrow(),
                [
                    format!("first: {:?}", Some(reason)),
                    format!("second: {:?}", Some(reason)),
                    format!("closed: {reason:?}"),
                ]
            );
        },
    );
}

/// Without reply matching every reply is a message, and each reaches the connection's handler, which stays installed.
/// This catches a message that reaches no handler, and a handler dropped after its first message.
#[test]
fn messages_reach_their_handler() {
    with_server(echo, |addr| {
        let Some(mut event_loop) = new_loop(ClientConfig {
            match_replies: false,
            ..ClientConfig::default()
        }) else {
            return;
        };
        let _watchdog = watchdog(&mut event_loop);
        let seen = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&seen);
        event_loop
            .connect(
                ServerAddr::Tcp(addr),
                ConnectOpts::default(),
                (),
                move |event_loop, up| {
                    let conn = up.expect("connected");
                    event_loop.on_message(conn, move |event_loop, message| {
                        log.borrow_mut().push(message.body.to_vec());
                        if log.borrow().len() == 2 {
                            event_loop.stop();
                        }
                    });
                    event_loop.send(conn, frame(b"one")).unwrap();
                    event_loop.send(conn, frame(b"two")).unwrap();
                },
            )
            .unwrap();
        event_loop.run().unwrap();
        assert_eq!(*seen.borrow(), [b"one".to_vec(), b"two".to_vec()]);
    });
}

/// Timers fire in the order of their deadlines, wake a loop that has nothing else to wait for, and a cancelled one
/// does not fire. This catches a loop that waits past its next timer, timers fired out of order, and a cancel that does
/// not hold.
#[test]
fn timers_fire_in_order_unless_cancelled() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let seen = Rc::new(RefCell::new(Vec::new()));
    for (name, after) in [("late", 60), ("early", 20)] {
        let log = Rc::clone(&seen);
        event_loop.timer(Duration::from_millis(after), move |event_loop| {
            log.borrow_mut().push(name);
            if name == "late" {
                event_loop.stop();
            }
        });
    }
    let log = Rc::clone(&seen);
    let cancelled = event_loop.timer(Duration::from_millis(40), move |_| log.borrow_mut().push("cancelled"));
    assert!(event_loop.cancel_timer(cancelled));
    assert!(!event_loop.cancel_timer(cancelled));
    event_loop.run().unwrap();
    assert_eq!(*seen.borrow(), ["early", "late"]);
}

/// A job runs on a thread of the pool and its result comes back to the loop thread, and a job that panics answers
/// with the panic. This catches a job run on the loop thread, a result that never comes back, and a panic that is not
/// contained.
#[test]
fn a_job_runs_off_the_loop() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let looper = thread::current().id();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    event_loop.offload(
        || thread::current().id(),
        move |event_loop, ran_on| {
            let ran_on = ran_on.expect("the job returned");
            log.borrow_mut().push(format!("ran off the loop: {}", ran_on != looper));
            assert_eq!(thread::current().id(), looper, "the answer ran off the loop");
            let log = Rc::clone(&log);
            event_loop.offload(
                || -> u32 { panic!("the job's own panic") },
                move |event_loop, outcome| {
                    log.borrow_mut().push(format!("panicked: {}", outcome.is_err()));
                    event_loop.stop();
                },
            );
        },
    );
    event_loop.run().unwrap();
    assert_eq!(*seen.borrow(), ["ran off the loop: true", "panicked: true"]);
}

/// Another thread's call runs on the loop thread, waking a loop that waits in its ring with nothing in flight, and the
/// caller blocks for the answer. This catches a loop that sleeps through a handle's work, and work run on the caller's
/// thread.
#[test]
fn a_call_runs_on_the_loop_thread() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let looper = thread::current().id();
    let handle = event_loop.handle();
    let caller = thread::spawn(move || {
        // Give the loop time to park in the ring first.
        thread::sleep(Duration::from_millis(50));
        let ran_on = handle.call(|_, reply| reply.send(thread::current().id())).wait();
        handle.stop();
        ran_on
    });
    event_loop.run().unwrap();
    assert_eq!(caller.join().unwrap(), Ok(looper));
}

/// The waker of [`block_on`], which unparks the thread that polls.
struct Unpark(thread::Thread, AtomicBool);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.1.store(true, Ordering::Release);
        self.0.unpark();
    }
}

/// Poll `fut` to its end on this thread.
fn block_on<T>(fut: impl Future<Output = T>) -> T {
    let unpark = Arc::new(Unpark(thread::current(), AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&unpark));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Poll::Ready(value) = fut.as_mut().poll(&mut cx) {
            return value;
        }
        while !unpark.1.swap(false, Ordering::Acquire) {
            assert!(Instant::now() < deadline, "the future was never woken");
            thread::park_timeout(Duration::from_millis(10));
        }
    }
}

/// A call's answer can be awaited, and a callback that keeps the reply answers it later. This catches a `Pending`
/// whose waker is never woken.
#[test]
fn a_call_can_be_awaited() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let handle = event_loop.handle();
    let caller = thread::spawn(move || {
        let pending = handle.call(|event_loop, reply| {
            event_loop.timer(Duration::from_millis(20), move |_| reply.send(42));
        });
        let answer = block_on(pending);
        handle.stop();
        answer
    });
    event_loop.run().unwrap();
    assert_eq!(caller.join().unwrap(), Ok(42));
}

/// A stopped loop refuses a handle's work, and a call that the loop never ran answers `Dropped` once the loop is
/// dropped. This catches work accepted after a stop, and a caller left waiting on a loop that is gone.
#[test]
fn a_stopped_loop_refuses_work() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let handle = event_loop.handle();
    let queued = handle.call(|_, reply| reply.send(1));
    event_loop.stop();
    event_loop.run().unwrap();
    assert_eq!(handle.submit(|_| {}), Err(Stopped));
    assert_eq!(handle.call(|_, reply| reply.send(2)).wait(), Err(Dropped));
    drop(event_loop);
    assert_eq!(block_on(queued), Err(Dropped));
}

/// A timer whose period the clock cannot hold is set rather than panicking, and the timers behind it still fire. This
/// catches the `Instant` addition in `timer` overflowing on a caller's "never".
#[test]
fn a_timer_too_far_off_for_the_clock_does_not_panic() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let never = event_loop.timer(Duration::MAX, |_| panic!("a timer at the end of time fired"));
    let fired = Rc::new(RefCell::new(false));
    let seen = Rc::clone(&fired);
    event_loop.timer(Duration::from_millis(1), move |event_loop| {
        *seen.borrow_mut() = true;
        event_loop.stop();
    });
    event_loop.run().unwrap();
    assert!(*fired.borrow(), "the timer behind the far-off one never fired");
    assert!(event_loop.cancel_timer(never), "the far-off timer was not still set");
}

/// A call the loop took before a stop is answered when `run` returns, rather than when the loop value is dropped.
/// This catches an owner that joins its caller threads before dropping the loop, where the caller waits for a loop
/// that has stopped and the loop cannot drop until the caller is joined.
#[test]
fn a_call_queued_before_a_stop_is_answered_when_run_returns() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let handle = event_loop.handle();
    let queued = handle.call(|_, reply| reply.send(1));
    event_loop.stop();
    event_loop.run().unwrap();
    assert_eq!(block_on(queued), Err(Dropped));
    drop(event_loop);
}

/// Datagrams reach the socket's handler, and so do its failures. This catches a datagram that reaches no handler, and
/// a handler dropped after its first datagram.
#[cfg(feature = "net-client-udp")]
#[test]
fn datagrams_reach_their_handler() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(PATIENCE)).unwrap();
    let addr = peer.local_addr().unwrap();
    let echo = thread::spawn(move || {
        let mut buf = [0; 64];
        for _ in 0..2 {
            let (n, from) = peer.recv_from(&mut buf).unwrap();
            peer.send_to(&buf[..n], from).unwrap();
        }
    });
    let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    let sock = event_loop
        .open_udp(addr, move |event_loop, datagram| {
            log.borrow_mut().push(format!("{datagram:?}"));
            if log.borrow().len() == 2 {
                let log = Rc::clone(&log);
                let refused = event_loop
                    .open_udp(closed, move |event_loop, outcome| {
                        log.borrow_mut().push(format!("{outcome:?}"));
                        event_loop.stop();
                    })
                    .unwrap();
                event_loop.send_datagram(refused, b"anyone?".to_vec()).unwrap();
            }
        })
        .unwrap();
    event_loop.send_datagram(sock, b"one".to_vec()).unwrap();
    event_loop.send_datagram(sock, b"two".to_vec()).unwrap();
    event_loop.run().unwrap();
    echo.join().unwrap();
    assert_eq!(
        *seen.borrow(),
        [
            format!("{:?}", Ok::<Vec<u8>, Errno>(b"one".to_vec())),
            format!("{:?}", Ok::<Vec<u8>, Errno>(b"two".to_vec())),
            format!("{:?}", Err::<Vec<u8>, Errno>(Errno::ECONNREFUSED)),
        ]
    );
}
