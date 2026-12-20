//! The client's callback loop, against an in-process `net::server` that echoes length-prefixed messages, and a std UDP
//! socket for datagrams. A loop runs on the thread that made it, so a case with a server runs the loop on a spawned
//! thread while the server serves on the test thread.
//!
//! The cases need io_uring and skip without it, unless `TRUENAS_ROS_REQUIRE_IO_URING=1`.
#![cfg(all(target_os = "linux", feature = "net-client-async", feature = "net-server"))]

use std::cell::{Cell, RefCell};
use std::io::Read;
use std::net::{SocketAddrV4, TcpListener};
use std::os::fd::{AsFd, AsRawFd};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};
use truenas_ros::net::client::{
    ClientConfig, ClientLoop, ConnectOpts, Dropped, JoinError, JoinHandle, LoopHandle, LoopOptions, RingFd, Stopped,
    setup_ring,
};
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

/// A ring for a loop under `config`, or `None` where io_uring is unavailable.
fn ring_for(config: &ClientConfig) -> Option<RingFd> {
    match setup_ring(config) {
        Ok(ring) => Some(ring),
        Err(err) if unavailable(&err) => None,
        Err(err) => panic!("setup_ring: {err}"),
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

/// A message handler that panics stays installed, so the next message on its connection reaches it once the host has
/// caught the panic and runs the loop again. This catches a handler dropped in the unwind, which leaves the connection
/// open with nobody to hear it.
#[test]
fn a_message_handler_that_panics_stays_installed() {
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
                        let body = message.body.to_vec();
                        assert_ne!(body, b"one", "the handler panics on its first message");
                        log.borrow_mut().push(body);
                        event_loop.stop();
                    });
                    event_loop.send(conn, frame(b"one")).unwrap();
                    event_loop.send(conn, frame(b"two")).unwrap();
                },
            )
            .unwrap();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| event_loop.run()));
        assert!(unwound.is_err(), "the handler's panic did not reach the host");
        event_loop.run().unwrap();
        assert_eq!(*seen.borrow(), [b"two".to_vec()]);
    });
}

/// A close answers every request that it owes, and then runs the close callback, even when one answer panics. This
/// catches a close that stops at a panicking answer and leaves the rest owed for the life of the loop.
#[test]
fn a_close_answers_every_request_past_one_that_panics() {
    with_server(hang_up, |addr| {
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
                    let (second, closed) = (Rc::clone(&log), Rc::clone(&log));
                    event_loop
                        .request(conn, frame(b"one"), |_, _| panic!("the first answer panics"))
                        .unwrap();
                    event_loop
                        .request(conn, frame(b"two"), move |_, reply| {
                            second.borrow_mut().push(format!("second failed: {}", reply.is_err()));
                        })
                        .unwrap();
                    event_loop.on_close(conn, move |event_loop, _| {
                        closed.borrow_mut().push("closed".to_owned());
                        event_loop.stop();
                    });
                },
            )
            .unwrap();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| event_loop.run()));
        assert!(unwound.is_err(), "the answer's panic did not reach the host");
        assert_eq!(*seen.borrow(), ["second failed: true", "closed"]);
    });
}

/// A server that closes each connection at its first request.
fn hang_up(_header: &[u8], _body: &[u8], _peer: &ClientAddr) -> Option<Vec<u8>> {
    None
}

/// Stops a loop on another thread when the case ends, however it ends.
struct StopOnDrop(LoopHandle<(), Frame>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// A task awaits a sleep, a dial and a request to a loopback peer, and a job, one after another, and its handle answers
/// with what it returned. This catches an operation's future that never resolves, a sleep that ends early, a reply that
/// reaches the wrong future, and a job that runs on the loop thread.
#[test]
fn a_task_awaits_the_loops_operations() {
    with_server(echo, |addr| {
        let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
            return;
        };
        let _watchdog = watchdog(&mut event_loop);
        let looper = thread::current().id();
        let handle = event_loop.spawn(move |task_loop| async move {
            let asleep = Instant::now();
            task_loop.sleep(Duration::from_millis(20)).expect("a sleep").await;
            let slept = asleep.elapsed();
            let conn = task_loop
                .connect_fut(ServerAddr::Tcp(addr), ConnectOpts::default(), ())
                .expect("the dial")
                .await
                .expect("connected");
            let reply = task_loop
                .request_fut(conn, frame(b"through a task"))
                .expect("the request")
                .await
                .expect("a reply");
            let ran_on = task_loop
                .offload_fut(|| thread::current().id())
                .await
                .expect("the job returned");
            task_loop.with(|event_loop| event_loop.stop());
            (slept, reply.body.to_vec(), ran_on)
        });
        event_loop.run().unwrap();
        let (slept, body, ran_on) = block_on(handle).expect("the task's output");
        assert!(slept >= Duration::from_millis(20), "the sleep ended after {slept:?}");
        assert_eq!(body, b"through a task");
        assert_ne!(ran_on, looper, "the job ran on the loop thread");
    });
}

/// A task that panics answers its handle with the panic and leaves the loop running, whether it panics in the poll that
/// `spawn` runs or in one that a turn runs. This catches a panic that unwinds out of the loop, and one that leaves the
/// loop refusing to turn.
#[test]
fn a_panicking_task_is_contained() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let at_once: JoinHandle<()> = event_loop.spawn(|_| async { panic!("at once") });
    let in_a_turn: JoinHandle<()> = event_loop.spawn(|task_loop| async move {
        task_loop.sleep(Duration::from_millis(1)).expect("a sleep").await;
        panic!("in a turn")
    });
    let after = event_loop.spawn(|task_loop| async move {
        task_loop.sleep(Duration::from_millis(20)).expect("a sleep").await;
        task_loop.with(|event_loop| event_loop.stop());
        "ran on"
    });
    event_loop.run().expect("a run after a task panicked");
    for (handle, said) in [(at_once, "at once"), (in_a_turn, "in a turn")] {
        match block_on(handle) {
            Err(JoinError::Panic(payload)) => assert_eq!(payload.downcast_ref::<&str>(), Some(&said)),
            other => panic!("the task that panicked {said} answered {other:?}"),
        }
    }
    assert_eq!(block_on(after).ok(), Some("ran on"));
}

/// A task that awaits a call which another loop answers on its own thread is woken from there while its loop waits in
/// the ring with nothing in flight. This catches a task's waker that does not reach its loop from another thread.
#[test]
fn a_task_awaiting_another_threads_answer_is_woken() {
    let (send_handle, handle_sent) = mpsc::channel();
    let other = thread::spawn(move || {
        let Some(mut other) = new_loop(ClientConfig::default()) else {
            let _ = send_handle.send(None);
            return;
        };
        let _ = send_handle.send(Some(other.handle()));
        other.run().expect("the other loop");
    });
    let Some(remote) = handle_sent.recv().expect("the other loop's thread") else {
        return;
    };
    let stop_other = StopOnDrop(remote.clone());
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let looper = thread::current().id();
    let handle = event_loop.spawn(move |task_loop| async move {
        // Answered late, so this loop waits in its ring first.
        let answer = remote
            .call(|other, reply| {
                other.timer(Duration::from_millis(50), move |_| reply.send(thread::current().id()));
            })
            .await;
        task_loop.with(|event_loop| event_loop.stop());
        answer
    });
    event_loop.run().unwrap();
    let answered_on = block_on(handle)
        .expect("the task's output")
        .expect("the other loop's answer");
    assert_ne!(answered_on, looper, "the call was answered on the task's own thread");
    drop(stop_other);
    other.join().expect("the other loop's thread");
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
                    let said = match outcome {
                        Err(JoinError::Panic(payload)) => payload.downcast_ref::<&str>().copied(),
                        _ => None,
                    };
                    log.borrow_mut().push(format!("panicked: {said:?}"));
                    event_loop.stop();
                },
            );
        },
    );
    event_loop.run().unwrap();
    assert_eq!(
        *seen.borrow(),
        ["ran off the loop: true", "panicked: Some(\"the job's own panic\")"]
    );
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

/// A loop on a ring made before it, as a process that forks a credential broker first makes one, dials and answers on
/// that ring, and a ring too shallow for its configuration is refused. This catches a loop that sets up a ring of its
/// own in place of the one it was given, and one that reports a configuration other than its own.
#[test]
fn a_loop_runs_on_a_ring_made_before_it() {
    with_server(echo, |addr| {
        let config = ClientConfig {
            max_in_flight: 2,
            ..ClientConfig::default()
        };
        let Some(shallow) = ring_for(&ClientConfig { pool_size: 1, ..config }) else {
            return;
        };
        let mut opts = LoopOptions::default();
        opts.ring = Some(shallow);
        match ClientLoop::with_options(config, frame_reply as Frame, opts) {
            Err(Error::Validation(_)) => {}
            Err(err) => panic!("expected the shallow ring to be refused, got {err}"),
            Ok(_) => panic!("a loop took a ring too shallow for its configuration"),
        }
        let Some(ring) = ring_for(&config) else {
            return;
        };
        let mut opts = LoopOptions::default();
        opts.ring = Some(ring);
        let mut event_loop = ClientLoop::with_options(config, frame_reply as Frame, opts).expect("a loop on the ring");
        assert_eq!(
            event_loop.config().max_in_flight,
            2,
            "the loop reports another configuration"
        );
        let _watchdog = watchdog(&mut event_loop);
        let seen = Rc::new(RefCell::new(None));
        let log = Rc::clone(&seen);
        event_loop
            .connect(
                ServerAddr::Tcp(addr),
                ConnectOpts::default(),
                (),
                move |event_loop, up| {
                    let conn = up.expect("connected");
                    event_loop
                        .request(conn, frame(b"ring"), move |event_loop, reply| {
                            *log.borrow_mut() = Some(reply.expect("a reply").body.to_vec());
                            event_loop.stop();
                        })
                        .unwrap();
                },
            )
            .unwrap();
        event_loop.run().unwrap();
        assert_eq!(*seen.borrow(), Some(b"ring".to_vec()));
    });
}

/// Pool bounds past the thread cap are refused as the loop is built, since the floor spawns on the loop thread at the
/// first job. This catches a loop that takes any bounds it is given.
#[test]
fn a_pool_past_the_thread_cap_is_refused() {
    for (floor, ceiling) in [(usize::MAX, 1), (1, usize::MAX)] {
        let mut opts = LoopOptions::default();
        opts.pool.floor = floor;
        opts.pool.ceiling = ceiling;
        match ClientLoop::with_options(ClientConfig::default(), frame_reply as Frame, opts) {
            Err(Error::Validation(_)) => {}
            Err(err) => panic!("expected {floor}..={ceiling} threads to be refused, got {err}"),
            Ok(_) => panic!("a loop took a pool of {floor}..={ceiling} threads"),
        }
    }
}

/// A connection is not open while it dials. `close_now` drops what the connection has queued to send, the connection
/// stays open until it has closed, and then its close callback runs. This catches a `close_now` that sends the queue
/// first, as `close` does, and an `is_open` that counts a connection that is still dialing.
#[test]
fn close_now_drops_what_is_queued() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!("bound v4");
    };
    let peer = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut received = Vec::new();
        let _ = sock.read_to_end(&mut received);
        received
    });
    let conn = event_loop
        .connect(ServerAddr::Tcp(addr), ConnectOpts::default(), (), |event_loop, up| {
            let conn = up.expect("connected");
            assert!(event_loop.is_open(conn), "a connection that came up is not open");
            // The first send is in flight, so the second waits in the queue.
            event_loop.send(conn, frame(b"in flight")).unwrap();
            event_loop.send(conn, frame(b"queued")).unwrap();
            event_loop.close_now(conn);
            assert!(event_loop.is_open(conn), "a closing connection is not open");
        })
        .unwrap();
    assert!(!event_loop.is_open(conn), "a dialing connection is open");
    let seen = Rc::new(RefCell::new(None));
    let log = Rc::clone(&seen);
    event_loop.on_close(conn, move |event_loop, reason| {
        *log.borrow_mut() = Some((reason, event_loop.is_open(conn)));
        event_loop.stop();
    });
    event_loop.run().unwrap();
    assert_eq!(*seen.borrow(), Some((CloseReason::ShuttingDown, false)));
    let received = peer.join().unwrap();
    assert!(
        !received.ends_with(&frame(b"queued")),
        "close_now sent what was queued: {received:?}"
    );
}

/// Work that another thread submits finds each value kept on the loop by its type, one that is not `Send` among them,
/// and keeping a second value of a type hands back the first. This catches work that cannot find what the loop keeps,
/// two types that share one place, and a replacement that drops the value it replaced.
#[test]
fn work_from_another_thread_finds_what_the_loop_keeps() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let _watchdog = watchdog(&mut event_loop);
    assert!(event_loop.insert_local(Rc::new(Cell::new(1u32))).is_none());
    let replaced = event_loop.insert_local(Rc::new(Cell::new(10u32)));
    assert_eq!(
        replaced.map(|count| count.get()),
        Some(1),
        "the replaced value was not handed back"
    );
    assert!(event_loop.insert_local(Vec::<&str>::new()).is_none());
    let handle = event_loop.handle();
    let caller = thread::spawn(move || {
        let seen = handle
            .call(|event_loop, reply| {
                let count = event_loop.local::<Rc<Cell<u32>>>().expect("the count");
                count.set(count.get() + 1);
                let count = count.get();
                let log = event_loop.local_mut::<Vec<&str>>().expect("the log");
                log.push("ran");
                reply.send((count, log.len()));
            })
            .wait();
        handle.stop();
        seen
    });
    event_loop.run().unwrap();
    assert_eq!(caller.join().unwrap(), Ok((11, 1)));
    assert_eq!(event_loop.local::<Vec<&str>>(), Some(&vec!["ran"]));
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

    /// The wakes that landed since the last read, read and cleared.
    fn count(&self) -> u64 {
        let mut count = 0u64;
        // SAFETY: reads 8 bytes into a valid u64 from a non-blocking eventfd.
        let n = unsafe { libc::read(self.0.as_raw_fd(), (&raw mut count).cast(), size_of::<u64>()) };
        if n == size_of::<u64>() as isize { count } else { 0 }
    }

    /// Whether a wake landed since the last call.
    fn take(&self) -> bool {
        let mut count = 0u64;
        // SAFETY: reads 8 bytes into a valid u64 from a non-blocking eventfd.
        let n = unsafe { libc::read(self.0.as_raw_fd(), (&raw mut count).cast(), size_of::<u64>()) };
        n == size_of::<u64>() as isize
    }
}

impl Wake for EventWake {
    fn wake(self: Arc<Self>) {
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
/// `poll(2)` on the loop's ring and on its own wake, and turns the loop with `turn_ready` whenever the ring reads
/// ready. An async runtime does the same through its fd watcher.
fn drive<T>(event_loop: &RefCell<Loop>, fut: impl Future<Output = T>) -> T {
    let wake = Arc::new(EventWake::new());
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    let ring = event_loop.borrow().as_fd().as_raw_fd();
    let host = wake.0.as_raw_fd();
    let give_up = Instant::now() + PATIENCE;
    loop {
        if let Poll::Ready(value) = fut.as_mut().poll(&mut cx) {
            return value;
        }
        loop {
            event_loop.borrow_mut().turn_ready().expect("turn_ready");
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

/// A loop driven by a host executor instead of its own `run` resolves a sleep, a dial and a request to a loopback peer,
/// and a job, awaited one after another. The host waits only on the ring and its own wake, so each operation has to
/// make the ring read ready by itself: the sleep through the ring timer, the job through the parked wake. This catches
/// an embedded loop that a timer, a completion or a finished job leaves asleep.
#[test]
fn an_embedded_loop_resolves_its_operations() {
    with_server(echo, |addr| {
        let Some(event_loop) = new_loop(ClientConfig::default()) else {
            return;
        };
        let event_loop = RefCell::new(event_loop);
        let looper = thread::current().id();
        let (slept, body, ran_on) = drive(&event_loop, async {
            let asleep = Instant::now();
            let sleep = event_loop.borrow_mut().sleep(Duration::from_millis(20));
            sleep.await;
            let slept = asleep.elapsed();
            let dial = event_loop
                .borrow_mut()
                .connect_fut(ServerAddr::Tcp(addr), ConnectOpts::default(), ())
                .expect("the dial");
            let conn = dial.await.expect("connected");
            let request = event_loop
                .borrow_mut()
                .request_fut(conn, frame(b"through an embedded loop"))
                .expect("the request");
            let reply = request.await.expect("a reply");
            let job = event_loop.borrow_mut().offload_fut(|| thread::current().id());
            let ran_on = job.await.expect("the job returned");
            (slept, reply.body.to_vec(), ran_on)
        });
        assert!(slept >= Duration::from_millis(20), "the sleep ended after {slept:?}");
        assert_eq!(body, b"through an embedded loop");
        assert_ne!(ran_on, looper, "the job ran on the loop thread");
    });
}

/// A host that waits on an embedded loop's ring alone, with nothing in flight, wakes for each of two timers in turn and
/// for work that a handle submits from another thread, and the work runs on the host's thread. This catches a parked
/// loop that a handle's poke does not reach, a timer that only bounds a wait the embedded loop never makes, and a ring
/// timer that, once fired, keeps the next one from being armed.
#[test]
fn an_embedded_loop_wakes_its_host_for_timers_and_handles() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let ring = event_loop.as_fd().as_raw_fd();
    let give_up = Instant::now() + PATIENCE;
    // Twice, so a ring timer that fired has to make way for the next one.
    for _ in 0..2 {
        let fired = Rc::new(Cell::new(false));
        let seen = Rc::clone(&fired);
        let armed = Instant::now();
        event_loop.timer(Duration::from_millis(30), move |_| seen.set(true));
        while !fired.get() {
            event_loop.turn_ready().expect("turn_ready");
            if !fired.get() {
                wait_readable(&[ring], give_up);
            }
        }
        assert!(armed.elapsed() >= Duration::from_millis(30), "the timer fired early");
    }
    let handle = event_loop.handle();
    let ran_on = Arc::new(std::sync::Mutex::new(None));
    let record = Arc::clone(&ran_on);
    let submitter = thread::spawn(move || {
        // After the host has parked on the ring.
        thread::sleep(Duration::from_millis(30));
        handle
            .submit(move |event_loop| {
                *record.lock().unwrap() = Some(thread::current().id());
                event_loop.stop();
            })
            .expect("the submit");
    });
    while !event_loop.is_stopped() {
        event_loop.turn_ready().expect("turn_ready");
        if !event_loop.is_stopped() {
            wait_readable(&[ring], give_up);
        }
    }
    submitter.join().expect("the submitting thread");
    assert_eq!(
        *ran_on.lock().unwrap(),
        Some(thread::current().id()),
        "the handle's work did not run on the host's thread"
    );
}

/// A host that waits on a new loop's ring before it has ever turned the loop wakes for work that a handle submits from
/// another thread. This catches a loop that parks only in a turn, so the first poke to an embedded loop writes nothing.
#[test]
fn an_embedded_loop_wakes_its_host_before_its_first_turn() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let handle = event_loop.handle();
    thread::spawn(move || handle.submit(|event_loop| event_loop.stop()).expect("the submit"))
        .join()
        .expect("the submitting thread");
    wait_readable(&[event_loop.as_fd().as_raw_fd()], Instant::now() + PATIENCE);
    event_loop.turn_ready().expect("turn_ready");
    assert!(event_loop.is_stopped(), "the handle's work did not run");
}

/// A host that turned a loop with `turn`, then flushed it and waits on its ring, wakes for a handle's work. This
/// catches a `flush` that leaves the loop awake, where a poke writes nothing.
#[test]
fn a_flush_after_a_blocking_turn_parks_the_loop() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    event_loop.turn(Some(Duration::from_millis(1))).expect("turn");
    event_loop.flush().expect("flush");
    let handle = event_loop.handle();
    thread::spawn(move || handle.submit(|event_loop| event_loop.stop()).expect("the submit"))
        .join()
        .expect("the submitting thread");
    wait_readable(&[event_loop.as_fd().as_raw_fd()], Instant::now() + PATIENCE);
    event_loop.turn_ready().expect("turn_ready");
    assert!(event_loop.is_stopped(), "the handle's work did not run");
}

/// Work queued behind a callback that panics inside `turn` still runs once the host that caught the panic flushes and
/// waits on the descriptor. This catches a turn that unwinds with the loop awake, which the flush then parks with no
/// wake, so the work waits for a completion that never comes.
#[test]
fn work_behind_a_panic_in_turn_wakes_its_host() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let ring = event_loop.as_fd().as_raw_fd();
    let handle = event_loop.handle();
    let inner = handle.clone();
    handle
        .submit(move |_| {
            // Queued while the turn runs, so the turn's second delivery reaches them after it has taken the wake.
            inner
                .submit(|_| panic!("the first piece of work panics"))
                .expect("a submit");
            inner.submit(|event_loop| event_loop.stop()).expect("a submit");
        })
        .expect("a submit");
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| event_loop.turn(Some(Duration::ZERO))));
    assert!(unwound.is_err(), "the work's panic did not reach the host");
    event_loop.flush().expect("a flush");
    let give_up = Instant::now() + PATIENCE;
    while !event_loop.is_stopped() {
        wait_readable(&[ring], give_up);
        event_loop.turn(Some(Duration::ZERO)).expect("a turn");
        event_loop.flush().expect("a flush");
    }
}

/// A callback that panics inside `turn_ready` leaves the loop with its descriptor ready, so a host that catches the
/// panic and goes back to waiting on the descriptor still wakes for a handle's work. This catches a turn that unwinds
/// with the loop awake, where a handle's poke writes nothing and the host never wakes.
#[test]
fn a_hosted_loop_wakes_after_a_callback_panics() {
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let ring = event_loop.as_fd().as_raw_fd();
    let give_up = Instant::now() + PATIENCE;
    event_loop.timer(Duration::ZERO, |_| panic!("the timer's callback panics"));
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| event_loop.turn_ready()));
    assert!(unwound.is_err(), "the callback's panic did not reach the host");
    let handle = event_loop.handle();
    let submitter = thread::spawn(move || {
        // After the host has gone back to waiting on the ring.
        thread::sleep(Duration::from_millis(30));
        handle.submit(|event_loop| event_loop.stop()).expect("the submit");
    });
    while !event_loop.is_stopped() {
        wait_readable(&[ring], give_up);
        event_loop.turn_ready().expect("turn_ready");
    }
    submitter.join().expect("the submitting thread");
}

/// Submit `left` pieces of work through a handle one after another, each from the one before, counting them in `ran`.
fn chain(event_loop: &mut Loop, left: u32, ran: Arc<AtomicU32>) {
    event_loop
        .handle()
        .submit(move |event_loop| {
            ran.fetch_add(1, Ordering::Relaxed);
            if left > 1 {
                chain(event_loop, left - 1, ran);
            }
        })
        .expect("the submit");
}

/// A turn that runs out of passes with a handle's work still owed gives the host its thread back with the ring reading
/// ready, and later turns run the rest. This catches a turn that returns with work owed and nothing to wake its host.
#[test]
fn a_turn_out_of_passes_leaves_the_ring_ready() {
    const WORKS: u32 = 32;
    let Some(mut event_loop) = new_loop(ClientConfig::default()) else {
        return;
    };
    let ring = event_loop.as_fd().as_raw_fd();
    let give_up = Instant::now() + PATIENCE;
    let ran = Arc::new(AtomicU32::new(0));
    chain(&mut event_loop, WORKS, Arc::clone(&ran));
    event_loop.turn_ready().expect("turn_ready");
    assert!(
        ran.load(Ordering::Relaxed) < WORKS,
        "one turn ran all {WORKS} pieces of work, so it never ran out of passes"
    );
    while ran.load(Ordering::Relaxed) < WORKS {
        wait_readable(&[ring], give_up);
        event_loop.turn_ready().expect("turn_ready");
    }
}

/// A front server that answers each request through a client loop running on its own thread. The server watches the
/// loop's ring with `add_reader` and turns the loop there, and its handler starts the loop's request and flushes it.
/// The reply's callback answers the deferred request on the server's thread. This catches an embedded loop whose
/// completions never reach the server's thread, a request started by the handler that is never submitted, and a
/// reader's poll that is not armed again once the kernel ends it, which it does on each completion that a ring's
/// descriptor posts.
#[cfg(feature = "net-server-readers")]
#[test]
fn a_server_hosts_a_client_loop_on_its_own_thread() {
    use truenas_ros::net::server::{Incoming, Protocol, Request, Response, ServerConfig};
    with_server(echo, |echo_addr| {
        let Some(event_loop) = new_loop(ClientConfig::default()) else {
            return;
        };
        let event_loop = Rc::new(RefCell::new(event_loop));
        // Dialed before the server serves, so every request finds the connection up.
        let upstream = Rc::new(Cell::new(None));
        let up = Rc::clone(&upstream);
        event_loop
            .borrow_mut()
            .connect(
                ServerAddr::Tcp(echo_addr),
                ConnectOpts::default(),
                (),
                move |_, dialed| {
                    up.set(Some(dialed.expect("the upstream dial")));
                },
            )
            .expect("the dial");
        let ring = event_loop.borrow().as_fd().as_raw_fd();
        let give_up = Instant::now() + PATIENCE;
        while upstream.get().is_none() {
            event_loop.borrow_mut().turn_ready().expect("turn_ready");
            if upstream.get().is_none() {
                wait_readable(&[ring], give_up);
            }
        }
        let handler_loop = Rc::clone(&event_loop);
        let body = move |req: Request<'_, ()>| -> Response {
            let payload = req.body.to_vec();
            let (deferred, permit) = req.responder.defer();
            let conn = upstream.get().expect("the upstream connection");
            let mut event_loop = handler_loop.borrow_mut();
            event_loop
                .request(conn, frame(&payload), move |_, reply| {
                    deferred.reply(frame(&reply.expect("the upstream reply").body));
                })
                .expect("the upstream request");
            event_loop.flush().expect("flush");
            Response::Defer(permit)
        };
        let protocol = Protocol {
            accept: |_: Incoming<'_>| Some(()),
            header: truenas_ros::net::length_prefix_header::<()>(PrefixWidth::U32, Endian::Big, false),
            body,
        };
        let addr = ServerAddr::Tcp("127.0.0.1:0".parse().unwrap());
        let mut front = Server::with_config([addr], ServerConfig::default(), protocol).expect("the front server");
        let reader_loop = Rc::clone(&event_loop);
        front
            .add_reader(event_loop.borrow().as_fd(), move || {
                reader_loop.borrow_mut().turn_ready().expect("turn_ready");
                true
            })
            .expect("add_reader");
        let ServerAddr::Tcp(front_addr) = front.local_addrs().remove(0) else {
            panic!("a TCP listener");
        };
        let stop = front.shutdown_handle();
        let caller = thread::spawn(move || {
            let _stop = ShutdownOnDrop(stop);
            let mut stream = std::net::TcpStream::connect(front_addr).expect("connect to the front server");
            stream.set_read_timeout(Some(PATIENCE)).unwrap();
            for payload in [&b"one"[..], b"two", b"three"] {
                std::io::Write::write_all(&mut stream, &frame(payload)).expect("send");
                let mut len = [0u8; 4];
                stream.read_exact(&mut len).expect("a reply's length");
                let mut echoed = vec![0u8; u32::from_be_bytes(len) as usize];
                stream.read_exact(&mut echoed).expect("a reply's body");
                assert_eq!(echoed, payload, "the front server answered with something else");
            }
        });
        front.serve_forever().expect("the front server");
        caller.join().expect("the caller");
    });
}

/// A reader's callback runs on the server's thread whenever its descriptor reads ready, until it answers `false`, and
/// a removed reader's callback drops at once and runs no more. This catches a callback that runs on after it asked to
/// stop, and a removal that leaves its callback live.
#[cfg(feature = "net-server-readers")]
#[test]
fn a_reader_runs_until_it_is_removed() {
    use truenas_ros::net::server::{Incoming, Protocol, Request, Response, ServerConfig};
    let protocol = Protocol {
        accept: |_: Incoming<'_>| Some(()),
        header: truenas_ros::net::length_prefix_header::<()>(PrefixWidth::U32, Endian::Big, false),
        body: |_: Request<'_, ()>| Response::Close,
    };
    let addr = ServerAddr::Tcp("127.0.0.1:0".parse().unwrap());
    let mut server = match Server::with_config([addr], ServerConfig::default(), protocol) {
        Ok(server) => server,
        Err(err) if unavailable(&err) => return,
        Err(err) => panic!("the server: {err}"),
    };
    let watched = Arc::new(EventWake::new());
    let dropped = Arc::new(EventWake::new());
    let drained = Rc::new(Cell::new(0u64));
    let total = Rc::clone(&drained);
    let source = Arc::clone(&watched);
    let (ran, heard) = mpsc::channel::<()>();
    server
        .add_reader(watched.0.as_fd(), move || {
            total.set(total.get() + source.count());
            let _ = ran.send(());
            total.get() < 3
        })
        .expect("add_reader");
    let kept = Rc::clone(&drained);
    let removed = server
        .add_reader(dropped.0.as_fd(), move || {
            kept.set(100);
            true
        })
        .expect("add_reader");
    assert!(server.remove_reader(removed), "a watched reader was not removed");
    assert!(!server.remove_reader(removed), "a reader was removed twice");
    assert_eq!(Rc::strong_count(&drained), 2, "a removed reader's callback was kept");
    let stop = ShutdownOnDrop(server.shutdown_handle());
    let writer = {
        let (watched, dropped) = (Arc::clone(&watched), Arc::clone(&dropped));
        thread::spawn(move || {
            let _stop = stop;
            // Each wake after the callback has run, so no two of them fold into one, and a fourth after it asked to
            // stop.
            for _ in 0..3 {
                Wake::wake_by_ref(&dropped);
                Wake::wake_by_ref(&watched);
                heard.recv_timeout(PATIENCE).expect("the reader ran");
            }
            Wake::wake_by_ref(&watched);
            assert!(
                heard.recv_timeout(Duration::from_millis(100)).is_err(),
                "a reader ran after it asked to stop"
            );
        })
    };
    server.serve_forever().expect("serve");
    writer.join().expect("the writer");
    assert_eq!(drained.get(), 3, "the reader missed a wake, or a removed one ran");
}

/// Datagrams reach the socket's handler, and so do its failures, though the handler panicked over the first. This
/// catches a datagram that reaches no handler, and a handler dropped after its first datagram or by its panic.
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
            if log.borrow().len() == 1 {
                panic!("the handler's own panic");
            }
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
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| event_loop.run()));
    assert!(ran.is_err(), "the handler's panic did not reach the caller");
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
