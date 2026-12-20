//! What a scrubbing client holds is scrubbed before it goes back to the allocator. On a stream connection that is a
//! reply body read into an allocation of its own, the receive storage a growth leaves behind and the storage itself, a
//! PDU once it is sent, and a PDU still queued when the connection closes. It is also a reply still queued as an event
//! when the client drops, and a push that the client's loop drops for want of a handler.
//!
//! A global allocator reads each block of one marked size as it is freed, so a case sees what the block held without
//! reading freed memory. Each case runs with scrubbing on and off, and the bytes must be seen with it off, which shows
//! that the watch sees the block it means to.
//!
//! The cases need io_uring and skip without it, unless `TRUENAS_ROS_REQUIRE_IO_URING=1`.
#![cfg(all(target_os = "linux", feature = "net-client"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};
#[cfg(feature = "net-client-async")]
use truenas_ros::net::client::ClientLoop;
use truenas_ros::net::client::{Client, ClientConfig, ConnectOpts, Event};
use truenas_ros::net::{Framing, ServerAddr};
use truenas_ros::{Errno, Error};

/// The capacity of the blocks the cases watch, which nothing else in this binary allocates. It is also the declared
/// body length, since a placement reserves its allocation exactly.
const MARKED: usize = 4093;

/// Body bytes the server sends before it closes, so the body never completes.
const PART: usize = 2048;

/// What the last freed block of the marked size held: 0 before any, 1 for zeroes alone and 2 otherwise.
static FREED: AtomicU8 = AtomicU8::new(0);

/// The cases share `FREED`, so they run one at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

struct Watch;

// SAFETY: each call passes to the system allocator, and `dealloc` reads the block it is handed while the block is
// still allocated with `layout`.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's guarantees for `alloc` pass through.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == MARKED {
            // SAFETY: `ptr` holds `layout.size()` initialized bytes until it is freed below.
            let block = unsafe { std::slice::from_raw_parts(ptr, MARKED) };
            let zeroed = block.iter().all(|b| *b == 0);
            FREED.store(if zeroed { 1 } else { 2 }, Ordering::SeqCst);
        }
        // SAFETY: the caller's guarantees for `dealloc` pass through.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

/// A four-byte big-endian length followed by that many body bytes.
fn framer(buf: &[u8], _: &mut ()) -> Framing {
    if buf.len() < 4 {
        return Framing::Need(4 - buf.len());
    }
    Framing::Complete {
        header_len: 4,
        body_len: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize,
    }
}

type Frame = fn(&[u8], &mut ()) -> Framing;

type Framed = Client<(), Frame>;

/// Whether `err` says that io_uring is unavailable, which is a skip unless `TRUENAS_ROS_REQUIRE_IO_URING` is set.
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

/// A client under `config`, or `None` where io_uring is unavailable.
fn client_with(config: ClientConfig, framer: Frame) -> Option<Framed> {
    match Client::new(config, framer) {
        Ok(client) => Some(client),
        Err(err) if unavailable(&err) => None,
        Err(err) => panic!("client: {err}"),
    }
}

/// A client that places any body of 64 bytes or more and scrubs its buffers when `scrub` holds.
fn client_framed(scrub: bool, framer: Frame) -> Option<Framed> {
    let config = ClientConfig {
        scrub_buffers: scrub,
        body_placement_threshold: Some(64),
        ..ClientConfig::default()
    };
    client_with(config, framer)
}

/// A client on the length-prefix framer.
fn client(scrub: bool) -> Option<Framed> {
    client_framed(scrub, framer)
}

/// Run `case` with scrubbing on and off and assert what each freed block held.
fn on_and_off(case: fn(bool) -> Option<u8>) {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(scrubbed) = case(true) else {
        return;
    };
    assert_eq!(scrubbed, 1, "the block was freed with its bytes");
    assert_eq!(case(false), Some(2), "the watch did not see the block");
}

/// A listener on loopback, with the v4 address a connect takes.
fn listen() -> (TcpListener, std::net::SocketAddrV4) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let SocketAddr::V4(v4) = listener.local_addr().expect("local addr") else {
        unreachable!("bound v4");
    };
    (listener, v4)
}

/// Announce a body of `MARKED` bytes, send `PART` of them and close, so the client's placed body holds the bytes that
/// arrived and never completes.
fn truncating_server(listener: TcpListener) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut req = [0u8; 16];
        let _ = sock.read(&mut req);
        let mut out = (MARKED as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&[0x5a; PART]);
        sock.write_all(&out).expect("write reply");
        drop(sock);
    })
}

/// Pump until the connection closes, and report what the placed body's block held when it was freed.
fn placed_body_on_close(scrub: bool) -> Option<u8> {
    let mut client = client(scrub)?;
    let (listener, v4) = listen();
    let server = truncating_server(listener);
    let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    client.send(conn, b"request!".to_vec()).unwrap();
    FREED.store(0, Ordering::SeqCst);
    while let Some(event) = client.next_event().unwrap() {
        if matches!(event, Event::Closed { .. }) {
            break;
        }
    }
    server.join().expect("server thread");
    Some(FREED.load(Ordering::SeqCst))
}

/// A reply body that was being read into an allocation of its own when the connection closed is scrubbed before that
/// allocation is freed. This catches a placed body that hands a half-received password back to the allocator.
#[test]
fn a_placed_body_is_scrubbed_when_the_connection_closes() {
    on_and_off(placed_body_on_close);
}

/// Announce and send a whole body of `MARKED` bytes with nothing awaiting a reply, so the client frames it, completes
/// the placed body and then closes the connection as malformed with that body in hand.
fn unsolicited_placed_body(scrub: bool) -> Option<u8> {
    let mut client = client(scrub)?;
    let (listener, v4) = listen();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut out = (MARKED as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&[0x5a; MARKED]);
        let _ = sock.write_all(&out);
        let mut sink = [0u8; 16];
        let _ = sock.read(&mut sink);
    });
    let _conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    FREED.store(0, Ordering::SeqCst);
    while let Some(event) = client.next_event().unwrap() {
        if matches!(event, Event::Closed { .. }) {
            break;
        }
    }
    let held = FREED.load(Ordering::SeqCst);
    drop(client);
    server.join().expect("server thread");
    Some(held)
}

/// A placed body complete in hand when the client closes the connection for want of a request to pair it with is
/// scrubbed. This is the whole body rather than a prefix, since the close comes after the body arrived.
#[test]
fn an_unsolicited_placed_body_is_scrubbed() {
    on_and_off(unsolicited_placed_body);
}

/// A header of `MARKED` bytes and then one more, so that the receive storage is grown off an allocation of exactly the
/// marked size with the first `MARKED` bytes still in it.
fn growing_framer(buf: &[u8], _: &mut ()) -> Framing {
    if buf.len() < MARKED {
        return Framing::Need(MARKED - buf.len());
    }
    if buf.len() == MARKED {
        return Framing::NeedInMessage(1);
    }
    Framing::Complete {
        header_len: buf.len(),
        body_len: 0,
    }
}

/// A PDU of the marked capacity, full of bytes that are not zero.
fn marked() -> Vec<u8> {
    let mut pdu = Vec::with_capacity(MARKED);
    pdu.resize(MARKED, 0x5a);
    pdu
}

/// Send a marked PDU on a live connection whose peer reads it, and report what it held when the completion freed it.
fn sent_pdu(scrub: bool) -> Option<u8> {
    let mut client = client(scrub)?;
    let (listener, v4) = listen();
    let reader = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut sink = Vec::new();
        let _ = sock.read_to_end(&mut sink);
    });
    let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    FREED.store(0, Ordering::SeqCst);
    client.send_oneway(conn, marked()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while FREED.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        let _ = client.next_event_timeout(Duration::from_millis(10)).unwrap();
    }
    let held = FREED.load(Ordering::SeqCst);
    client.close_now(conn);
    drop(client);
    reader.join().expect("reader thread");
    Some(held)
}

/// A PDU is scrubbed once its send completes. This catches a send whose completion drops the PDU as it is.
#[test]
fn a_sent_pdu_is_scrubbed() {
    on_and_off(sent_pdu);
}

/// Queue a marked PDU and close the connection before the ring turns, so the PDU is still queued when the connection
/// goes, and report what it held when it was freed.
fn queued_pdu_on_close(scrub: bool) -> Option<u8> {
    let mut client = client(scrub)?;
    let (listener, v4) = listen();
    let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    client.send_oneway(conn, marked()).unwrap();
    FREED.store(0, Ordering::SeqCst);
    client.close_now(conn);
    while let Some(event) = client.next_event().unwrap() {
        if matches!(event, Event::Closed { .. }) {
            break;
        }
    }
    drop(listener);
    Some(FREED.load(Ordering::SeqCst))
}

/// A PDU still queued when its connection closes is scrubbed. This catches a teardown that frees the send queue as it
/// is.
#[test]
fn a_queued_pdu_is_scrubbed_when_the_connection_closes() {
    on_and_off(queued_pdu_on_close);
}

/// Send `MARKED` bytes that the framer takes as the start of one message, so that the next read grows the receive
/// storage off the allocation holding them, and report what that allocation held when it was freed.
fn grown_storage(scrub: bool) -> Option<u8> {
    let mut client = client_framed(scrub, growing_framer)?;
    let (listener, v4) = listen();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        sock.write_all(&[0x5a; MARKED]).expect("write the head");
        // Hold the connection open until the case has seen the growth.
        std::thread::sleep(Duration::from_secs(2));
    });
    let _conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    FREED.store(0, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(10);
    while FREED.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        let _ = client.next_event_timeout(Duration::from_millis(10)).unwrap();
    }
    let held = FREED.load(Ordering::SeqCst);
    drop(client);
    server.join().expect("server thread");
    Some(held)
}

/// The receive storage a growth leaves behind is scrubbed before it is freed. This catches a growth that hands the
/// bytes of a message still arriving back to the allocator, which a `Vec`'s own growth does.
#[test]
fn storage_a_growth_leaves_is_scrubbed() {
    on_and_off(grown_storage);
}

/// Announce nothing and send `PART` bytes of a head the framer wants `MARKED` of, so the read fails short with those
/// bytes in the receive storage and the connection closes holding them.
fn storage_on_close(scrub: bool) -> Option<u8> {
    let mut client = client_framed(scrub, growing_framer)?;
    let (listener, v4) = listen();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        sock.write_all(&[0x5a; PART]).expect("write a short head");
        drop(sock);
    });
    let _conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    FREED.store(0, Ordering::SeqCst);
    while let Some(event) = client.next_event().unwrap() {
        if matches!(event, Event::Closed { .. }) {
            break;
        }
    }
    let held = FREED.load(Ordering::SeqCst);
    drop(client);
    server.join().expect("server thread");
    Some(held)
}

/// The receive storage a connection still holds when it closes is scrubbed. The bytes are a message the framer never
/// completed, so no consume or truncate has reached them.
#[test]
fn receive_storage_is_scrubbed_when_the_connection_closes() {
    on_and_off(storage_on_close);
}

/// A client that takes pushes and places no body this small, so a push's body reaches its event as a copy of exactly
/// `MARKED` bytes.
fn pushed(scrub: bool) -> ClientConfig {
    ClientConfig {
        scrub_buffers: scrub,
        expect_server_push: true,
        ..ClientConfig::default()
    }
}

/// Accept, wait for `go`, push one message whose body is `MARKED` bytes and hold the connection until the client
/// closes it.
fn pushing_server(listener: TcpListener, go: mpsc::Receiver<()>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        go.recv().expect("the go-ahead");
        let mut out = (MARKED as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&[0x5a; MARKED]);
        sock.write_all(&out).expect("write the push");
        let mut sink = [0u8; 16];
        let _ = sock.read(&mut sink);
    })
}

/// Let two connections each take a push in one pump, take one of the two and drop the client with the other still
/// queued, and report what the queued body held when it was freed.
fn reply_queued_at_drop(scrub: bool) -> Option<u8> {
    let mut client = client_with(pushed(scrub), framer)?;
    let mut servers = Vec::new();
    let mut gos = Vec::new();
    for _ in 0..2 {
        let (listener, v4) = listen();
        let (go, wait) = mpsc::channel();
        servers.push(pushing_server(listener, wait));
        gos.push(go);
        client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    }
    for go in gos {
        go.send(()).unwrap();
    }
    // Both pushes are in their sockets before the pump, which then delivers both.
    std::thread::sleep(Duration::from_millis(200));
    match client.next_event_timeout(Duration::from_secs(10)).unwrap() {
        Some(Event::Reply { body, .. }) => assert_eq!(body.len(), MARKED),
        other => panic!("{other:?}"),
    }
    FREED.store(0, Ordering::SeqCst);
    drop(client);
    let held = FREED.load(Ordering::SeqCst);
    for server in servers {
        server.join().expect("server thread");
    }
    Some(held)
}

/// A reply that the client queued as an event and the caller never took is scrubbed when the client drops. This
/// catches a drop that frees the last copy of a reply with its bytes in it.
#[test]
fn a_reply_queued_at_drop_is_scrubbed() {
    on_and_off(reply_queued_at_drop);
}

/// Turn a loop whose connection takes a push with no message handler set, and report what the push's body held when
/// the loop dropped it.
#[cfg(feature = "net-client-async")]
fn push_the_loop_drops(scrub: bool) -> Option<u8> {
    let mut event_loop = match ClientLoop::new(pushed(scrub), framer as Frame) {
        Ok(event_loop) => event_loop,
        Err(err) if unavailable(&err) => return None,
        Err(err) => panic!("loop: {err}"),
    };
    let (listener, v4) = listen();
    let (go, wait) = mpsc::channel();
    let server = pushing_server(listener, wait);
    event_loop
        .connect(ServerAddr::Tcp(v4), ConnectOpts::default(), (), |_, up| {
            up.expect("the connect");
        })
        .unwrap();
    FREED.store(0, Ordering::SeqCst);
    go.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while FREED.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        event_loop.turn(Some(Duration::from_millis(10))).unwrap();
    }
    let held = FREED.load(Ordering::SeqCst);
    drop(event_loop);
    server.join().expect("server thread");
    Some(held)
}

/// A push that the loop drops for want of a message handler is scrubbed. This catches a loop that frees a message no
/// handler took with its bytes in it, where no caller could have scrubbed them.
#[cfg(feature = "net-client-async")]
#[test]
fn a_push_the_loop_drops_is_scrubbed() {
    on_and_off(push_the_loop_drops);
}

/// Send a request whose future the caller drops at once, and report what the reply's body held when the loop freed
/// it.
#[cfg(feature = "net-client-async")]
fn reply_to_a_dropped_future(scrub: bool) -> Option<u8> {
    let config = ClientConfig {
        scrub_buffers: scrub,
        body_placement_threshold: Some(64),
        ..ClientConfig::default()
    };
    let mut event_loop = match ClientLoop::new(config, framer as Frame) {
        Ok(event_loop) => event_loop,
        Err(err) if unavailable(&err) => return None,
        Err(err) => panic!("loop: {err}"),
    };
    let (listener, v4) = listen();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut request = [0u8; 8];
        sock.read_exact(&mut request).expect("the request");
        let mut out = (MARKED as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&[0x5a; MARKED]);
        sock.write_all(&out).expect("write reply");
        let mut sink = [0u8; 16];
        let _ = sock.read(&mut sink);
    });
    let conn = event_loop
        .connect(ServerAddr::Tcp(v4), ConnectOpts::default(), (), |_, up| {
            up.expect("the connect");
        })
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !event_loop.is_open(conn) && Instant::now() < deadline {
        event_loop.turn(Some(Duration::from_millis(10))).unwrap();
    }
    FREED.store(0, Ordering::SeqCst);
    drop(event_loop.request_fut(conn, b"request!".to_vec()).unwrap());
    while FREED.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        event_loop.turn(Some(Duration::from_millis(10))).unwrap();
    }
    let held = FREED.load(Ordering::SeqCst);
    drop(event_loop);
    server.join().expect("server thread");
    Some(held)
}

/// A reply whose future was dropped before it came is scrubbed. This catches a reply that reaches nobody who could
/// scrub it and is freed with its bytes in it.
#[cfg(feature = "net-client-async")]
#[test]
fn a_reply_to_a_dropped_future_is_scrubbed() {
    on_and_off(reply_to_a_dropped_future);
}
