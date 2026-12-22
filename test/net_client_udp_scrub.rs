//! A datagram socket's buffers are scrubbed before they drop when the client scrubs its buffers. A global allocator
//! reads each block of one marked size as it is freed, so a case sees what the block held without reading freed
//! memory. Each case runs with scrubbing on and off, and off must see the bytes, which shows that the watch sees the
//! block it means to.
//!
//! The cases need io_uring and skip without it, unless `TRUENAS_ROS_REQUIRE_IO_URING=1`.
#![cfg(all(target_os = "linux", feature = "net-client-udp"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::UdpSocket;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};
use truenas_ros::net::Framing;
use truenas_ros::net::client::{Client, ClientConfig, Event, UdpOpts};
use truenas_ros::{Errno, Error};

/// The capacity of the blocks the cases watch, which nothing else in this binary allocates.
const MARKED: usize = 4093;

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

type Udp = Client<(), fn(&[u8], &mut ()) -> Framing>;

fn no_streams(_: &[u8], _: &mut ()) -> Framing {
    Framing::Invalid
}

/// A client that scrubs its buffers when `scrub` holds, or `None` where io_uring is unavailable.
fn client(scrub: bool, max_datagram: usize) -> Option<Udp> {
    let config = ClientConfig {
        scrub_buffers: scrub,
        max_datagram,
        ..ClientConfig::default()
    };
    match Client::new(config, no_streams as fn(&[u8], &mut ()) -> Framing) {
        Ok(client) => Some(client),
        Err(Error::Errno(Errno::EPERM | Errno::ENOSYS | Errno::EACCES | Errno::ENOMEM)) => {
            assert!(
                std::env::var_os("TRUENAS_ROS_REQUIRE_IO_URING").is_none(),
                "TRUENAS_ROS_REQUIRE_IO_URING set but io_uring unavailable"
            );
            None
        }
        Err(err) => panic!("client: {err}"),
    }
}

/// A datagram of the marked capacity, full of bytes that are not zero.
fn marked() -> Vec<u8> {
    let mut datagram = Vec::with_capacity(MARKED);
    datagram.resize(MARKED, 0x5a);
    datagram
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

/// A datagram that `send_datagram` refuses is scrubbed. This catches a refusal that drops the datagram as it is.
#[test]
fn a_refused_datagram_is_scrubbed() {
    on_and_off(|scrub| {
        let mut client = client(scrub, 65535)?;
        let sock = client
            .open_udp("127.0.0.1:9".parse().unwrap(), UdpOpts::default())
            .unwrap();
        client.close_udp(sock);
        FREED.store(0, Ordering::SeqCst);
        client.send_datagram(sock, marked()).unwrap_err();
        Some(FREED.load(Ordering::SeqCst))
    });
}

/// A datagram is scrubbed once it is sent. This catches a send whose completion drops the datagram as it is.
#[test]
fn a_sent_datagram_is_scrubbed() {
    on_and_off(|scrub| {
        let mut client = client(scrub, 65535)?;
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock = client.open_udp(peer.local_addr().unwrap(), UdpOpts::default()).unwrap();
        FREED.store(0, Ordering::SeqCst);
        client.send_datagram(sock, marked()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while FREED.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            let _ = client.next_event_timeout(Duration::from_millis(10)).unwrap();
        }
        Some(FREED.load(Ordering::SeqCst))
    });
}

/// The receive buffer is scrubbed by the time its socket closes. This catches a received datagram whose bytes stay in
/// the buffer that the socket frees.
#[test]
fn a_received_datagram_is_scrubbed() {
    on_and_off(|scrub| {
        let mut client = client(scrub, MARKED)?;
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock = client.open_udp(peer.local_addr().unwrap(), UdpOpts::default()).unwrap();
        client.send_datagram(sock, b"hello".to_vec()).unwrap();
        let _ = client.next_event_timeout(Duration::from_millis(10)).unwrap();
        let mut buf = [0; 16];
        let (_, from) = peer.recv_from(&mut buf).unwrap();
        peer.send_to(&[0x5a; 100], from).unwrap();
        match client.next_event_timeout(Duration::from_secs(10)).unwrap() {
            Some(Event::Datagram { data, .. }) => assert_eq!(data, [0x5a; 100]),
            other => panic!("{other:?}"),
        }
        FREED.store(0, Ordering::SeqCst);
        client.close_udp(sock);
        let deadline = Instant::now() + Duration::from_secs(10);
        while FREED.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            let _ = client.next_event_timeout(Duration::from_millis(10)).unwrap();
        }
        Some(FREED.load(Ordering::SeqCst))
    });
}

/// A datagram still queued when the client drops is scrubbed. This catches a teardown that frees the sockets as they
/// are.
#[test]
fn a_queued_datagram_is_scrubbed_at_drop() {
    on_and_off(|scrub| {
        let mut client = client(scrub, 65535)?;
        let sock = client
            .open_udp("127.0.0.1:9".parse().unwrap(), UdpOpts::default())
            .unwrap();
        // Nothing turns the ring, so the datagram is still queued when the client drops.
        client.send_datagram(sock, marked()).unwrap();
        FREED.store(0, Ordering::SeqCst);
        drop(client);
        Some(FREED.load(Ordering::SeqCst))
    });
}

/// A datagram the client delivered into its queue of events that the caller never took is scrubbed when the socket
/// closes. This catches a close that frees the only copy of those bytes as it is, since the receive buffer they were
/// copied out of is burned at the copy.
#[test]
fn an_undelivered_datagram_is_scrubbed_at_close() {
    on_and_off(|scrub| {
        let mut client = client(scrub, 65535)?;
        let one = UdpSocket::bind("127.0.0.1:0").unwrap();
        let two = UdpSocket::bind("127.0.0.1:0").unwrap();
        one.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        two.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let s1 = client.open_udp(one.local_addr().unwrap(), UdpOpts::default()).unwrap();
        let s2 = client.open_udp(two.local_addr().unwrap(), UdpOpts::default()).unwrap();
        client.send_datagram(s1, b"hi".to_vec()).unwrap();
        client.send_datagram(s2, b"hi".to_vec()).unwrap();
        let _ = client.next_event_timeout(Duration::from_millis(50)).unwrap();
        let mut buf = [0u8; 16];
        let (_, from1) = one.recv_from(&mut buf).unwrap();
        let (_, from2) = two.recv_from(&mut buf).unwrap();
        // Each peer answers with a datagram of the marked length, so each delivered copy is a watched block.
        one.send_to(&vec![0x5a; MARKED], from1).unwrap();
        two.send_to(&vec![0x5a; MARKED], from2).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        // One pump reaps both receives, so the one the caller does not take is still in the queue at the close.
        let taken = match client.next_event_timeout(Duration::from_secs(10)).unwrap() {
            Some(Event::Datagram { sock, data, .. }) => {
                assert_eq!(data.len(), MARKED);
                drop(data);
                sock
            }
            other => panic!("{other:?}"),
        };
        let undelivered = if taken == s1 { s2 } else { s1 };
        FREED.store(0, Ordering::SeqCst);
        client.close_udp(undelivered);
        Some(FREED.load(Ordering::SeqCst))
    });
}

/// A datagram the client delivered that the caller never took is scrubbed when the client drops. This catches a drop
/// that burns the socket's buffers and frees the copy it handed to the queue of events as it is.
#[test]
fn an_undelivered_datagram_is_scrubbed_at_drop() {
    on_and_off(|scrub| {
        let mut client = client(scrub, 65535)?;
        let one = UdpSocket::bind("127.0.0.1:0").unwrap();
        let two = UdpSocket::bind("127.0.0.1:0").unwrap();
        one.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        two.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let s1 = client.open_udp(one.local_addr().unwrap(), UdpOpts::default()).unwrap();
        let s2 = client.open_udp(two.local_addr().unwrap(), UdpOpts::default()).unwrap();
        client.send_datagram(s1, b"hi".to_vec()).unwrap();
        client.send_datagram(s2, b"hi".to_vec()).unwrap();
        let _ = client.next_event_timeout(Duration::from_millis(50)).unwrap();
        let mut buf = [0u8; 16];
        let (_, from1) = one.recv_from(&mut buf).unwrap();
        let (_, from2) = two.recv_from(&mut buf).unwrap();
        one.send_to(&vec![0x5a; MARKED], from1).unwrap();
        two.send_to(&vec![0x5a; MARKED], from2).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        // One pump reaps both receives, so the one the caller does not take is still in the queue when the client goes.
        match client.next_event_timeout(Duration::from_secs(10)).unwrap() {
            Some(Event::Datagram { data, .. }) => {
                assert_eq!(data.len(), MARKED);
                drop(data);
            }
            other => panic!("{other:?}"),
        }
        FREED.store(0, Ordering::SeqCst);
        drop(client);
        Some(FREED.load(Ordering::SeqCst))
    });
}

/// A datagram still queued behind one in flight when its socket closes is scrubbed. This catches a close that drops
/// the queue as it is.
#[test]
fn a_datagram_queued_at_close_is_scrubbed() {
    on_and_off(|scrub| {
        let mut client = client(scrub, 65535)?;
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock = client.open_udp(peer.local_addr().unwrap(), UdpOpts::default()).unwrap();
        // The first datagram's send goes in flight, so the second only queues behind it.
        client.send_datagram(sock, b"first".to_vec()).unwrap();
        client.send_datagram(sock, marked()).unwrap();
        FREED.store(0, Ordering::SeqCst);
        client.close_udp(sock);
        Some(FREED.load(Ordering::SeqCst))
    });
}
