//! A PDU that the client refuses is scrubbed before it drops when the client scrubs its buffers. A global allocator
//! reads each block of one marked size as it is freed, so the test sees what the PDU held without reading freed
//! memory.
//!
//! The case needs io_uring and skips without it, unless `TRUENAS_ROS_REQUIRE_IO_URING=1`.
#![cfg(all(target_os = "linux", feature = "net-client"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU8, Ordering};
use truenas_ros::net::client::{Client, ClientConfig, ConnectOpts, Event};
use truenas_ros::net::{Framing, ServerAddr};
use truenas_ros::{Errno, Error};

/// The capacity of the PDUs the case sends, which nothing else in this binary allocates.
const MARKED: usize = 4093;

/// What the last freed block of the marked size held: 0 before any, 1 for zeroes alone and 2 otherwise.
static FREED: AtomicU8 = AtomicU8::new(0);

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

/// Send a marked PDU on a connection that has closed, with buffers scrubbed when `scrub` holds, and report what the
/// PDU held when it was freed. `None` where io_uring is unavailable.
fn refused(scrub: bool) -> Option<u8> {
    let config = ClientConfig {
        scrub_buffers: scrub,
        ..ClientConfig::default()
    };
    let mut client = match Client::new(config, |_: &[u8], _: &mut ()| Framing::Need(1)) {
        Ok(client) => client,
        Err(Error::Errno(Errno::EPERM | Errno::ENOSYS | Errno::EACCES | Errno::ENOMEM)) => {
            assert!(
                std::env::var_os("TRUENAS_ROS_REQUIRE_IO_URING").is_none(),
                "TRUENAS_ROS_REQUIRE_IO_URING set but io_uring unavailable"
            );
            return None;
        }
        Err(err) => panic!("client: {err}"),
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(v4) = listener.local_addr().unwrap() else {
        unreachable!("bound v4");
    };
    let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    client.close_now(conn);
    while let Some(event) = client.next_event().unwrap() {
        if matches!(event, Event::Closed { .. }) {
            break;
        }
    }
    let mut pdu = Vec::with_capacity(MARKED);
    pdu.resize(MARKED, 0x5a);
    FREED.store(0, Ordering::SeqCst);
    let err = client.send_oneway(conn, pdu).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
    Some(FREED.load(Ordering::SeqCst))
}

/// A PDU that `send_oneway` refuses for a closed connection goes back to the allocator as zeroes when the client
/// scrubs its buffers, and with its bytes when it does not. This catches a refusal that drops a password into the
/// allocator.
#[test]
fn a_refused_pdu_is_scrubbed() {
    let Some(scrubbed) = refused(true) else {
        return;
    };
    assert_eq!(scrubbed, 1, "the refused PDU was freed with its bytes");
    assert_eq!(refused(false), Some(2), "a client that does not scrub keeps the bytes");
}
