//! Datagram sockets where the ring refuses a send, which only a test can arrange.

use super::*;
use crate::net::client::{ClientConfig, UdpOpts};
use std::net::UdpSocket;
use std::time::Duration;

/// A framer for a client that opens no stream connection.
fn no_streams(_: &[u8], _: &mut ()) -> Framing {
    Framing::Invalid
}

/// A datagram whose send the ring refuses is not queued, so the next datagram is the first that the peer receives.
/// This catches a refusal that leaves the datagram queued, where it goes out ahead of the next one or never.
#[test]
fn a_datagram_the_ring_refuses_is_not_queued() {
    let mut client = match Client::new(ClientConfig::default(), no_streams as fn(&[u8], &mut ()) -> Framing) {
        Ok(client) => client,
        Err(crate::Error::Errno(e)) if crate::uring::setup_unavailable(e) => return,
        Err(e) => panic!("client: {e}"),
    };
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let sock = client.open_udp(peer.local_addr().unwrap(), UdpOpts::default()).unwrap();
    client.core.engine.stage_seam.refuse_next = true;
    let refused = client.send_datagram(sock, b"refused".to_vec()).unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(libc::EBUSY), "{refused}");
    client.send_datagram(sock, b"sent".to_vec()).unwrap();
    let _ = client.next_event_timeout(Duration::from_millis(50)).unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"sent", "the refused datagram went out after all");
}
