//! The client's datagram sockets against a std UDP socket on loopback, which stands in for the peer and runs on a
//! thread of its own.
//!
//! The cases need io_uring and skip without it, unless `TRUENAS_ROS_REQUIRE_IO_URING=1`.
#![cfg(all(target_os = "linux", feature = "net-client-udp"))]

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};
use truenas_ros::net::Framing;
use truenas_ros::net::client::{Client, ClientConfig, Event, SockId, UdpOpts};
use truenas_ros::{Errno, Error};

type Udp = Client<(), fn(&[u8], &mut ()) -> Framing>;

/// How long a case waits for an event before it fails.
const PATIENCE: Duration = Duration::from_secs(10);

fn no_streams(_: &[u8], _: &mut ()) -> Framing {
    Framing::Invalid
}

/// A client under `config`, or `None` where io_uring is unavailable.
fn client(config: ClientConfig) -> Option<Udp> {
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

/// A peer on loopback that sends back each datagram it receives, `replies` times over, until it receives `stop`.
fn echo(replies: usize) -> (SocketAddr, thread::JoinHandle<Vec<Vec<u8>>>) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(PATIENCE)).unwrap();
    let addr = peer.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let mut seen = Vec::new();
        let mut buf = vec![0; 70000];
        while let Ok((n, from)) = peer.recv_from(&mut buf) {
            if &buf[..n] == b"stop" {
                break;
            }
            for _ in 0..replies {
                peer.send_to(&buf[..n], from).unwrap();
            }
            seen.push(buf[..n].to_vec());
        }
        seen
    });
    (addr, worker)
}

/// Stop a peer from [`echo`] and return the datagrams it received.
fn stop(client: &mut Udp, sock: SockId, worker: thread::JoinHandle<Vec<Vec<u8>>>) -> Vec<Vec<u8>> {
    client.send_datagram(sock, b"stop".to_vec()).unwrap();
    // Queued datagrams go out as the ring turns, so it turns until the peer has had the stop.
    let deadline = Instant::now() + PATIENCE;
    while !worker.is_finished() && Instant::now() < deadline {
        let _ = client.next_event_timeout(Duration::from_millis(10)).unwrap();
    }
    worker.join().unwrap()
}

/// The next event, which must come within [`PATIENCE`].
fn next(client: &mut Udp) -> Event {
    client.next_event_timeout(PATIENCE).unwrap().expect("no event came")
}

/// A datagram goes to the peer and the peer's answer comes back as one event. This catches a send or a receive that
/// is not armed, and a datagram delivered with the wrong bytes, on the wrong socket or from a sender other than the
/// peer.
#[test]
fn a_datagram_goes_and_comes_back() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let (addr, worker) = echo(1);
    let sock = client.open_udp(addr, UdpOpts::default()).unwrap();
    client.send_datagram(sock, b"hello".to_vec()).unwrap();
    match next(&mut client) {
        Event::Datagram { sock: on, from, data } => {
            assert_eq!(on, sock);
            assert_eq!(from, addr);
            assert_eq!(data, b"hello");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(stop(&mut client, sock, worker), [b"hello".to_vec()]);
}

/// An empty datagram is a datagram, which a stream would read as the peer closing. This catches a receive of zero
/// bytes taken for an end.
#[test]
fn an_empty_datagram_is_delivered() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let (addr, worker) = echo(1);
    let sock = client.open_udp(addr, UdpOpts::default()).unwrap();
    client.send_datagram(sock, Vec::new()).unwrap();
    match next(&mut client) {
        Event::Datagram { data, .. } => assert!(data.is_empty(), "{data:?}"),
        other => panic!("{other:?}"),
    }
    client.send_datagram(sock, b"after".to_vec()).unwrap();
    match next(&mut client) {
        Event::Datagram { data, .. } => assert_eq!(data, b"after"),
        other => panic!("{other:?}"),
    }
    stop(&mut client, sock, worker);
}

/// A datagram longer than `max_datagram` is reported as `EMSGSIZE` rather than delivered cut short, and the socket
/// keeps receiving. This catches a receive that cannot see a datagram's whole length, and one that stops after a
/// failure.
#[test]
fn a_long_datagram_is_refused() {
    let Some(mut client) = client(ClientConfig {
        max_datagram: 8,
        ..ClientConfig::default()
    }) else {
        return;
    };
    let (addr, worker) = echo(1);
    let sock = client.open_udp(addr, UdpOpts::default()).unwrap();
    client.send_datagram(sock, b"sixteen bytes!!!".to_vec()).unwrap();
    match next(&mut client) {
        Event::DatagramFailed { sock: on, to, err } => {
            assert_eq!(on, sock);
            assert_eq!(to, None, "a receive failure has no destination");
            assert_eq!(err, Errno::EMSGSIZE);
        }
        other => panic!("{other:?}"),
    }
    client.send_datagram(sock, b"eight!!!".to_vec()).unwrap();
    match next(&mut client) {
        Event::Datagram { data, .. } => assert_eq!(data, b"eight!!!"),
        other => panic!("{other:?}"),
    }
    stop(&mut client, sock, worker);
}

/// A port with nothing bound answers with an ICMP port unreachable, which the socket reports as `ECONNREFUSED` and
/// stays open after. This catches an error that is dropped, and a socket that stops receiving after one.
#[test]
fn a_closed_port_refuses() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let closed = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let sock = client.open_udp(closed, UdpOpts::default()).unwrap();
    client.send_datagram(sock, b"anyone?".to_vec()).unwrap();
    match next(&mut client) {
        Event::DatagramFailed { sock: on, err, .. } => {
            assert_eq!(on, sock);
            assert_eq!(err, Errno::ECONNREFUSED);
        }
        other => panic!("{other:?}"),
    }
    client.send_datagram(sock, b"again?".to_vec()).unwrap();
    match next(&mut client) {
        Event::DatagramFailed { err, .. } => assert_eq!(err, Errno::ECONNREFUSED),
        other => panic!("{other:?}"),
    }
}

/// Datagrams queued before any is sent all go, in the order queued. This catches a queue that sends only its first
/// datagram, or loses one when the next is chained.
#[test]
fn queued_datagrams_all_go_in_order() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let (addr, worker) = echo(0);
    let sock = client.open_udp(addr, UdpOpts::default()).unwrap();
    for word in [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()] {
        client.send_datagram(sock, word).unwrap();
    }
    assert_eq!(
        stop(&mut client, sock, worker),
        [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
    );
}

/// A closed socket's handle names nothing, and its slot serves the next socket once its receive is cancelled. This
/// catches a close that never frees the slot, and a stale handle that reaches the slot's next socket.
#[test]
fn a_closed_socket_frees_its_slot() {
    let Some(mut client) = client(ClientConfig {
        udp_sockets: 1,
        ..ClientConfig::default()
    }) else {
        return;
    };
    let (addr, worker) = echo(1);
    let first = client.open_udp(addr, UdpOpts::default()).unwrap();
    client.close_udp(first);
    let err = client.send_datagram(first, b"late".to_vec()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotConnected);
    let deadline = Instant::now() + PATIENCE;
    let second = loop {
        match client.open_udp(addr, UdpOpts::default()) {
            Ok(sock) => break sock,
            Err(err) if err.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                let _ = client.next_event_timeout(Duration::from_millis(10)).unwrap();
            }
            Err(err) => panic!("the slot was not freed: {err}"),
        }
    };
    assert_ne!(first, second);
    let err = client.send_datagram(first, b"late".to_vec()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotConnected);
    client.send_datagram(second, b"fresh".to_vec()).unwrap();
    match next(&mut client) {
        Event::Datagram { sock, data, .. } => {
            assert_eq!(sock, second);
            assert_eq!(data, b"fresh");
        }
        other => panic!("{other:?}"),
    }
    stop(&mut client, second, worker);
}

/// No more sockets open than `udp_sockets` allows. This catches a table without a bound.
#[test]
fn the_table_bounds_open_sockets() {
    let Some(mut client) = client(ClientConfig {
        udp_sockets: 2,
        ..ClientConfig::default()
    }) else {
        return;
    };
    let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
    client.open_udp(addr, UdpOpts::default()).unwrap();
    client.open_udp(addr, UdpOpts::default()).unwrap();
    let err = client.open_udp(addr, UdpOpts::default()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WouldBlock);
}

/// The send backlog bounds the queue for empty datagrams too, which cost no bytes. This catches a bound that counts
/// only bytes, under which a socket takes empty datagrams without end and the caller never sees the one signal that
/// tells it to wait.
#[test]
fn empty_datagrams_are_bounded() {
    let Some(mut client) = client(ClientConfig {
        max_send_backlog: 16,
        ..ClientConfig::default()
    }) else {
        return;
    };
    // A peer that answers nothing, so nothing turns the ring and the queue only grows.
    let sock = client
        .open_udp("127.0.0.1:9".parse().unwrap(), UdpOpts::default())
        .unwrap();
    let mut accepted = 0usize;
    for _ in 0..200_000 {
        match client.send_datagram(sock, Vec::new()) {
            Ok(()) => accepted += 1,
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::WouldBlock, "{err}");
                break;
            }
        }
    }
    assert!(
        accepted < 200_000,
        "the queue took {accepted} empty datagrams against a 16-byte backlog"
    );
}

/// What an empty datagram costs the backlog is given back when it is sent, so a socket that queued and drained them
/// takes sends again. This catches a charge on admission that no completion returns, which wedges the socket at
/// `WouldBlock` for good.
#[test]
fn an_empty_datagram_gives_its_backlog_back() {
    let Some(mut client) = client(ClientConfig {
        max_send_backlog: 4,
        ..ClientConfig::default()
    }) else {
        return;
    };
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock = client.open_udp(peer.local_addr().unwrap(), UdpOpts::default()).unwrap();
    for round in 0..8 {
        let mut queued = 0;
        while client.send_datagram(sock, Vec::new()).is_ok() {
            queued += 1;
            assert!(queued <= 4, "round {round} queued {queued} empty datagrams");
        }
        assert_eq!(queued, 4, "round {round} queued only {queued}");
        let deadline = Instant::now() + PATIENCE;
        let mut got = 0;
        while got < 4 && Instant::now() < deadline {
            let _ = client.next_event_timeout(Duration::from_millis(5)).unwrap();
            let mut buf = [0u8; 8];
            peer.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
            while let Ok((n, _)) = peer.recv_from(&mut buf) {
                assert_eq!(n, 0);
                got += 1;
            }
        }
        assert_eq!(got, 4, "round {round} lost empty datagrams");
    }
}

/// A datagram that reached the event queue before the socket was closed does not arrive afterwards. Two sockets
/// receive in one pump, so the second one's datagram is queued before the caller closes it. This catches a close that
/// leaves the socket's events where the caller will still take them, after it has torn down what it needs to read
/// them.
#[test]
fn a_closed_socket_hands_out_no_queued_datagram() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let one = UdpSocket::bind("127.0.0.1:0").unwrap();
    let two = UdpSocket::bind("127.0.0.1:0").unwrap();
    one.set_read_timeout(Some(PATIENCE)).unwrap();
    two.set_read_timeout(Some(PATIENCE)).unwrap();
    let s1 = client.open_udp(one.local_addr().unwrap(), UdpOpts::default()).unwrap();
    let s2 = client.open_udp(two.local_addr().unwrap(), UdpOpts::default()).unwrap();
    // Both receives are armed, and each peer learns where to aim.
    client.send_datagram(s1, b"hi1".to_vec()).unwrap();
    client.send_datagram(s2, b"hi2".to_vec()).unwrap();
    let _ = client.next_event_timeout(Duration::from_millis(50)).unwrap();
    let mut buf = [0u8; 64];
    let (_, from1) = one.recv_from(&mut buf).unwrap();
    let (_, from2) = two.recv_from(&mut buf).unwrap();
    one.send_to(b"a1", from1).unwrap();
    two.send_to(b"a2", from2).unwrap();
    thread::sleep(Duration::from_millis(100));
    // One pump reaps both receives, so both events are queued.
    let closed = match next(&mut client) {
        Event::Datagram { sock, .. } if sock == s1 => s2,
        Event::Datagram { sock, .. } if sock == s2 => s1,
        other => panic!("{other:?}"),
    };
    client.close_udp(closed);
    match client.next_event_timeout(Duration::from_millis(200)).unwrap() {
        Some(Event::Datagram { sock, data, .. }) if sock == closed => {
            panic!("a datagram arrived from a closed socket: {data:?}")
        }
        Some(other) => panic!("{other:?}"),
        None => {}
    }
}

/// Turn the ring until `peer` receives a datagram, and answer the datagram and its sender.
fn received(client: &mut Udp, peer: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    peer.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
    let deadline = Instant::now() + PATIENCE;
    let mut buf = [0u8; 64];
    loop {
        let _ = client.next_event_timeout(Duration::from_millis(5)).unwrap();
        match peer.recv_from(&mut buf) {
            Ok((n, from)) => return (buf[..n].to_vec(), from),
            Err(err)
                if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) && Instant::now() < deadline => {}
            Err(err) => panic!("the peer received nothing: {err}"),
        }
    }
}

/// A bound socket takes datagrams from any sender and names the sender of each. This catches a receive that names no
/// sender, the wrong one, or the one before.
#[test]
fn a_bound_socket_names_each_sender() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let (sock, bound) = client
        .bind_udp("127.0.0.1:0".parse().unwrap(), UdpOpts::default())
        .unwrap();
    let one = UdpSocket::bind("127.0.0.1:0").unwrap();
    let two = UdpSocket::bind("127.0.0.1:0").unwrap();
    for (peer, word) in [
        (&one, b"one".as_slice()),
        (&two, b"two".as_slice()),
        (&one, b"three".as_slice()),
    ] {
        peer.send_to(word, bound).unwrap();
        match next(&mut client) {
            Event::Datagram { sock: on, from, data } => {
                assert_eq!(on, sock);
                assert_eq!(from, peer.local_addr().unwrap());
                assert_eq!(data, word);
            }
            other => panic!("{other:?}"),
        }
    }
}

/// A bound socket sends to any destination from its one port, so each peer sees the address that `bind_udp` answered
/// as the sender. This catches a send that drops its destination, and an answered address other than the one bound,
/// such as the port 0 asked for.
#[test]
fn a_bound_socket_sends_from_its_one_port() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let (sock, bound) = client
        .bind_udp("127.0.0.1:0".parse().unwrap(), UdpOpts::default())
        .unwrap();
    let one = UdpSocket::bind("127.0.0.1:0").unwrap();
    let two = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .send_datagram_to(sock, one.local_addr().unwrap(), b"to one".to_vec())
        .unwrap();
    client
        .send_datagram_to(sock, two.local_addr().unwrap(), b"to two".to_vec())
        .unwrap();
    assert_eq!(received(&mut client, &one), (b"to one".to_vec(), bound));
    assert_eq!(received(&mut client, &two), (b"to two".to_vec(), bound));
}

/// A send that the kernel refuses is reported with its destination, so the caller can tell which peer it could not
/// reach. The kernel refuses a broadcast address with `EACCES` on a socket without `SO_BROADCAST`. This catches a
/// failure reported without its destination.
#[test]
fn a_refused_send_names_its_destination() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let (sock, _) = client
        .bind_udp("127.0.0.1:0".parse().unwrap(), UdpOpts::default())
        .unwrap();
    let everyone: SocketAddr = "255.255.255.255:9".parse().unwrap();
    client.send_datagram_to(sock, everyone, b"anyone?".to_vec()).unwrap();
    match next(&mut client) {
        Event::DatagramFailed { sock: on, to, err } => {
            assert_eq!(on, sock);
            assert_eq!(to, Some(everyone));
            assert_eq!(err, Errno::EACCES);
        }
        other => panic!("{other:?}"),
    }
}

/// A send that the socket cannot make is refused before it is queued: a datagram with no destination on a bound
/// socket, one with a destination on a connected socket, and a destination of the other address family. This catches
/// each check missing. The kernel would fail the first and the third only after the call had answered, and would send
/// the second to the connected peer rather than to the destination named.
#[test]
fn a_send_the_socket_cannot_make_is_refused() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let (bound, _) = client
        .bind_udp("127.0.0.1:0".parse().unwrap(), UdpOpts::default())
        .unwrap();
    let err = client.send_datagram(bound, b"where to?".to_vec()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
    let err = client
        .send_datagram_to(bound, "[::1]:9".parse().unwrap(), b"over IPv6?".to_vec())
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
    let connected = client
        .open_udp("127.0.0.1:9".parse().unwrap(), UdpOpts::default())
        .unwrap();
    let err = client
        .send_datagram_to(connected, "127.0.0.1:10".parse().unwrap(), b"elsewhere".to_vec())
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
}

/// A std socket on IPv6 loopback, or `None` on a host with IPv6 compiled out or `::1` absent, which skips the IPv6
/// cases as the server's IPv6 case does. std decides it, so a client socket that fails to bind is still a failure.
fn ipv6_peer() -> Option<UdpSocket> {
    let peer = UdpSocket::bind("[::1]:0");
    if peer.is_err() {
        eprintln!("skipping: no IPv6 on loopback");
    }
    peer.ok()
}

/// A bound IPv6 socket names its senders and reaches its destinations as an IPv4 one does. This catches an IPv6
/// socket that cannot be bound, and IPv6 addresses mangled on the way in or out.
#[test]
fn a_bound_ipv6_socket_exchanges_datagrams() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let Some(peer) = ipv6_peer() else {
        return;
    };
    let (sock, bound) = client.bind_udp("[::1]:0".parse().unwrap(), UdpOpts::default()).unwrap();
    peer.send_to(b"over IPv6", bound).unwrap();
    match next(&mut client) {
        Event::Datagram { sock: on, from, data } => {
            assert_eq!(on, sock);
            assert_eq!(from, peer.local_addr().unwrap());
            assert_eq!(data, b"over IPv6");
        }
        other => panic!("{other:?}"),
    }
    client
        .send_datagram_to(sock, peer.local_addr().unwrap(), b"and back".to_vec())
        .unwrap();
    assert_eq!(received(&mut client, &peer), (b"and back".to_vec(), bound));
}

/// An IPv6 socket takes IPv6 alone, so the family of a socket is the family of every sender it names and every
/// destination it takes. Bound to the wildcard while an IPv4 socket holds the same port, it binds only because it
/// leaves IPv4 alone. This catches a dual-stack socket, which would claim the IPv4 port as well and hand IPv4 senders
/// on as IPv4-mapped IPv6 addresses.
#[test]
fn an_ipv6_socket_leaves_ipv4_alone() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    if ipv6_peer().is_none() {
        return;
    }
    let v4 = UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = v4.local_addr().unwrap().port();
    let wildcard = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
    let (_, bound) = client
        .bind_udp(wildcard, UdpOpts::default())
        .expect("the IPv4 socket's port was taken, so the socket is dual-stack");
    assert_eq!(bound, wildcard);
}

/// A bound socket's receive takes a datagram of exactly `max_datagram` bytes whole, and refuses a longer one as
/// `EMSGSIZE`. This catches a receive header that gives the kernel less room than the receive buffer holds, which
/// delivers the last bytes of a full datagram as whatever the buffer held before.
#[test]
fn a_bound_socket_receives_up_to_max_datagram() {
    let Some(mut client) = client(ClientConfig {
        max_datagram: 8,
        ..ClientConfig::default()
    }) else {
        return;
    };
    let (sock, bound) = client
        .bind_udp("127.0.0.1:0".parse().unwrap(), UdpOpts::default())
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.send_to(b"nine!!!!!", bound).unwrap();
    match next(&mut client) {
        Event::DatagramFailed { sock: on, to, err } => {
            assert_eq!(on, sock);
            assert_eq!(to, None);
            assert_eq!(err, Errno::EMSGSIZE);
        }
        other => panic!("{other:?}"),
    }
    peer.send_to(b"eight!!!", bound).unwrap();
    match next(&mut client) {
        Event::Datagram { data, .. } => assert_eq!(data, b"eight!!!"),
        other => panic!("{other:?}"),
    }
}

/// A send that the kernel refuses on a connected socket is reported with the peer as its destination. An IPv4 datagram
/// one byte longer than an IPv4 packet holds is within what a UDP length field holds, so the kernel alone refuses it.
#[test]
fn a_connected_socket_names_its_peer_in_a_failed_send() {
    const IPV4_MAX_PAYLOAD: usize = 65_535 - 20 - 8;
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = peer.local_addr().unwrap();
    let sock = client.open_udp(addr, UdpOpts::default()).unwrap();
    client.send_datagram(sock, vec![0; IPV4_MAX_PAYLOAD + 1]).unwrap();
    match next(&mut client) {
        Event::DatagramFailed { sock: on, to, err } => {
            assert_eq!(on, sock);
            assert_eq!(to, Some(addr));
            assert_eq!(err, Errno::EMSGSIZE);
        }
        other => panic!("{other:?}"),
    }
}

const BURST: usize = 140;

fn burst(client: &mut Udp, sock: SockId, peer: &UdpSocket, at: SocketAddr) -> usize {
    for _ in 0..BURST {
        peer.send_to(&[0; 1200], at).unwrap();
    }
    let mut got = 0;
    while let Some(event) = client.next_event_timeout(Duration::from_millis(500)).unwrap() {
        match event {
            Event::Datagram { sock: on, .. } if on == sock => got += 1,
            other => panic!("{other:?}"),
        }
    }
    got
}

/// Datagrams that arrive while the ring is not turned wait in the socket's `SO_RCVBUF`. The kernel charges a datagram
/// of 1200 bytes for about twice that. It doubles the size that a socket asks for. A burst of 140 then overflows the
/// buffer of a socket that asks for 106,496 bytes and fits in the buffer of one that asks for 212,992. A socket that
/// the setting does not reach keeps the host's default buffer. Two such sockets would both hold the burst or both lose
/// part of it. This catches a setting that does not reach a bound or a connected socket on a host with any default.
#[test]
fn a_socket_gets_the_receive_buffer_it_asks_for() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let small = UdpOpts { rcvbuf: Some(106_496) };
    let large = UdpOpts { rcvbuf: Some(212_992) };
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();

    for (opts, holds) in [(small, false), (large, true)] {
        let (sock, at) = client.bind_udp("127.0.0.1:0".parse().unwrap(), opts).unwrap();
        let got = burst(&mut client, sock, &peer, at);
        assert_eq!(
            got == BURST,
            holds,
            "a bound socket that asked for {opts:?} took {got} of {BURST}"
        );
        client.close_udp(sock);
    }
    for (opts, holds) in [(small, false), (large, true)] {
        let sock = client.open_udp(peer.local_addr().unwrap(), opts).unwrap();
        client.send_datagram(sock, b"here".to_vec()).unwrap();
        let (_, at) = received(&mut client, &peer);
        let got = burst(&mut client, sock, &peer, at);
        assert_eq!(
            got == BURST,
            holds,
            "a connected socket that asked for {opts:?} took {got} of {BURST}"
        );
        client.close_udp(sock);
    }
}

#[test]
fn a_receive_buffer_of_no_bytes_is_refused() {
    let Some(mut client) = client(ClientConfig::default()) else {
        return;
    };
    let opts = UdpOpts { rcvbuf: Some(0) };
    let err = client.open_udp("127.0.0.1:9".parse().unwrap(), opts).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
    let err = client.bind_udp("127.0.0.1:0".parse().unwrap(), opts).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
}
