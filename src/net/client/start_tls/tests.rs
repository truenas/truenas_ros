//! TLS started on an open connection, over a loopback peer, where the kernel's `tls` ULP may be absent.
//! `ktls_supported` is forced, since the probe answers for the ULP alone while the start itself needs only
//! `FIXED_FD_INSTALL`.

use super::*;
use crate::net::client::{ClientConfig, ConnectOpts};
use crate::net::core::protocol::ServerAddr;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// A length-prefixed frame of `body`.
fn frame(body: &[u8]) -> Vec<u8> {
    let mut v = (body.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(body);
    v
}

enum Cmd {
    /// Read exactly this many bytes and hand them back.
    Read(usize),
    /// Write these bytes.
    Write(Vec<u8>),
    /// Drop the socket.
    Close,
}

/// The server end of the connection. Its commands queue, so a test can line them up before it blocks the loop.
struct Peer {
    cmd: mpsc::Sender<Cmd>,
    got: mpsc::Receiver<Vec<u8>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Peer {
    fn write(&self, bytes: Vec<u8>) {
        self.cmd.send(Cmd::Write(bytes)).unwrap();
    }

    fn want(&self, n: usize) {
        self.cmd.send(Cmd::Read(n)).unwrap();
    }

    fn taken(&self) -> Vec<u8> {
        self.got.recv_timeout(Duration::from_secs(5)).expect("the server read")
    }

    /// Stop the server and wait for its socket to go.
    fn shutdown(&mut self) {
        let _ = self.cmd.send(Cmd::Close);
        if let Some(t) = self.thread.take() {
            t.join().expect("the server thread");
        }
    }
}

/// A peer on loopback that runs the commands a test queues, with the address to dial.
fn peer() -> (Peer, std::net::SocketAddrV4) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!("bound v4")
    };
    let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>();
    let (got_tx, got_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else { return };
        while let Ok(cmd) = cmd_rx.recv() {
            match cmd {
                Cmd::Read(n) => {
                    let mut buf = vec![0u8; n];
                    if stream.read_exact(&mut buf).is_err() || got_tx.send(buf).is_err() {
                        return;
                    }
                }
                Cmd::Write(bytes) => {
                    if stream.write_all(&bytes).is_err() {
                        return;
                    }
                }
                Cmd::Close => return,
            }
        }
    });
    (
        Peer {
            cmd: cmd_tx,
            got: got_rx,
            thread: Some(server),
        },
        addr,
    )
}

/// A framer that keeps a message's head in its own state, so after one message it is mid-message over an empty
/// buffer, as `Framing::MoreInMessage` allows. The state counts the times it was asked over an empty buffer.
fn in_message_framer() -> impl FnMut(&[u8], &mut u32) -> Framing {
    |buf: &[u8], asked: &mut u32| {
        if buf.is_empty() {
            *asked += 1;
            // The park after the first message is a message already begun, whose head this framer has taken for
            // itself.
            return if *asked >= 2 {
                Framing::MoreInMessage
            } else {
                Framing::Need(4)
            };
        }
        if buf.len() < 4 {
            return Framing::Need(4 - buf.len());
        }
        let body_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        Framing::Complete {
            header_len: 4,
            body_len,
        }
    }
}

/// Whether the ring can furnish a socket as a process fd, which a start needs. Without it a case skips, unless
/// `TRUENAS_ROS_REQUIRE_KTLS` makes that a failure.
fn can_start<U, F: FnMut(&[u8], &mut U) -> Framing>(client: &Client<U, F>) -> bool {
    let can = client.core.engine.fixed_fd_install;
    assert!(
        can || std::env::var_os("TRUENAS_ROS_REQUIRE_KTLS").is_none(),
        "TRUENAS_ROS_REQUIRE_KTLS set but the ring lacks IORING_OP_FIXED_FD_INSTALL"
    );
    can
}

/// A start is refused while the framer has a message under way, which an empty buffer does not answer for. The
/// server has begun a message whose head the framer took into its own state, so nothing is buffered while bytes of a
/// plaintext message have already been read. This catches a start judged by the buffer alone, which carries half a
/// plaintext message into the TLS stream.
#[test]
fn a_start_is_refused_mid_message() {
    let mut client = match Client::new(ClientConfig::default(), in_message_framer()) {
        Ok(client) => client,
        Err(crate::Error::Errno(e)) if crate::uring::setup_unavailable(e) => return,
        Err(e) => panic!("client: {e}"),
    };
    if !can_start(&client) {
        return;
    }
    client.ktls_supported = true;
    let calls = Arc::new(Mutex::new(0usize));
    let counted = Arc::clone(&calls);
    client.set_tls_handshake(move |fd, _ctx, deferral| {
        *counted.lock().unwrap() += 1;
        drop(fd);
        deferral.reject();
    });
    let (mut peer, addr) = peer();
    let conn = client.connect(ServerAddr::Tcp(addr), ConnectOpts::default()).unwrap();
    peer.want(9);
    peer.write(frame(b"ok"));
    assert_eq!(&client.request(conn, frame(b"hello")).unwrap()[..], b"ok");
    assert_eq!(peer.taken().len(), 9);
    let state = client.core.table.conn(0);
    assert_eq!(state.buffered(), 0, "nothing is buffered");
    assert!(state.recving && !state.recv_idle, "the read is a message already begun");
    let refused = client.start_tls(conn).expect_err("a message is under way");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput, "{refused}");
    assert_eq!(*calls.lock().unwrap(), 0, "a handshake ran mid-message");
    assert!(client.is_open(conn), "a refused start leaves the connection as it was");
    client.close_now(conn);
    drop(client);
    peer.shutdown();
}

/// A start is taken on a connection parked on an idle read, which is what a protocol does once the server has agreed
/// to StartTLS. This catches a refusal that reads "a message is under way" from an idle read and shuts StartTLS out
/// altogether.
#[test]
fn a_start_is_taken_on_an_idle_read() {
    let framer = crate::net::core::protocol::length_prefix_header::<()>(
        crate::net::core::protocol::PrefixWidth::U32,
        crate::net::core::protocol::Endian::Big,
        false,
    );
    let mut client = match Client::new(ClientConfig::default(), framer) {
        Ok(client) => client,
        Err(crate::Error::Errno(e)) if crate::uring::setup_unavailable(e) => return,
        Err(e) => panic!("client: {e}"),
    };
    if !can_start(&client) {
        return;
    }
    client.ktls_supported = true;
    let calls = Arc::new(Mutex::new(0usize));
    let counted = Arc::clone(&calls);
    client.set_tls_handshake(move |fd, _ctx, deferral| {
        *counted.lock().unwrap() += 1;
        drop(fd);
        deferral.reject();
    });
    let (mut peer, addr) = peer();
    let conn = client.connect(ServerAddr::Tcp(addr), ConnectOpts::default()).unwrap();
    peer.want(9);
    peer.write(frame(b"ok"));
    assert_eq!(&client.request(conn, frame(b"hello")).unwrap()[..], b"ok");
    assert_eq!(peer.taken().len(), 9);
    let state = client.core.table.conn(0);
    assert!(state.recving && state.recv_idle, "the read is not idle");
    client.start_tls(conn).expect("a start on an idle read");
    client.close_now(conn);
    drop(client);
    peer.shutdown();
}
