use super::*;
#[cfg(feature = "net-client-starttls")]
use std::sync::atomic::{AtomicUsize, Ordering};

const SSL_OP_ENABLE_KTLS: u64 = 1 << 3; // SSL_OP_BIT(3); no named crate const
const BIO_NOCLOSE: libc::c_int = 0;
const SOL_TLS: libc::c_int = 282;
const TLS_TX: libc::c_int = 1;
const TLS_RX: libc::c_int = 2;

/// True when the `kTLS ... TLS ULP` server-bind validation fires. The kernel then lacks the `tls` ULP or has not loaded
/// its module. It loads the module on demand only for a caller with `CAP_NET_ADMIN`. Force the test on known-good hosts
/// with `TRUENAS_ROS_REQUIRE_KTLS`.
fn ktls_unsupported(e: &Error) -> bool {
    let unsupported = matches!(e, Error::Validation(m) if m.contains("kernel TLS ULP"));
    if unsupported {
        assert!(
            std::env::var_os("TRUENAS_ROS_REQUIRE_KTLS").is_none(),
            "TRUENAS_ROS_REQUIRE_KTLS set but the kernel lacks the tls ULP: {e}"
        );
    }
    unsupported
}

/// True when a `tls` connect fails because this kernel can't furnish the fd (`FIXED_FD_INSTALL`) or run kTLS (the
/// ULP) - the client-side skip for the raw-listener kTLS tests (the echo test skips at the server's bind instead).
fn ktls_connect_unsupported(e: &io::Error) -> bool {
    let unsupported = e.kind() == io::ErrorKind::Unsupported;
    if unsupported {
        assert!(
            std::env::var_os("TRUENAS_ROS_REQUIRE_KTLS").is_none(),
            "TRUENAS_ROS_REQUIRE_KTLS set but kTLS connect unsupported: {e}"
        );
    }
    unsupported
}

/// A throwaway self-signed cert + PKCS#8 key (PEM) for the test server.
fn self_signed() -> (Vec<u8>, Vec<u8>) {
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::{X509, X509NameBuilder};
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    (b.build().to_pem().unwrap(), key.private_key_to_pem_pkcs8().unwrap())
}

/// Build a [`truenas_ktls::Acceptor`] over a throwaway cert. The acceptor is
/// built from PEM files, read eagerly, so the directory may drop on return;
/// kTLS installation and ticket disablement live inside the crate.
fn ktls_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Acceptor {
    let dir = truenas_ros::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, cert_pem).unwrap();
    std::fs::write(&key, key_pem).unwrap();
    Acceptor::from_pem_files(&cert, &key).unwrap()
}

/// The server's handshake worker: run the blocking server TLS handshake on the furnished fd through `truenas_ktls` -
/// which installs kernel TLS on the socket and refuses the connection unless the readback shows it engaged both
/// directions - then close the furnished fd (the pool descriptor keeps the kTLS socket).
fn ktls_server_handshake(fd: RawFd, acceptor: &Acceptor) -> Result<(), KtlsProbe> {
    // This worker owns the furnished fd: EVERY return path must close it (the set_tls_handshake contract), or each
    // failed handshake leaks a process fd.
    struct FdCloser(RawFd);
    impl Drop for FdCloser {
        fn drop(&mut self) {
            // SAFETY: closing the furnished fd this guard owns.
            unsafe { libc::close(self.0) };
        }
    }
    let _fd_owner = FdCloser(fd);
    // The handshake wants a blocking socket; io_uring recv/send ignore O_NONBLOCK.
    // SAFETY: fcntl on a live fd.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK);
    }
    // SAFETY: `fd` stays open for the borrow - `_fd_owner` closes it only on return.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    acceptor.accept(borrowed).map(|_| ()).map_err(KtlsProbe::from)
}

/// Why a probe handshake did not engage kTLS, which is two answers and not one.
///
/// [`KtlsProbe::NotEngaged`] is this **host's** verdict (libssl built without `enable-ktls`, OpenSSL's TLS 1.3 RX gap,
/// no `tls` module), and the data-path tests skip on it. [`KtlsProbe::Broken`] is the probe's own failure, descriptor
/// exhaustion above all, which a soft `NOFILE` of 1024 reaches. Folded into one, an unarmed run would skip silently and
/// an armed one would blame OpenSSL for a failed `dup`.
///
/// `test/support/ktls.rs` gets this split from `truenas_ktls::Error::NotEngaged`. The client half has no such type,
/// since `SSL_connect` and the `SOL_TLS` readback are two questions asked of one `unsafe` block, so it is spelled out
/// here.
#[derive(Debug)]
enum KtlsProbe {
    /// This host cannot engage kTLS.
    NotEngaged(String),
    /// The probe itself failed; nothing about kTLS was measured.
    Broken(String),
}

impl From<truenas_ktls::Error> for KtlsProbe {
    fn from(e: truenas_ktls::Error) -> KtlsProbe {
        match e {
            truenas_ktls::Error::NotEngaged { .. } => KtlsProbe::NotEngaged(e.to_string()),
            other => KtlsProbe::Broken(other.to_string()),
        }
    }
}

impl std::fmt::Display for KtlsProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KtlsProbe::NotEngaged(m) | KtlsProbe::Broken(m) => f.write_str(m),
        }
    }
}

/// A kTLS-enabled OpenSSL client context: `SSL_OP_ENABLE_KTLS` + no cert verification (the server cert is self-signed).
fn ktls_client_ctx() -> SslContext {
    let mut b = SslContext::builder(SslMethod::tls()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    b.set_options(SslOptions::from_bits_retain(SSL_OP_ENABLE_KTLS));
    b.build()
}

/// The client's handshake worker: run the blocking client TLS handshake (`SSL_connect`) on the furnished fd over a
/// socket BIO (so OpenSSL installs kTLS on the socket), confirm kTLS engaged both directions, then close the furnished
/// fd. The mirror of `ktls_server_handshake`, `SSL_connect` for `SSL_accept` - exactly what a
/// `Client::set_tls_handshake` worker does.
fn ktls_client_handshake(fd: RawFd, ctx: &SslContext) -> Result<(), KtlsProbe> {
    struct FdCloser(RawFd);
    impl Drop for FdCloser {
        fn drop(&mut self) {
            // SAFETY: closing the furnished fd this guard owns.
            unsafe { libc::close(self.0) };
        }
    }
    let _fd_owner = FdCloser(fd);
    // SSL_connect wants a blocking socket; io_uring recv/send ignore O_NONBLOCK.
    // SAFETY: fcntl on a live fd.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK);
    }
    let mut ssl = Ssl::new(ctx).map_err(|e| KtlsProbe::Broken(e.to_string()))?;
    ssl.set_connect_state();
    // SAFETY: a BIO_NOCLOSE socket BIO over `fd`; SSL owns the BIO (freed on drop), and `fd` outlives `ssl` here.
    let rc = unsafe {
        let bio = openssl_sys::BIO_new_socket(fd, BIO_NOCLOSE);
        if bio.is_null() {
            return Err(KtlsProbe::Broken("BIO_new_socket".into()));
        }
        openssl_sys::SSL_set_bio(ssl.as_ptr(), bio, bio);
        openssl_sys::SSL_connect(ssl.as_ptr())
    };
    if rc != 1 {
        // The handshake completes even where engagement cannot - the fallback is userspace records - so a failure here
        // is the probe's, not this host's kTLS answer.
        return Err(KtlsProbe::Broken(format!("SSL_connect returned {rc}")));
    }
    confirm_ktls(fd).map_err(KtlsProbe::NotEngaged)?;
    drop(ssl); // BIO_NOCLOSE -> fd not closed; kTLS stays on the socket
    Ok(()) // _fd_owner closes the furnished fd
}

/// Confirm kTLS engaged on `fd` for both directions (the `SOL_TLS` TX/RX getsockopts succeed only once the ULP is
/// installed each way).
fn confirm_ktls(fd: RawFd) -> Result<(), String> {
    for (dir, label) in [(TLS_TX, "TX"), (TLS_RX, "RX")] {
        let mut buf = [0u8; 4];
        let mut len = buf.len() as libc::socklen_t;
        // SAFETY: getsockopt writes up to `len` bytes into `buf`.
        let r = unsafe { libc::getsockopt(fd, SOL_TLS, dir, buf.as_mut_ptr().cast(), &mut len) };
        if r != 0 {
            return Err(format!("kTLS not engaged for {label}"));
        }
    }
    Ok(())
}

/// kTLS installation is best-effort in libssl. A build without `enable-ktls`, the TLS 1.3 receive gap of OpenSSL before
/// 3.2, or a `tls` module that is not loaded all fall back to userspace records. The
/// handshake then completes but the acceptor's readback (server side) and `confirm_ktls` (client side) refuse, so the
/// data-path tests would fail rather than skip. Probe once with a loopback handshake, using the same acceptor, client
/// context and confirmation the tests use, so those tests can skip when this host's OpenSSL cannot engage kTLS.
fn ktls_engages() -> &'static Result<(), KtlsProbe> {
    static PROBE: std::sync::OnceLock<Result<(), KtlsProbe>> = std::sync::OnceLock::new();
    PROBE.get_or_init(|| {
        // The probe's own scaffolding panics at source rather than returning: a loopback socket it cannot get is not a
        // kTLS verdict, and `KtlsProbe` exists so nothing downstream has to guess which it was reading
        // (`test/support/ktls.rs` panics here too).
        let (cert, key) = self_signed();
        let acceptor = ktls_acceptor(&cert, &key);
        let listener = TcpListener::bind("127.0.0.1:0").expect("probe bind");
        let addr = listener.local_addr().expect("probe local_addr");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("probe accept");
            // The handshake helpers own (and close) the fd they are given;
            // hand each a dup and let the `TcpStream`s keep the sockets.
            // SAFETY: dup of a live fd.
            let fd = unsafe { libc::dup(stream.as_raw_fd()) };
            assert!(fd >= 0, "probe dup");
            ktls_server_handshake(fd, &acceptor)
        });
        let stream = TcpStream::connect(addr).expect("probe connect");
        // SAFETY: dup of a live fd (see above).
        let fd = unsafe { libc::dup(stream.as_raw_fd()) };
        assert!(fd >= 0, "probe dup");
        let client = ktls_client_handshake(fd, &ktls_client_ctx());
        if client.is_err() {
            drop(stream); // EOF unblocks a server still mid-handshake
            let _ = server.join();
            return client;
        }
        let served = server.join().expect("probe server thread");
        drop(stream); // keep the socket open until the server side confirmed
        served
    })
}

/// The OpenSSL-side skip for the kTLS data-path tests: `false` when this host engages kTLS end to end, `true` (with a
/// visible note) when it cannot - or a hard failure when `TRUENAS_ROS_REQUIRE_KTLS` says skipping is forbidden.
fn ktls_openssl_unsupported() -> bool {
    match ktls_engages() {
        Ok(()) => false,
        Err(KtlsProbe::NotEngaged(e)) => {
            assert!(
                std::env::var_os("TRUENAS_ROS_REQUIRE_KTLS").is_none(),
                "TRUENAS_ROS_REQUIRE_KTLS set but {} cannot engage kTLS: {e}",
                openssl::version::version(),
            );
            eprintln!(
                "skipping kTLS data-path test: {} cannot engage kTLS ({e})",
                openssl::version::version(),
            );
            true
        }
        // Not a verdict about this host's kTLS, so neither skipping nor blaming OpenSSL for it is honest.
        Err(KtlsProbe::Broken(e)) => {
            panic!("kTLS probe failed before it could measure engagement: {e}")
        }
    }
}

/// Bind a kTLS `net::server` echo server whose handshake worker drives `truenas_ktls`, run `client` on a spawned thread
/// against its resolved address, and propagate the client's result. The kTLS mirror of [`with_server`]; skips cleanly
/// when io_uring, the kernel TLS ULP, or OpenSSL-side kTLS is unavailable.
fn with_ktls_server<ClientBody>(client: ClientBody)
where
    ClientBody: FnOnce(SocketAddrV4) -> io::Result<()> + Send + 'static,
{
    if ktls_openssl_unsupported() {
        return;
    }
    let (cert, key) = self_signed();
    let acceptor = Arc::new(ktls_acceptor(&cert, &key));
    let addr = ServerAddr::Tcp("127.0.0.1:0".parse::<SocketAddrV4>().unwrap());
    let proto = length_prefixed(
        PrefixWidth::U32,
        Endian::Big,
        false,
        |_h: &[u8], body: &[u8], _p: &ClientAddr| Some(frame(body)),
    );
    let mut server = match Server::bind([Listen::tls(addr)], proto) {
        Ok(s) => s,
        Err(e) if should_skip(&e) || ktls_unsupported(&e) => return,
        Err(e) => panic!("bind: {e}"),
    };
    server.set_tls_handshake(move |fd, _inc, deferral| {
        let acceptor = Arc::clone(&acceptor);
        thread::spawn(move || match ktls_server_handshake(fd, &acceptor) {
            Ok(()) => deferral.ready(()),
            Err(_) => deferral.reject(),
        });
    });
    let ServerAddr::Tcp(v4) = server.local_addrs().remove(0) else {
        panic!("expected Tcp");
    };
    let stop = server.shutdown_handle();
    let handle = thread::spawn(move || {
        let _stop = ShutdownOnDrop(stop.clone()); // shuts down even on panic
        let r = client(v4);
        stop.shutdown();
        r
    });
    server.serve_forever().expect("serve_forever");
    handle.join().expect("client thread join").expect("client body");
}

/// Build a `Client` with a `set_tls_handshake` worker that runs `SSL_connect` (the mirror of the server's `SSL_accept`
/// worker), over the given framer.
fn ktls_client<U, F>(framer: F) -> io::Result<Client<U, F>>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    // A response clock against a server that stalls mid-reply. Generous - none of these tests stall.
    let cfg = ClientConfig {
        response_timeout: Some(Duration::from_secs(10)),
        ..ClientConfig::default()
    };
    ktls_client_with(cfg, framer)
}

/// [`ktls_client`] under the configuration given.
fn ktls_client_with<U, F>(cfg: ClientConfig, framer: F) -> io::Result<Client<U, F>>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    let ctx = Arc::new(ktls_client_ctx());
    let mut client = Client::new(cfg, framer).map_err(to_io)?;
    client.set_tls_handshake(move |fd, _c, deferral| {
        let ctx = Arc::clone(&ctx);
        thread::spawn(move || match ktls_client_handshake(fd, &ctx) {
            Ok(()) => deferral.ready(),
            Err(_) => deferral.reject(),
        });
    });
    Ok(client)
}

#[test]
fn ktls_echo_roundtrip() {
    // End-to-end: a kTLS listener, both sides' OpenSSL handshake workers (`SSL_accept` server-side, `SSL_connect` in
    // the client's worker), and a framed echo round-trip over the kernel-TLS transport (each side sees plaintext; the
    // kernel encrypts/decrypts).
    with_ktls_server(|v4| {
        let mut client = ktls_client(client_framer())?;
        // A blocking connect resolves only once the kTLS handshake completes.
        let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default().tls())?;
        for msg in [b"tls-hello".as_slice(), b"second", b"third-and-final"] {
            let body = client.request(conn, frame(msg))?;
            assert_eq!(&body[..], msg, "kTLS echo mismatch");
        }
        // A larger payload spanning multiple TLS records still frames.
        let big = vec![0x5au8; 40 * 1024];
        let body = client.request(conn, frame(&big))?;
        assert_eq!(&body[..], &big[..], "kTLS large echo mismatch");
        client.close_now(conn);
        Ok(())
    });
}

#[test]
fn ktls_rejected_handshake() {
    // The client's handshake worker calls `reject()` -> `Event::ConnectFailed`. A raw TCP peer suffices (the reject is
    // client-local): the TCP connect completes, the fd is furnished, and the worker rejects.
    let mut client = match Client::new(ClientConfig::default(), client_framer()) {
        Ok(c) => c,
        Err(e) if should_skip(&e) => return,
        Err(e) => panic!("client new: {e}"),
    };
    client.set_tls_handshake(|fd, _c, deferral| {
        thread::spawn(move || {
            // SAFETY: close the furnished fd we won't use, then reject.
            unsafe { libc::close(fd) };
            deferral.reject();
        });
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(v4) = listener.local_addr().unwrap() else {
        unreachable!("bound v4");
    };
    let server = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            thread::sleep(Duration::from_millis(500));
            drop(stream);
        }
        drop(listener);
    });

    let conn = match client.connect_start(ServerAddr::Tcp(v4), ConnectOpts::default().tls()) {
        Ok(c) => c,
        Err(e) if ktls_connect_unsupported(&e) => {
            // Unblock the helper's accept() so the join below returns.
            let _ = TcpStream::connect(v4);
            server.join().ok();
            return;
        }
        Err(e) => panic!("connect_start: {e}"),
    };
    match client.next_event().expect("next_event") {
        Some(Event::ConnectFailed { conn: c, err }) => {
            assert_eq!(c, conn, "ConnectFailed for the wrong connection");
            assert_eq!(err, Errno::ECONNABORTED, "a rejected handshake fails with ECONNABORTED");
        }
        other => panic!("expected ConnectFailed, got {other:?}"),
    }
    assert!(!client.is_open(conn), "a rejected connect is not open");
    server.join().ok();
}

/// The client-side twin of the server's key readback: a worker's `ready()` on a socket the kernel never keyed fails the
/// connect rather than installing a "kTLS" connection the kernel is passing through in the clear. A raw TCP peer
/// suffices: the TCP connect completes, the fd is furnished, and the worker claims success without a handshake.
#[test]
fn ktls_ready_without_kernel_keys_fails_the_connect() {
    let mut client = match Client::new(ClientConfig::default(), client_framer()) {
        Ok(c) => c,
        Err(e) if should_skip(&e) => return,
        Err(e) => panic!("client new: {e}"),
    };
    client.set_tls_handshake(|fd, _c, deferral| {
        thread::spawn(move || {
            // SAFETY: close the furnished fd we won't use; the readback rides the deferral's own dup, not a number that
            // may be reused.
            unsafe { libc::close(fd) };
            deferral.ready();
        });
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(v4) = listener.local_addr().unwrap() else {
        unreachable!("bound v4");
    };
    let server = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            thread::sleep(Duration::from_millis(500));
            drop(stream);
        }
        drop(listener);
    });

    let conn = match client.connect_start(ServerAddr::Tcp(v4), ConnectOpts::default().tls()) {
        Ok(c) => c,
        Err(e) if ktls_connect_unsupported(&e) => {
            // Unblock the helper's accept() so the join below returns.
            let _ = TcpStream::connect(v4);
            server.join().ok();
            return;
        }
        Err(e) => panic!("connect_start: {e}"),
    };
    match client.next_event().expect("next_event") {
        Some(Event::ConnectFailed { conn: c, err }) => {
            assert_eq!(c, conn, "ConnectFailed for the wrong connection");
            assert_eq!(err, Errno::ECONNABORTED, "an unkeyed ready() fails the connect");
        }
        other => panic!("a ready() with no kernel keys installed a connection: {other:?}"),
    }
    assert!(!client.is_open(conn), "an unkeyed connect is not open");
    server.join().ok();
}

#[test]
fn ktls_handshake_timeout() {
    // The worker never calls back (it holds the deferral): the client's `tls_handshake_timeout` fires ->
    // `ConnectFailed{ETIMEDOUT}`, and the parked slot is reclaimed (a later `next_event` finds no work left).
    let cfg = ClientConfig {
        tls_handshake_timeout: Some(Duration::from_millis(250)),
        ..ClientConfig::default()
    };
    let mut client = match Client::new(cfg, client_framer()) {
        Ok(c) => c,
        Err(e) if should_skip(&e) => return,
        Err(e) => panic!("client new: {e}"),
    };
    // Buffer the deferral (never resolving -> no reject-shed) and close the fd;
    // only the timeout can reclaim the parked slot. Released when keep_rx drops.
    let (keep_tx, keep_rx) = std::sync::mpsc::channel();
    client.set_tls_handshake(move |fd, _c, deferral| {
        // SAFETY: close the furnished fd this worker won't use.
        unsafe { libc::close(fd) };
        let _ = keep_tx.send(deferral);
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(v4) = listener.local_addr().unwrap() else {
        unreachable!("bound v4");
    };
    let server = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            thread::sleep(Duration::from_secs(2));
            drop(stream);
        }
        drop(listener);
    });

    let conn = match client.connect_start(ServerAddr::Tcp(v4), ConnectOpts::default().tls()) {
        Ok(c) => c,
        Err(e) if ktls_connect_unsupported(&e) => {
            // Unblock the helper's accept() so the join below returns.
            let _ = TcpStream::connect(v4);
            server.join().ok();
            return;
        }
        Err(e) => panic!("connect_start: {e}"),
    };
    let t0 = Instant::now();
    match client.next_event().expect("next_event") {
        Some(Event::ConnectFailed { conn: c, err }) => {
            assert_eq!(c, conn);
            assert_eq!(err, Errno::ETIMEDOUT, "a stalled handshake times out with ETIMEDOUT");
        }
        other => panic!("expected ConnectFailed(ETIMEDOUT), got {other:?}"),
    }
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "handshake timeout fired late: {:?}",
        t0.elapsed()
    );
    assert!(!client.is_open(conn), "the parked slot was reclaimed");
    // With the parked handshake shed and no connections, the next event is `None` - the leftover armed wake never
    // wedges it.
    assert!(
        client.next_event().expect("drain").is_none(),
        "no work left after the timeout shed"
    );
    drop(keep_rx); // release the held (now stale) deferral
    server.join().ok();
}

/// One frame of a 4-byte big-endian length prefix and its body, read from a blocking socket.
#[cfg(feature = "net-client-starttls")]
fn read_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let mut body = vec![0; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// A plaintext server for TLS started on an open connection. It answers the framed request `starttls` with `ok` and
/// `extra` straight behind it, then, given an acceptor, runs the server's TLS handshake on the same socket, sends the
/// frame `greeting`, and echoes frames over kernel TLS until EOF. Without one it waits for EOF.
#[cfg(feature = "net-client-starttls")]
fn starttls_server(listener: TcpListener, acceptor: Option<Arc<Acceptor>>, extra: Vec<u8>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        use std::io::Write;
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let Ok(request) = read_frame(&mut stream) else {
            return;
        };
        assert_eq!(request, b"starttls");
        let mut reply = frame(b"ok");
        reply.extend_from_slice(&extra);
        stream.write_all(&reply).unwrap();
        let Some(acceptor) = acceptor else {
            let _ = read_frame(&mut stream);
            return;
        };
        // SAFETY: a dup of a live socket, which the handshake closes.
        let fd = unsafe { libc::dup(stream.as_raw_fd()) };
        assert!(fd >= 0, "dup");
        if ktls_server_handshake(fd, &acceptor).is_err() {
            return;
        }
        stream.write_all(&frame(b"greeting")).unwrap();
        while let Ok(body) = read_frame(&mut stream) {
            stream.write_all(&frame(&body)).unwrap();
        }
    })
}

/// A client whose handshake hook runs `SSL_connect`, or `reject()`s when `accept` is false, with the count of the
/// hook's calls, or `None` where io_uring is unavailable.
#[cfg(feature = "net-client-starttls")]
fn starttls_client<F>(cfg: ClientConfig, framer: F, accept: bool) -> Option<(Client<(), F>, Arc<AtomicUsize>)>
where
    F: FnMut(&[u8], &mut ()) -> Framing,
{
    let mut client = match Client::new(cfg, framer) {
        Ok(c) => c,
        Err(e) if should_skip(&e) => return None,
        Err(e) => panic!("client new: {e}"),
    };
    let ctx = Arc::new(ktls_client_ctx());
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    client.set_tls_handshake(move |fd, _c, deferral| {
        counted.fetch_add(1, Ordering::SeqCst);
        let ctx = Arc::clone(&ctx);
        thread::spawn(move || {
            if !accept {
                // SAFETY: close the furnished fd this hook will not use.
                unsafe { libc::close(fd) };
                deferral.reject();
                return;
            }
            match ktls_client_handshake(fd, &ctx) {
                Ok(()) => deferral.ready(),
                Err(_) => deferral.reject(),
            }
        });
    });
    Some((client, calls))
}

/// A loopback listener and its address.
fn loopback() -> (TcpListener, SocketAddrV4) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(v4) = listener.local_addr().unwrap() else {
        unreachable!("bound v4");
    };
    (listener, v4)
}

/// TLS starts on an open connection with a plaintext exchange that asks for it and a handshake on the same socket, and
/// messages then go over kernel TLS, which the server reads only if they come under TLS. Sends wait while the handshake
/// runs, and the server's first message under TLS arrives before the client sends one. This catches a start that sends
/// plaintext into the TLS stream, loses the connection, or reads only once it is sent to.
#[cfg(feature = "net-client-starttls")]
#[test]
fn ktls_start_tls_on_an_open_connection() {
    if ktls_openssl_unsupported() {
        return;
    }
    let cfg = ClientConfig {
        expect_server_push: true,
        ..ClientConfig::default()
    };
    let Some((mut client, _)) = starttls_client(cfg, client_framer(), true) else {
        return;
    };
    let (cert, key) = self_signed();
    let (listener, v4) = loopback();
    let server = starttls_server(listener, Some(Arc::new(ktls_acceptor(&cert, &key))), Vec::new());
    let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    assert_eq!(&client.request(conn, frame(b"starttls")).unwrap()[..], b"ok");
    match client.start_tls(conn) {
        Err(e) if ktls_connect_unsupported(&e) => {
            client.close_now(conn);
            drop(client);
            server.join().ok();
            return;
        }
        started => started.unwrap(),
    }
    let early = client.send(conn, frame(b"early")).unwrap_err();
    assert_eq!(early.kind(), io::ErrorKind::WouldBlock);
    match client.next_event().unwrap() {
        Some(Event::TlsStarted { conn: c }) => assert_eq!(c, conn),
        other => panic!("expected TlsStarted, got {other:?}"),
    }
    // The server speaks first under TLS, so its greeting arrives only if the connection reads before it sends.
    match client.next_event_timeout(Duration::from_secs(5)).unwrap() {
        Some(Event::Reply { conn: c, id, body, .. }) => {
            assert_eq!(c, conn);
            assert_eq!(id, RequestId::UNSOLICITED);
            assert_eq!(&body[..], b"greeting");
        }
        other => panic!("expected the greeting, got {other:?}"),
    }
    for msg in [b"under tls".as_slice(), &vec![0x5a; 40 * 1024]] {
        assert_eq!(&client.request(conn, frame(msg)).unwrap()[..], msg);
    }
    client.close_now(conn);
    // Dropping the client drains its ring, so the close reaches the socket and the server sees EOF.
    drop(client);
    server.join().unwrap();
}

/// Asserts that a start was refused for the state of its connection. Where the kernel cannot install kernel TLS
/// `start_tls` refuses with `Unsupported` before it looks at that state. That refusal is taken as a skip.
#[cfg(feature = "net-client-starttls")]
#[track_caller]
fn refused_for_its_state(started: io::Result<()>) {
    match started {
        Err(e) if ktls_connect_unsupported(&e) => {}
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}"),
        Ok(()) => panic!("TLS started"),
    }
}

/// A start is refused before anything moves with a reply owed to a request that has gone out, with bytes still to send
/// and no reply owed, from a client with no handshake handler, and on a stale handle. This catches a start that strands
/// an awaited reply, sends plaintext behind the handshake, or runs with no worker.
#[cfg(feature = "net-client-starttls")]
#[test]
fn ktls_start_tls_refusals() {
    let Some((mut client, _)) = starttls_client(ClientConfig::default(), client_framer(), true) else {
        return;
    };
    let (listener, v4) = loopback();
    // The first connection's reply waits a second, and the second connection is the bare client's.
    let server = thread::spawn(move || {
        use std::io::Write;
        for delay in [Duration::from_secs(1), Duration::ZERO] {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            if !delay.is_zero() {
                let Ok(body) = read_frame(&mut stream) else {
                    return;
                };
                thread::sleep(delay);
                let _ = stream.write_all(&frame(&body));
            }
            while read_frame(&mut stream).is_ok() {}
        }
    });
    let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    let id = client.send(conn, frame(b"owed")).unwrap();
    // Long enough for the request to go out, and short of the reply.
    assert!(client.next_event_timeout(Duration::from_millis(300)).unwrap().is_none());
    refused_for_its_state(client.start_tls(conn));
    assert_eq!(next_reply(&mut client, conn).unwrap(), (id, b"owed".to_vec()));
    client.send_oneway(conn, frame(b"oneway")).unwrap();
    refused_for_its_state(client.start_tls(conn));
    client.close_now(conn);
    while let Some(Event::Reply { .. }) = client.next_event().unwrap() {}
    assert_eq!(client.start_tls(conn).unwrap_err().kind(), io::ErrorKind::NotConnected);

    let mut bare = Client::new(ClientConfig::default(), client_framer()).unwrap();
    let conn = bare.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    assert_eq!(bare.start_tls(conn).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    bare.close_now(conn);
    drop(bare);
    drop(client);
    server.join().unwrap();
}

/// A worker that rejects the handshake closes the connection with `TlsHandshake`. This catches a refused start left
/// serving in the clear.
#[cfg(feature = "net-client-starttls")]
#[test]
fn ktls_start_tls_rejected() {
    let Some((mut client, _)) = starttls_client(ClientConfig::default(), client_framer(), false) else {
        return;
    };
    let (listener, v4) = loopback();
    let server = starttls_server(listener, None, Vec::new());
    let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    assert_eq!(&client.request(conn, frame(b"starttls")).unwrap()[..], b"ok");
    match client.start_tls(conn) {
        Err(e) if ktls_connect_unsupported(&e) => {
            client.close_now(conn);
            drop(client);
            server.join().ok();
            return;
        }
        started => started.unwrap(),
    }
    match client.next_event().unwrap() {
        Some(Event::Closed { conn: c, reason }) => {
            assert_eq!(c, conn);
            assert_eq!(reason, CloseReason::TlsHandshake);
        }
        other => panic!("expected Closed, got {other:?}"),
    }
    server.join().unwrap();
}

/// Bytes the server sends behind its agreement are never read as if they came under TLS. Here they are a frame's
/// header, buffered by the time TLS is asked for, so the start is refused and the connection stays as it was. This
/// catches a start that leaves plaintext in the buffer ahead of the TLS stream.
#[cfg(feature = "net-client-starttls")]
#[test]
fn ktls_start_tls_after_a_frame_begun() {
    let Some((mut client, calls)) = starttls_client(ClientConfig::default(), client_framer(), false) else {
        return;
    };
    let (listener, v4) = loopback();
    let server = starttls_server(listener, None, vec![0, 0, 0, 10]);
    let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    assert_eq!(&client.request(conn, frame(b"starttls")).unwrap()[..], b"ok");
    // Long enough for the header to be read, which completes no frame and so raises no event.
    assert!(client.next_event_timeout(Duration::from_millis(200)).unwrap().is_none());
    match client.start_tls(conn) {
        Err(e) if ktls_connect_unsupported(&e) => {}
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}"),
        Ok(()) => panic!("TLS started with plaintext buffered"),
    }
    assert!(client.is_open(conn));
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a handshake ran");
    client.close_now(conn);
    drop(client);
    server.join().ok();
}

/// Bytes the server sends behind its agreement, taken by the read in flight when TLS is asked for. They are too few
/// for a header, so nothing counts them until the read is stopped, and the connection then closes with `TlsHandshake`
/// and no handshake runs. This catches a start that goes on past bytes it took off the socket.
#[cfg(feature = "net-client-starttls")]
#[test]
fn ktls_start_tls_after_bytes_in_the_read() {
    let Some((mut client, calls)) = starttls_client(ClientConfig::default(), client_framer(), false) else {
        return;
    };
    let (listener, v4) = loopback();
    let server = starttls_server(listener, None, vec![0, 0]);
    let conn = client.connect(ServerAddr::Tcp(v4), ConnectOpts::default()).unwrap();
    assert_eq!(&client.request(conn, frame(b"starttls")).unwrap()[..], b"ok");
    // Long enough for the read in flight to take the two bytes, which completes nothing and so raises no event.
    assert!(client.next_event_timeout(Duration::from_millis(200)).unwrap().is_none());
    match client.start_tls(conn) {
        Err(e) if ktls_connect_unsupported(&e) => {
            client.close_now(conn);
            drop(client);
            server.join().ok();
            return;
        }
        started => started.unwrap(),
    }
    match client.next_event().unwrap() {
        Some(Event::Closed { conn: c, reason }) => {
            assert_eq!(c, conn);
            assert_eq!(reason, CloseReason::TlsHandshake);
        }
        other => panic!("expected Closed, got {other:?}"),
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a handshake ran");
    drop(client);
    server.join().ok();
}

/// A server of userspace OpenSSL, as most TLS servers are, which sends TLS 1.3 session tickets after the handshake by
/// default. It echoes frames until EOF.
fn ticketing_server(listener: TcpListener, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        use openssl::pkey::PKey;
        use openssl::ssl::SslAcceptor;
        use openssl::x509::X509;
        use std::io::{Read, Write};
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder.set_certificate(&X509::from_pem(&cert_pem).unwrap()).unwrap();
        builder
            .set_private_key(&PKey::private_key_from_pem(&key_pem).unwrap())
            .unwrap();
        let acceptor = builder.build();
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(stream) else {
            return;
        };
        loop {
            let mut len = [0u8; 4];
            if tls.read_exact(&mut len).is_err() {
                return;
            }
            let mut body = vec![0; u32::from_be_bytes(len) as usize];
            if tls.read_exact(&mut body).is_err() {
                return;
            }
            if tls.write_all(&frame(&body)).is_err() {
                return;
            }
        }
    })
}

/// A client under kernel TLS takes a TLS 1.3 server's session tickets, which arrive as handshake records after the
/// handshake, and carries on. This catches a connection that closes on the tickets an ordinary server sends.
#[test]
fn ktls_session_tickets_are_skipped() {
    if ktls_openssl_unsupported() {
        return;
    }
    let mut client = match ktls_client(client_framer()) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::Other && e.to_string().contains("io_uring") => return,
        Err(e) => panic!("client: {e}"),
    };
    let (cert, key) = self_signed();
    let (listener, v4) = loopback();
    let server = ticketing_server(listener, cert, key);
    let conn = match client.connect(ServerAddr::Tcp(v4), ConnectOpts::default().tls()) {
        Ok(c) => c,
        Err(e) if ktls_connect_unsupported(&e) => {
            drop(client);
            server.join().ok();
            return;
        }
        Err(e) => panic!("connect: {e}"),
    };
    for msg in [b"after the tickets".as_slice(), &vec![0x5a; 40 * 1024]] {
        assert_eq!(&client.request(conn, frame(msg)).unwrap()[..], msg);
    }
    client.close_now(conn);
    drop(client);
    server.join().unwrap();
}

/// Session tickets leave a parked connection parked, so it closes when its idle clock runs out. This catches tickets
/// that turn the parked read into an active one, which only the response clock bounds, and that is unset here.
#[test]
fn ktls_session_tickets_leave_the_connection_idle() {
    if ktls_openssl_unsupported() {
        return;
    }
    let cfg = ClientConfig {
        idle_timeout: Some(Duration::from_millis(250)),
        ..ClientConfig::default()
    };
    let mut client = match ktls_client_with(cfg, client_framer()) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::Other && e.to_string().contains("io_uring") => return,
        Err(e) => panic!("client: {e}"),
    };
    let (cert, key) = self_signed();
    let (listener, v4) = loopback();
    let server = ticketing_server(listener, cert, key);
    let conn = match client.connect(ServerAddr::Tcp(v4), ConnectOpts::default().tls()) {
        Ok(c) => c,
        Err(e) if ktls_connect_unsupported(&e) => {
            drop(client);
            server.join().ok();
            return;
        }
        Err(e) => panic!("connect: {e}"),
    };
    match client.next_event_timeout(Duration::from_secs(5)).unwrap() {
        Some(Event::Closed { conn: c, reason }) => {
            assert_eq!(c, conn);
            assert_eq!(reason, CloseReason::IdleTimeout);
        }
        other => panic!("expected Closed(IdleTimeout), got {other:?}"),
    }
    drop(client);
    server.join().unwrap();
}
