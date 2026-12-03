use super::*;

/// A body of at most 64 KiB that fits one read leaves with its head in one send. A larger body or a body of two reads
/// sends its head alone first.
#[test]
fn a_small_file_reply_leaves_in_one_send() {
    use std::sync::mpsc;
    use truenas_ros::sync_fs::{OFlag, OpenHow};
    use truenas_ros::uring_fs::{Anchor, FsConfig, UringFs};

    const CHUNK: usize = 4096;
    const LARGE: usize = 128 * 1024;
    const REQUESTS: u64 = 16;
    const HEAD: &[u8] = b"head";

    let dir = truenas_ros::tempdir().unwrap();
    std::fs::write(dir.path().join("obj"), vec![0x43u8; LARGE]).expect("fixture");
    // Open the file once through a standalone fs host and clone it for each request.
    let mut afs = match UringFs::new(FsConfig::default()) {
        Ok(f) => f,
        Err(e) if should_skip(&e) => return,
        Err(e) => panic!("UringFs::new: {e}"),
    };
    let who = afs.register_self().expect("register_self");
    let handle = afs.handle();
    let stop_fs = afs.shutdown_handle();
    let anchor = Anchor::open(dir.path()).expect("anchor");
    let (ftx, frx) = mpsc::channel();
    thread::scope(|sc| {
        sc.spawn(move || {
            let r = handle.open(who, &anchor, c"obj", OpenHow::new().flags(OFlag::O_RDONLY));
            let _ = ftx.send(r);
            stop_fs.shutdown();
        });
        afs.run().expect("fs host run");
    });
    let file = frx.recv().expect("open outcome").expect("open");

    for (chunk, size, sends_per_reply) in [(CHUNK, CHUNK, 1), (CHUNK, 2 * CHUNK, 3), (LARGE, LARGE, 2)] {
        let cfg = ServerConfig {
            pool_size: 4,
            fs_ops: 4,
            fs_body_chunk: chunk,
            ..ServerConfig::default()
        };
        let file = file.clone();
        let proto = Protocol {
            accept: |_: Incoming<'_>| Some(()),
            header: length_prefix_header::<()>(PrefixWidth::U32, Endian::Big, false),
            body: move |_req: Request<'_, ()>| Response::ReplyFile {
                head: HEAD.to_vec(),
                file: file.clone(),
                offset: 0,
                len: size as u64,
                close: false,
            },
        };
        let addr = ServerAddr::Tcp("127.0.0.1:0".parse::<SocketAddrV4>().unwrap());
        let mut server = match Server::with_config([addr], cfg, proto) {
            Ok(s) => s,
            Err(e) if should_skip(&e) => return,
            Err(e) => panic!("bind: {e}"),
        };
        let ServerAddr::Tcp(v4) = server.local_addrs().remove(0) else {
            panic!("expected Tcp");
        };
        let stats = server.stats_handle();
        let stop = server.shutdown_handle();
        let client = thread::spawn(move || {
            let _stop = ShutdownOnDrop(stop);
            let mut s = TcpStream::connect(v4).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut got = vec![0u8; HEAD.len() + size];
            // Send one request at a time so that nothing else is queued beside a reply.
            for _ in 0..REQUESTS {
                s.write_all(&1u32.to_be_bytes()).expect("len");
                s.write_all(b"g").expect("req");
                s.read_exact(&mut got).expect("reply");
                assert_eq!(&got[..HEAD.len()], HEAD, "the head comes first");
                assert!(got[HEAD.len()..].iter().all(|&b| b == 0x43), "the body is intact");
            }
        });
        server.serve_forever().expect("serve_forever");
        client.join().expect("client thread");
        let sends = stats.snapshot().send_ops;
        assert_eq!(
            sends,
            REQUESTS * sends_per_reply,
            "{size}-byte bodies: {sends} sends for {REQUESTS} replies"
        );
    }
}
