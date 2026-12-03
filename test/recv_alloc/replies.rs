use super::*;

// ---- the reply side, replies built in storage claimed from the pool -------

/// How a reply built in storage claimed from the pool is sent.
#[derive(Clone, Copy, Debug)]
enum Sent {
    /// Inline, as one `SendBuf::recycled` segment of a vectored reply.
    Marked,
    /// Inline, as one `SendBuf::recycled` buffer, with no segment list.
    Single,
    /// Through a `Deferred`, with `reply_recycled`.
    MarkedDeferred,
    /// Inline, as a plain owned reply, which is freed once sent.
    Plain,
    /// Inline as an empty `SendBuf::recycled` buffer.
    SingleEmpty,
    /// Inline as a vectored reply of an empty `SendBuf::recycled` buffer and a plain segment that holds the bytes. Each
    /// request makes one claim. The large counter sees each claim that the pool cannot serve.
    MarkedWithEmpty,
    /// An empty reply through a `Deferred`.
    MarkedDeferredEmpty,
}

/// Answer `warmup` and then `measured` requests on one connection. Each reply is built in storage claimed from the
/// ring's body pool and sent as `sent` says. Return how many allocations the measured replies cost, as `(large, all)`.
fn reply_cost(warmup: usize, measured: usize, sent: Sent) -> Option<(usize, usize)> {
    use std::cell::RefCell;
    use std::rc::Rc;
    use truenas_ros::net::server::{
        BodyRecycler, Endian, PrefixWidth, Protocol, Request, Response, SendBuf, length_prefix_header,
    };

    // Past `MED`, so each claim the pool cannot serve is counted.
    const ROOM: usize = 4 * 1024;
    const ANSWER: &[u8] = b"answered";

    // Filled after the server exists. The handler runs on this same thread, so the cell is never read before
    // serve_forever fills it.
    let seam: Rc<RefCell<Option<BodyRecycler>>> = Rc::new(RefCell::new(None));
    let handler_seam = Rc::clone(&seam);
    let proto = Protocol {
        accept: |_: Incoming<'_>| Some(()),
        header: length_prefix_header::<()>(PrefixWidth::U32, Endian::Big, false),
        body: move |req: Request<'_, ()>| {
            let mut reply = handler_seam
                .borrow()
                .as_ref()
                .expect("filled before serving")
                .claim(ROOM);
            reply.extend_from_slice(&(ANSWER.len() as u32).to_be_bytes());
            reply.extend_from_slice(ANSWER);
            match sent {
                Sent::Marked => Response::ReplyVectored {
                    segments: vec![SendBuf::recycled(reply)],
                    close: false,
                },
                Sent::Single => Response::ReplyBuf(SendBuf::recycled(reply)),
                Sent::MarkedDeferred => {
                    let (deferred, permit) = req.responder.defer();
                    deferred.reply_recycled(reply);
                    Response::Defer(permit)
                }
                Sent::Plain => Response::Reply(reply),
                Sent::SingleEmpty => {
                    reply.clear();
                    Response::ReplyBuf(SendBuf::recycled(reply))
                }
                Sent::MarkedWithEmpty => {
                    reply.clear();
                    let mut bytes = Vec::new();
                    bytes.extend_from_slice(&(ANSWER.len() as u32).to_be_bytes());
                    bytes.extend_from_slice(ANSWER);
                    Response::ReplyVectored {
                        segments: vec![SendBuf::recycled(reply), bytes.into()],
                        close: false,
                    }
                }
                Sent::MarkedDeferredEmpty => {
                    reply.clear();
                    let (deferred, permit) = req.responder.defer();
                    deferred.reply_recycled(reply);
                    Response::Defer(permit)
                }
            }
        },
    };

    let cfg = ServerConfig {
        pool_size: 8,
        ..ServerConfig::default()
    };
    let addr = ServerAddr::Tcp("127.0.0.1:0".parse::<SocketAddrV4>().unwrap());
    let mut server = match Server::with_config([addr], cfg, proto) {
        Ok(s) => s,
        Err(e) if should_skip(&e) => return None,
        Err(e) => panic!("bind: {e}"),
    };
    *seam.borrow_mut() = server.body_recycler();
    assert!(seam.borrow().is_some(), "a server always carries a body pool");
    let ServerAddr::Tcp(v4) = server.local_addrs().remove(0) else {
        panic!("expected Tcp");
    };
    let stop = server.shutdown_handle();

    let client = thread::spawn(move || {
        let _stop = ShutdownOnDrop(stop.clone());
        let mut s = TcpStream::connect(v4).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut got = [0u8; 4 + ANSWER.len()];
        let answers = !matches!(sent, Sent::SingleEmpty | Sent::MarkedDeferredEmpty);
        let mut ask = |s: &mut TcpStream| {
            s.write_all(&[0, 0, 0, 1, b'q']).expect("request");
            if answers {
                s.read_exact(&mut got).expect("reply");
                assert_eq!(&got[4..], ANSWER, "intact");
            }
        };
        for _ in 0..warmup {
            ask(&mut s);
        }
        let before = (MED_ALLOCS.load(Ordering::Relaxed), ALL_ALLOCS.load(Ordering::Relaxed));
        for _ in 0..measured {
            ask(&mut s);
        }
        if !answers {
            // Wait for the close. The server handles every request before it reads the FIN.
            s.shutdown(std::net::Shutdown::Write).expect("half-close");
            let mut sink = Vec::new();
            s.read_to_end(&mut sink).expect("drain to EOF");
        }
        let cost = (
            MED_ALLOCS.load(Ordering::Relaxed) - before.0,
            ALL_ALLOCS.load(Ordering::Relaxed) - before.1,
        );
        drop(s);
        stop.shutdown();
        cost
    });

    server.serve_forever().expect("serve_forever");
    Some(client.join().expect("client thread"))
}

/// A reply built in storage claimed from the ring's body pool, and marked as the pool's, must not cost an allocation
/// per reply, whether it is given inline or through a `Deferred`.
///
/// Its storage goes home once sent, and the next claim reuses it. The same replies sent plain are freed once sent, so
/// every claim allocates again. That shows the count sees a reply's storage, and that storage no one marked never
/// reaches the pool.
#[test]
fn a_reply_claimed_from_the_pool_does_not_allocate_per_reply() {
    let _turn = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    for sent in [Sent::Marked, Sent::Single, Sent::MarkedDeferred] {
        let Some((few, _)) = reply_cost(8, 4, sent) else {
            return; // io_uring unavailable
        };
        let Some((many, _)) = reply_cost(8, 64, sent) else {
            return;
        };
        // Sixty more replies, so one allocation a reply puts about sixty between the runs.
        assert!(
            many <= few + 4,
            "reply cost scales with the replies: 4 cost {few} large \
             allocations, 64 cost {many}. A sent reply's storage is not \
             reaching the pool, or the claim is not served from it."
        );
    }
    let Some((plain, _)) = reply_cost(8, 64, Sent::Plain) else {
        return;
    };
    assert!(
        plain >= 60,
        "64 plain replies cost {plain} large allocations. Storage no one \
         marked reached the pool, or the count no longer sees a reply."
    );
}

/// A reply given as one buffer claimed from the pool costs no allocation of any size once the pool is warm. Its storage
/// goes back to the pool once sent, and nothing between the handler and the wire allocates in its place.
///
/// The same reply as a segment of a vectored reply is the control. Its segment list costs one small allocation per
/// reply, which shows that the count sees allocations of that size.
#[test]
fn a_single_buffer_reply_from_the_pool_allocates_nothing() {
    let _turn = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_, few)) = reply_cost(8, 4, Sent::Single) else {
        return; // io_uring unavailable
    };
    let Some((_, many)) = reply_cost(8, 64, Sent::Single) else {
        return;
    };
    assert!(
        many <= few + 4,
        "a single-buffer reply allocates: 4 replies cost {few} allocations, 64 cost {many}"
    );
    let Some((_, vectored)) = reply_cost(8, 64, Sent::Marked) else {
        return;
    };
    assert!(
        vectored >= 60,
        "64 vectored replies cost {vectored} allocations, so the count no longer sees a segment list"
    );
}

/// A claimed buffer that comes back empty still goes home whether it is given inline or through a `Deferred`. No `Home`
/// can return such a buffer because it never becomes a queue entry. A lost buffer costs each such request a new
/// allocation.
///
/// The window of an empty reply closes on the connection's half-close and so includes the teardown. The large counter
/// does not see the teardown. A lost claim shows there as one large allocation for each request.
#[test]
fn an_empty_reply_from_the_pool_gives_its_storage_back() {
    let _turn = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    const FEW: usize = 4;
    const MANY: usize = 64;
    for sent in [Sent::SingleEmpty, Sent::MarkedDeferredEmpty] {
        let Some((few, _)) = reply_cost(8, FEW, sent) else {
            return; // io_uring unavailable
        };
        let Some((many, _)) = reply_cost(8, MANY, sent) else {
            return;
        };
        assert!(
            many <= few + 4,
            "an empty {sent:?} reply costs a claim a request: {FEW} cost {few} large allocations, {MANY} cost {many}"
        );
    }
    // This control fails if the window measured nothing.
    let Some((plain, _)) = reply_cost(8, MANY, Sent::Plain) else {
        return;
    };
    assert!(
        plain >= 60,
        "{MANY} unmarked replies cost {plain} large allocations, so the rows above may have measured an empty window"
    );
}

/// `enqueue_reply_segments` drops an empty segment. No queue entry can therefore return its storage.
///
/// The reply's bytes ride a plain segment. Each request makes one claim. The large counter reads the claims that the
/// pool could not serve. The control is the same measurement with the storage unmarked.
#[test]
fn an_empty_segment_of_a_vectored_reply_gives_its_storage_back() {
    let _turn = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    const FEW: usize = 4;
    const MANY: usize = 64;
    let Some((few, _)) = reply_cost(8, FEW, Sent::MarkedWithEmpty) else {
        return; // io_uring unavailable
    };
    let Some((many, _)) = reply_cost(8, MANY, Sent::MarkedWithEmpty) else {
        return;
    };
    assert!(
        many <= few + 4,
        "an empty segment costs a claim a request: {FEW} cost {few} large allocations, {MANY} cost {many}"
    );
    let Some((plain, _)) = reply_cost(8, MANY, Sent::Plain) else {
        return;
    };
    assert!(
        plain >= 60,
        "{MANY} unmarked replies cost {plain} large allocations, so the rows above may have measured nothing"
    );
}

// ---- storage that reaches no request goes home ----------------------------

/// `rounds` connections, one after another, each claiming a reply's storage from the ring's body pool, closing itself
/// through a push handle and only then replying, so the reply marked recycled reaches no request. The count of large
/// allocations is the return value.
fn spilled_cost(rounds: usize) -> Option<usize> {
    use std::cell::RefCell;
    use std::rc::Rc;
    use truenas_ros::net::server::{
        BodyRecycler, Endian, PrefixWidth, Protocol, Request, Response, length_prefix_header,
    };

    // Past `BIG`, so a claim the pool cannot serve is counted and the little a connection costs is not.
    const ROOM: usize = 256 * 1024;

    // Filled after the server exists. The handler runs on this same thread, so the cell is never read before
    // serve_forever fills it.
    let seam: Rc<RefCell<Option<BodyRecycler>>> = Rc::new(RefCell::new(None));
    let handler_seam = Rc::clone(&seam);
    let proto = Protocol {
        accept: |_: Incoming<'_>| Some(()),
        header: length_prefix_header::<()>(PrefixWidth::U32, Endian::Big, false),
        body: move |req: Request<'_, ()>| {
            let mut reply = handler_seam
                .borrow()
                .as_ref()
                .expect("filled before serving")
                .claim(ROOM);
            reply.extend_from_slice(b"late");
            req.responder.push_handle().close();
            let (deferred, permit) = req.responder.defer();
            deferred.reply_recycled(reply);
            Response::Defer(permit)
        },
    };

    let cfg = ServerConfig {
        pool_size: 8,
        ..ServerConfig::default()
    };
    let addr = ServerAddr::Tcp("127.0.0.1:0".parse::<SocketAddrV4>().unwrap());
    let mut server = match Server::with_config([addr], cfg, proto) {
        Ok(s) => s,
        Err(e) if should_skip(&e) => return None,
        Err(e) => panic!("bind: {e}"),
    };
    *seam.borrow_mut() = server.body_recycler();
    assert!(seam.borrow().is_some(), "a server always carries a body pool");
    let ServerAddr::Tcp(v4) = server.local_addrs().remove(0) else {
        panic!("expected Tcp");
    };
    let stop = server.shutdown_handle();

    let client = thread::spawn(move || {
        let _stop = ShutdownOnDrop(stop.clone());
        let before = BIG_ALLOCS.load(Ordering::Relaxed);
        for _ in 0..rounds {
            let mut s = TcpStream::connect(v4).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            s.write_all(&[0, 0, 0, 1, b'q']).expect("request");
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).expect("the server closes");
            assert!(rest.is_empty(), "the reply reached no connection");
        }
        let cost = BIG_ALLOCS.load(Ordering::Relaxed) - before;
        stop.shutdown();
        cost
    });

    server.serve_forever().expect("serve_forever");
    Some(client.join().expect("client thread"))
}

/// A reply marked recycled whose connection closed before it arrived goes home as the server drops it, so the next
/// connection's claim reuses its storage. Freed instead, every round claims fresh storage.
#[test]
fn a_recycled_reply_that_reaches_no_request_goes_home() {
    let _turn = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
    let Some(few) = spilled_cost(2) else {
        return; // io_uring unavailable
    };
    let Some(many) = spilled_cost(10) else {
        return;
    };
    assert!(
        many <= few + 3,
        "the cost scales with the rounds: 2 cost {few} large allocations, \
         10 cost {many}. A reply that reached no request was freed rather \
         than sent home."
    );
}
