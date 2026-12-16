use super::*;
#[cfg(feature = "net-server")]
use crate::net::ClientAddr;
#[cfg(feature = "net-server")]
use crate::net::core::bodypool::HeldBack;
#[cfg(feature = "net-server")]
use crate::net::core::config::CoreConfig;
#[cfg(feature = "net-server")]
use crate::net::core::conn::Connection;
#[cfg(feature = "net-server")]
use crate::net::core::reactor::KernelPads;
#[cfg(feature = "net-server")]
use crate::uring::sys::KernelTimespec;
#[cfg(feature = "net-server")]
use std::time::Duration;

/// A reactor over a small real ring, with one connection installed at slot 0 generation 0. `None` where io_uring is
/// unavailable.
///
/// Nothing is ever submitted: the SQEs the timer arms stage into a ring far larger than the handful used, and the
/// completions below are synthesized - which is the only way to fix the interleaving the property is about.
#[cfg(feature = "net-server")]
fn reactor_with_one_conn(max_receipt_time: Option<Duration>, request_timeout: Option<Duration>) -> Option<Reactor<()>> {
    reactor_with_force_async(max_receipt_time, request_timeout, ForceAsync::empty())
}

/// [`reactor_with_one_conn`] with the `IOSQE_ASYNC` classes named.
#[cfg(feature = "net-server")]
fn reactor_with_force_async(
    max_receipt_time: Option<Duration>,
    request_timeout: Option<Duration>,
    force_async: ForceAsync,
) -> Option<Reactor<()>> {
    let tcp = ClientAddr::Inet("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap());
    reactor_with_peer(max_receipt_time, request_timeout, force_async, tcp, 1)
}

/// [`reactor_with_force_async`] with the connection's peer and gather width named.
#[cfg(feature = "net-server")]
fn reactor_with_peer(
    max_receipt_time: Option<Duration>,
    request_timeout: Option<Duration>,
    force_async: ForceAsync,
    peer: ClientAddr,
    max_send_coalesce: usize,
) -> Option<Reactor<()>> {
    reactor_with_cfg(
        |cfg| {
            cfg.max_receipt_time = max_receipt_time;
            cfg.request_timeout = request_timeout;
            cfg.force_async = force_async;
        },
        peer,
        max_send_coalesce,
    )
}

/// The reactor of [`reactor_with_one_conn`], with its configuration edited by `edit`.
#[cfg(feature = "net-server")]
fn reactor_with_cfg(
    edit: impl FnOnce(&mut CoreConfig),
    peer: ClientAddr,
    max_send_coalesce: usize,
) -> Option<Reactor<()>> {
    let engine = match crate::uring::engine::Engine::new(64, 8) {
        Ok(e) => e,
        Err(crate::Error::Errno(e)) if crate::uring::setup_unavailable(e) => {
            return None;
        }
        Err(e) => panic!("engine: {e}"),
    };
    let mut cfg = CoreConfig {
        max_request_bytes: MAX,
        body_placement_threshold: None,
        max_send_coalesce: 1,
        max_send_backlog: 8,
        max_in_flight_requests: 4,
        idle_timeout: None,
        request_timeout: None,
        max_receipt_time: None,
        send_timeout: None,
        tls_handshake_timeout: None,
        recv_shortage_retry: None,
        force_async: ForceAsync::empty(),
        ktls_skip_tickets: false,
    };
    edit(&mut cfg);
    let pads = Box::new(KernelPads {
        deadline: KernelTimespec::default(),
        accept_retry: KernelTimespec::default(),
        sweep: KernelTimespec::default(),
        tls_handshake: KernelTimespec::default(),
        recv_retry: KernelTimespec::default(),
        maintain: KernelTimespec::default(),
    });
    let mut r: Reactor<()> = Reactor::from_parts(engine, 4, cfg, pads);
    r.table.install(0, Connection::new(peer, (), max_send_coalesce));
    Some(r)
}

/// A recv that finds the pool dry below its limit grows it and reads again, counting the shortage, rather than
/// parking or falling back to an owned buffer.
#[cfg(feature = "net-server")]
#[test]
fn a_recv_that_finds_the_pool_dry_grows_it_and_reads_again() {
    let Some(mut r) = reactor_with_one_conn(None, None) else {
        return;
    };
    const BUF: usize = 64;
    const ENTRIES: u16 = 64;
    let mut pool = crate::uring::bufring::BufPool::new(
        r.engine.ring.raw_fd(),
        crate::uring::bufring::BGID_RECV,
        BUF,
        ENTRIES,
        crate::uring::bufring::PoolSizing::UNSIZED,
    )
    .expect("registers");
    let dry = pool.allocated();
    for bid in 0..dry {
        assert!(pool.lend_as_the_kernel(bid), "lend {bid}");
    }
    r.recv_bufs = Some(pool);
    r.table.conn_mut(0).set_recv_pooled();

    assert!(r.recv_buffer_shortage(0, 0).expect("shortage"), "reads again");
    let grown = r.recv_bufs.as_ref().expect("pool").allocated();
    assert!(grown > dry, "the pool grew: {grown} from {dry}");
    assert!(
        r.table.conn(0).recv_needs_buffer(),
        "the connection still draws on the pool"
    );
    assert_eq!(r.stats.buf_shortages.load(std::sync::atomic::Ordering::Relaxed), 1);
}

/// A placed body read waits behind any read or turn already held back, even with the ring under its cap, so that
/// both go on in the order they came. A second look keeps the one place it has, and the read whose turn it is goes
/// on.
#[cfg(feature = "net-server")]
#[test]
fn a_new_body_read_waits_behind_held_ones() {
    let Some(mut r) = reactor_with_one_conn(None, None) else {
        return; // io_uring unavailable
    };
    let peer = ClientAddr::Inet("127.0.0.1:2".parse::<std::net::SocketAddr>().unwrap());
    r.table.install(1, Connection::new(peer, (), 1));
    let pool = std::rc::Rc::new(std::cell::RefCell::new(crate::net::core::bodypool::BodyPool::new(
        1 << 20,
        Some(100),
    )));
    r.body_pool = Some(std::rc::Rc::clone(&pool));
    let (g0, g1) = (r.table.generation(0), r.table.generation(1));

    pool.borrow_mut().hold(100);
    assert!(r.hold_back(0).unwrap(), "at the cap it waits");
    pool.borrow_mut().unhold(100);
    pool.borrow_mut().hold_back(HeldBack::Turn);
    assert!(
        r.hold_back(1).unwrap(),
        "under the cap, a newcomer still waits behind them"
    );
    assert!(r.hold_back(0).unwrap(), "still waiting");
    let read = |slot, generation| HeldBack::Read { slot, generation };
    assert_eq!(
        pool.borrow().held_back(),
        [read(0, g0), HeldBack::Turn, read(1, g1)],
        "once each, in the order they came"
    );
    r.held_turn = Some(0);
    assert!(!r.hold_back(0).unwrap(), "its turn goes on");
    assert_eq!(r.held_turn, None, "and only the once");
}

/// Every close reason a test reactor's hook saw, in order.
#[cfg(feature = "net-server")]
type Closes = std::rc::Rc<std::cell::RefCell<Vec<CloseReason>>>;

/// The reactor of [`reactor_with_one_conn`] with the clocks that `edit` sets. Its turn reading is the real clock. Its
/// close hook records every close.
#[cfg(feature = "net-server")]
fn clock_reactor(edit: impl FnOnce(&mut CoreConfig)) -> Option<(Reactor<()>, Closes)> {
    let tcp = ClientAddr::Inet("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap());
    let mut r = reactor_with_cfg(edit, tcp, 1)?;
    r.now = super::clocks::mono_ns();
    let closes = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen = std::rc::Rc::clone(&closes);
    r.on_close = Some(Box::new(move |_, reason, _| seen.borrow_mut().push(reason)));
    Some((r, closes))
}

#[cfg(feature = "net-server")]
const SEC: u64 = 1_000_000_000;

/// How many cancels of `target` are staged.
#[cfg(feature = "net-server")]
fn cancels_of(r: &Reactor<()>, target: u64) -> usize {
    r.engine
        .staged_sqes()
        .iter()
        .filter(|sqe| sqe.opcode == IORING_OP_ASYNC_CANCEL && sqe.addr == target)
        .count()
}

/// Arm a 16-byte body read on `slot`. A body read carries the request clock.
#[cfg(feature = "net-server")]
fn arm_body_read_on(r: &mut Reactor<()>, slot: u32) {
    let generation = r.table.generation_low(slot);
    r.submit_recv(slot, generation, Op::RecvBody, 16, true, false, true)
        .expect("arm");
}

/// [`arm_body_read_on`] for slot 0.
#[cfg(feature = "net-server")]
fn arm_body_read(r: &mut Reactor<()>) {
    arm_body_read_on(r, 0);
}

/// A read whose clock has not run out is left alone, and the sweep keeps watching it. Once the clock runs out, the
/// sweep cancels the read once, by its own `user_data`. The cancelled read then closes the connection as a request
/// timeout, not as a receive error.
#[cfg(feature = "net-server")]
#[test]
fn a_read_whose_clock_ran_out_is_cancelled_and_closes_as_a_request_timeout() {
    let Some((mut r, closes)) = clock_reactor(|c| c.request_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    let read = pack(Op::RecvBody, 0, 0);
    arm_body_read(&mut r);
    assert!(r.sweep_armed, "a deadline arms the sweep");
    r.now += SEC / 2;
    r.on_sweep().expect("sweep");
    assert_eq!(cancels_of(&r, read), 0, "a read inside its clock is cancelled");
    assert!(r.sweep_armed, "the sweep stopped watching a live deadline");
    r.now += SEC;
    r.on_sweep().expect("sweep");
    assert_eq!(cancels_of(&r, read), 1, "a read past its clock is not cancelled");
    r.on_sweep().expect("sweep");
    assert_eq!(cancels_of(&r, read), 1, "a read already cancelled is cancelled again");
    assert!(!r.sweep_armed, "the sweep runs on with nothing left to watch");
    r.on_recv_complete(0, 0, -libc::ECANCELED, Op::RecvBody)
        .expect("complete");
    assert_eq!(*closes.borrow(), [CloseReason::RequestTimeout]);
}

/// A cancelled exact read that had consumed bytes completes short, just as a FIN in the middle of a frame does. When
/// the sweep's flag is set, the read resumes from where it stopped with a fresh clock. Without the flag, it is the
/// truncation it looks like.
#[cfg(feature = "net-server")]
#[test]
fn a_read_cut_off_by_its_clock_resumes_and_a_truncated_one_closes() {
    let request = |c: &mut CoreConfig| c.request_timeout = Some(Duration::from_secs(1));
    let Some((mut r, closes)) = clock_reactor(request) else {
        return;
    };
    arm_body_read(&mut r);
    r.now += 2 * SEC;
    r.on_sweep().expect("sweep");
    let before = r.engine.staged_sqes().len();
    let started = super::clocks::mono_ns();
    r.on_recv_complete(0, 0, 5, Op::RecvBody).expect("short");
    let ended = super::clocks::mono_ns();
    assert!(
        closes.borrow().is_empty(),
        "a read cut off by its clock closed: {closes:?}"
    );
    let resumed: Vec<_> = r.engine.staged_sqes()[before..]
        .iter()
        .filter(|sqe| sqe.user_data == pack(Op::RecvBody, 0, 0))
        .map(|sqe| sqe.len)
        .collect();
    assert_eq!(resumed, [11], "the read resumes for what it still wants");
    let conn = r.table.conn(0);
    assert!(
        conn.recving && !conn.recv_timed_out,
        "the resumed read is not armed afresh"
    );
    assert!(
        conn.recv_due >= started + SEC && conn.recv_due <= ended + SEC,
        "the resumed read has no fresh clock: due {}",
        conn.recv_due
    );

    let (mut r, closes) = clock_reactor(request).expect("ring was available");
    arm_body_read(&mut r);
    r.on_recv_complete(0, 0, 5, Op::RecvBody).expect("short");
    assert_eq!(*closes.borrow(), [CloseReason::TruncatedMessage]);
}

/// A read that completes in full while the sweep cancels it was not cut off. Its completion clears the flag, and the
/// cancel finds nothing.
#[cfg(feature = "net-server")]
#[test]
fn a_read_that_completes_as_its_clock_runs_out_is_not_cut_off() {
    let Some((mut r, closes)) = clock_reactor(|c| c.request_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    arm_body_read(&mut r);
    r.now += 2 * SEC;
    r.on_sweep().expect("sweep");
    assert!(matches!(
        r.on_recv_complete(0, 0, 16, Op::RecvBody).expect("whole"),
        RecvStep::Deliver
    ));
    assert!(!r.table.conn(0).recv_timed_out, "the mark outlived the read it was for");
    assert!(closes.borrow().is_empty(), "{closes:?}");
}

/// An idle read on a connection that owes its peer a reply is not really idle, so its clock starts again. Once nothing
/// is owed, the clock runs out and the read closes the connection as an idle timeout.
#[cfg(feature = "net-server")]
#[test]
fn an_idle_read_that_owes_a_reply_is_not_idle() {
    let Some((mut r, closes)) = clock_reactor(|c| c.idle_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    let read = pack(Op::RecvHeader, 0, 0);
    r.submit_recv(0, 0, Op::RecvHeader, 4, true, false, false).expect("arm");
    assert!(r.table.conn(0).recv_idle, "a header read with nothing buffered is idle");
    r.table.conn_mut(0).outstanding = 1;
    r.now += 2 * SEC;
    let before = super::clocks::mono_ns();
    r.on_sweep().expect("sweep");
    let after = super::clocks::mono_ns();
    assert_eq!(cancels_of(&r, read), 0, "a read owed a reply was reaped as idle");
    let restarted = r.table.conn(0).recv_due;
    assert!(
        restarted >= before + SEC && restarted <= after + SEC,
        "its idle clock did not start again from the restamp: due {restarted}, sweep ran in {before}..{after}"
    );
    r.table.conn_mut(0).outstanding = 0;
    r.now += 2 * SEC;
    r.on_sweep().expect("sweep");
    assert_eq!(cancels_of(&r, read), 1, "an idle read past its clock is not cancelled");
    r.on_recv_complete(0, 0, -libc::ECANCELED, Op::RecvHeader)
        .expect("complete");
    assert_eq!(*closes.borrow(), [CloseReason::IdleTimeout]);
}

/// A send that reaches the peer restarts the idle clock of a read parked in the meantime. The connection then gets a
/// full idle period after its last reply, not one measured from when the read was armed.
#[cfg(feature = "net-server")]
#[test]
fn a_send_starts_the_idle_clock_again() {
    let Some((mut r, _closes)) = clock_reactor(|c| c.idle_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    r.submit_recv(0, 0, Op::RecvHeader, 4, true, false, false).expect("arm");
    r.table.conn_mut(0).enqueue_reply(b"reply".to_vec());
    r.submit_send(0, 0).expect("send");
    r.now += SEC * 9 / 10;
    let before = super::clocks::mono_ns();
    r.on_send_complete(0, 0, 5).expect("sent");
    let after = super::clocks::mono_ns();
    let restarted = r.table.conn(0).recv_due;
    assert!(
        restarted >= before + SEC && restarted <= after + SEC,
        "the idle clock did not restart at the send: due {restarted}, completion ran in {before}..{after}"
    );
}

/// A message's receipt budget starts at its first read. A later read does not restart it, and delivery retires it. A
/// budget that runs past its deadline closes the connection as a receipt timeout.
#[cfg(feature = "net-server")]
#[test]
fn a_receipt_budget_runs_from_a_messages_first_read_to_its_delivery() {
    let Some((mut r, closes)) = clock_reactor(|c| c.max_receipt_time = Some(Duration::from_secs(1))) else {
        return;
    };
    // Chunk reads of one message in progress, armed the way a `More` scan arms them.
    let chunk = |r: &mut Reactor<()>| {
        r.submit_recv(0, 0, Op::RecvHeader, 64, false, false, true)
            .expect("arm")
    };
    let armed = super::clocks::mono_ns();
    chunk(&mut r);
    let first = r.table.conn(0).receipt_due;
    assert!(
        first >= armed + SEC && first <= super::clocks::mono_ns() + SEC,
        "the budget did not start at the read that armed it: due {first}, armed at {armed}"
    );
    r.on_recv_complete(0, 0, 1, Op::RecvHeader).expect("a byte");
    r.now += SEC / 2;
    chunk(&mut r);
    assert_eq!(
        r.table.conn(0).receipt_due,
        first,
        "a later read of the message restarted its budget"
    );
    r.retire_receipt(0);
    assert_eq!(r.table.conn(0).receipt_due, 0, "delivery left the budget running");
    r.on_recv_complete(0, 0, 1, Op::RecvHeader).expect("a byte");
    let next_armed = super::clocks::mono_ns();
    chunk(&mut r);
    let next = r.table.conn(0).receipt_due;
    assert!(
        next >= next_armed + SEC && next <= super::clocks::mono_ns() + SEC,
        "the next message has no budget of its own: due {next}, armed at {next_armed}"
    );
    r.now = next + SEC;
    r.on_sweep().expect("sweep");
    assert_eq!(*closes.borrow(), [CloseReason::ReceiptTimeout]);
}

/// A send whose clock has run out is cancelled by its own `user_data`. The cancelled send then closes the connection as
/// a send timeout.
#[cfg(feature = "net-server")]
#[test]
fn a_send_whose_clock_ran_out_closes_as_a_send_timeout() {
    let Some((mut r, closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    r.table.conn_mut(0).enqueue_reply(b"reply".to_vec());
    r.submit_send(0, 0).expect("send");
    r.now += 2 * SEC;
    r.on_sweep().expect("sweep");
    assert_eq!(cancels_of(&r, pack(Op::Send, 0, 0)), 1);
    r.on_send_complete(0, 0, -libc::ECANCELED).expect("complete");
    assert!(
        closes.borrow().is_empty(),
        "a cut that copied nothing closed before its probe answered"
    );
    // A unix socket refuses the probe. A cut that copied nothing then closes.
    r.on_send_probe(0, 0, -libc::EOPNOTSUPP).expect("probe");
    assert_eq!(*closes.borrow(), [CloseReason::SendTimeout]);
}

/// Let the send clock cut the send in flight on slot 0 after it copied `copied` bytes.
#[cfg(feature = "net-server")]
fn cut_send(r: &mut Reactor<()>, copied: i32) {
    r.now = r.table.conn(0).send_due + 1;
    r.on_sweep().expect("sweep");
    r.on_send_complete(0, 0, copied).expect("the cut send");
}

/// How many ops of this kind slot 0 has staged.
#[cfg(feature = "net-server")]
fn staged_of(r: &Reactor<()>, op: Op) -> usize {
    let user_data = pack(op, 0, 0);
    r.engine
        .staged_sqes()
        .iter()
        .filter(|sqe| sqe.user_data == user_data)
        .count()
}

/// The fields of the probe's SQE pick the question and the socket. `staged_of` checks none of them.
#[cfg(feature = "net-server")]
#[test]
fn the_send_probe_asks_the_right_question_of_the_right_socket() {
    let Some((mut r, _closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    r.table.conn_mut(0).enqueue_reply(vec![0; 1000]);
    r.submit_send(0, 0).expect("send");
    cut_send(&mut r, 100);

    let want = pack(Op::SendProbe, 0, 0);
    let staged: Vec<_> = r
        .engine
        .staged_sqes()
        .into_iter()
        .filter(|s| s.user_data == want)
        .collect();
    assert_eq!(staged.len(), 1, "the cut send staged no probe");
    let sqe = &staged[0];
    assert_eq!(sqe.opcode, IORING_OP_URING_CMD, "not a socket command");
    assert_eq!(
        sqe.off_addr2,
        u64::from(SOCKET_URING_OP_SIOCOUTQ),
        "the command asks the wrong queue"
    );
    assert_eq!(sqe.fd, 0, "the probe names another connection's index");
    assert_eq!(
        sqe.flags, IOSQE_FIXED_FILE,
        "the index is not read as a registered file"
    );
    assert_eq!(r.table.conn(0).send_due, 0, "the probe left the send clock running");
}

/// On kTLS the probe's count is plaintext while `SIOCOUTQ` counts the TCP stream. The numbers below come from a live
/// kTLS socket whose peer kept reading. On a plain connection they read as a stall and close. On kTLS the send
/// resumes.
#[cfg(feature = "net-server")]
#[test]
fn a_cut_ktls_send_resumes_rather_than_reading_a_drain_as_a_stall() {
    const SENT: [i32; 2] = [294_200, 7_400];
    const QUEUED: [i32; 2] = [354_340, 357_224];

    // The control: the same pair on a plain connection answers with a close.
    let Some((mut plain, closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    plain.table.conn_mut(0).enqueue_reply(vec![0; 1_000_000]);
    plain.submit_send(0, 0).expect("send");
    cut_send(&mut plain, SENT[0]);
    assert_eq!(staged_of(&plain, Op::SendProbe), 1, "a plain cut send was not probed");
    plain.on_send_probe(0, 0, QUEUED[0]).expect("probe");
    cut_send(&mut plain, SENT[1]);
    plain.on_send_probe(0, 0, QUEUED[1]).expect("probe");
    assert_eq!(
        *closes.borrow(),
        [CloseReason::SendTimeout],
        "the control did not reach the floored comparison"
    );

    let Some((mut tls, tls_closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    tls.table.conn_mut(0).install_ktls();
    tls.table.conn_mut(0).enqueue_reply(vec![0; 1_000_000]);
    tls.submit_send(0, 0).expect("send");
    cut_send(&mut tls, SENT[0]);
    assert_eq!(staged_of(&tls, Op::SendProbe), 0, "a kTLS cut send was probed");
    assert_eq!(staged_of(&tls, Op::Send), 2, "the kTLS send did not resume");
    cut_send(&mut tls, SENT[1]);
    assert!(
        tls_closes.borrow().is_empty(),
        "a draining kTLS peer was closed: {tls_closes:?}"
    );
    // A kTLS cut that copied nothing still closes, since the probe cannot answer there.
    cut_send(&mut tls, -libc::ECANCELED);
    assert_eq!(
        staged_of(&tls, Op::SendProbe),
        0,
        "a kTLS cut that copied nothing was probed"
    );
    assert_eq!(*tls_closes.borrow(), [CloseReason::SendTimeout]);
}

/// The probe rides the connection's fixed descriptor. The index-freeing CLOSE must wait for it, or the accept that is
/// handed the same index overwrites a connection still serving.
#[cfg(feature = "net-server")]
#[test]
fn a_close_during_a_send_probe_waits_for_it() {
    let Some((mut r, _closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    r.table.conn_mut(0).enqueue_reply(vec![0; 1000]);
    r.submit_send(0, 0).expect("send");
    let sends = staged_of(&r, Op::Send);
    cut_send(&mut r, 100);
    assert_eq!(staged_of(&r, Op::SendProbe), 1, "the cut send staged no probe");

    // While the probe is out, `kick_send` must not start a second send from the same cursor.
    r.kick_send(0, 0).expect("kick");
    assert_eq!(
        staged_of(&r, Op::Send),
        sends,
        "a second send was staged from the same cursor while the probe was in flight"
    );

    r.close_conn(0, 0, CloseReason::SendTimeout).expect("close");
    assert!(
        r.table.conn(0).teardown_deferred,
        "the close did not wait for the probe"
    );
    assert_eq!(
        staged_of(&r, Op::Shutdown) + staged_of(&r, Op::Close),
        0,
        "the teardown ran while the probe was in flight on the same index"
    );

    // The probe's answer is the last op to drain and releases the teardown.
    r.on_send_probe(0, 0, 60).expect("probe");
    assert!(
        staged_of(&r, Op::Shutdown) + staged_of(&r, Op::Close) > 0,
        "the teardown never ran"
    );
}

/// A send that finishes before its clock runs out clears the last cut. A close then needs two cuts with no such send
/// between them.
#[cfg(feature = "net-server")]
#[test]
fn an_uncut_send_forgives_the_previous_cut() {
    let Some((mut r, closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    r.table.conn_mut(0).enqueue_reply(vec![0; 1000]);
    r.submit_send(0, 0).expect("send");
    cut_send(&mut r, 100);
    r.on_send_probe(0, 0, 60).expect("probe");
    assert!(closes.borrow().is_empty(), "the first cut closed the connection");

    // A send that the clock did not cut, with the peer still acknowledging nothing.
    r.on_send_complete(0, 0, 50).expect("the uncut send");
    cut_send(&mut r, 50);
    // The peer has still acknowledged only 40 of the 200 bytes.
    r.on_send_probe(0, 0, 160).expect("probe");
    assert!(
        closes.borrow().is_empty(),
        "the cut before the uncut send still counted: {closes:?}"
    );
}

/// the peer stops reading. Only what the peer acknowledged counts.
#[cfg(feature = "net-server")]
#[test]
fn a_cut_send_closes_once_the_peer_acknowledges_nothing_for_a_period() {
    let Some((mut r, closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    r.table.conn_mut(0).enqueue_reply(vec![0; 1000]);
    r.submit_send(0, 0).expect("send");
    cut_send(&mut r, 100);
    assert_eq!(staged_of(&r, Op::SendProbe), 1, "the cut send was not probed");
    assert_eq!(
        staged_of(&r, Op::Send),
        1,
        "the cut send resumed before the probe answered"
    );
    // The peer acknowledged 40 of the 100 bytes.
    r.on_send_probe(0, 0, 60).expect("probe");
    assert_eq!(staged_of(&r, Op::Send), 2, "the send did not resume");
    cut_send(&mut r, 50);
    // The peer acknowledged nothing more, so the 50 new bytes are still queued as well.
    r.on_send_probe(0, 0, 110).expect("probe");
    assert_eq!(*closes.borrow(), [CloseReason::SendTimeout]);
}

/// A blocked send wakes only once about half the send buffer is free. A peer that reads less than that per period gets
/// cuts that copied nothing, and it still acknowledges data.
#[cfg(feature = "net-server")]
#[test]
fn a_cut_that_copied_nothing_resumes_while_the_peer_acknowledges() {
    let Some((mut r, closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    r.table.conn_mut(0).enqueue_reply(vec![0; 1000]);
    r.submit_send(0, 0).expect("send");
    cut_send(&mut r, 100);
    // The peer acknowledged 40 of the 100 bytes.
    r.on_send_probe(0, 0, 60).expect("probe");
    cut_send(&mut r, -libc::ECANCELED);
    assert_eq!(
        staged_of(&r, Op::SendProbe),
        2,
        "a cut that copied nothing was not probed"
    );
    // The peer acknowledged 10 more bytes.
    r.on_send_probe(0, 0, 50).expect("probe");
    assert!(
        closes.borrow().is_empty(),
        "a peer that still acknowledges was closed: {closes:?}"
    );
    assert_eq!(staged_of(&r, Op::Send), 3, "the send did not resume");
    cut_send(&mut r, -libc::ECANCELED);
    r.on_send_probe(0, 0, 50).expect("probe");
    assert_eq!(*closes.borrow(), [CloseReason::SendTimeout]);
}

#[cfg(feature = "net-server")]
#[test]
fn a_cut_send_resumes_while_the_peer_acknowledges() {
    let Some((mut r, closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    r.table.conn_mut(0).enqueue_reply(vec![0; 1000]);
    r.submit_send(0, 0).expect("send");
    cut_send(&mut r, 100);
    r.on_send_probe(0, 0, 60).expect("probe");
    cut_send(&mut r, 50);
    // The peer acknowledged 10 more bytes.
    r.on_send_probe(0, 0, 100).expect("probe");
    assert!(
        closes.borrow().is_empty(),
        "a peer that still acknowledges was closed: {closes:?}"
    );
    assert_eq!(staged_of(&r, Op::Send), 3, "the send did not resume");
}

#[cfg(feature = "net-server")]
#[test]
fn a_cut_send_whose_probe_fails_resumes() {
    let Some((mut r, closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    r.table.conn_mut(0).enqueue_reply(vec![0; 1000]);
    r.submit_send(0, 0).expect("send");
    cut_send(&mut r, 100);
    r.on_send_probe(0, 0, -libc::EOPNOTSUPP).expect("probe");
    cut_send(&mut r, 50);
    r.on_send_probe(0, 0, -libc::EOPNOTSUPP).expect("probe");
    assert!(
        closes.borrow().is_empty(),
        "a failed probe closed the connection: {closes:?}"
    );
    assert_eq!(staged_of(&r, Op::Send), 3, "the send did not resume");
}

const MAX: usize = 1024 * 1024;

#[test]
fn frame_step_needs_and_caps() {
    // A zero-byte need is malformed.
    assert_eq!(
        frame_step(Framing::Need(0), 0, MAX, None),
        FrameStep::Close(CloseReason::Malformed)
    );
    // A normal need reads exactly that many header bytes.
    assert_eq!(
        frame_step(Framing::Need(4), 0, MAX, None),
        FrameStep::ReadHeader {
            want: 4,
            exact: true,
            in_message: false
        }
    );
    // A need whose post-read total exceeds the cap closes TooLarge...
    assert_eq!(
        frame_step(Framing::Need(MAX), 1, MAX, None),
        FrameStep::Close(CloseReason::TooLarge)
    );
    // ...including one that would overflow usize.
    assert_eq!(
        frame_step(Framing::Need(usize::MAX), 1, MAX, None),
        FrameStep::Close(CloseReason::TooLarge)
    );
    // More is always a chunk read.
    assert_eq!(
        frame_step(Framing::More, 7, MAX, None),
        FrameStep::ReadHeader {
            want: RECV_CHUNK,
            exact: false,
            in_message: false
        }
    );
    // The same read, flagged as an active transfer. That flag is the whole of the difference, and `submit_recv`
    // reads it to pick the clock and arm the receipt budget.
    assert_eq!(
        frame_step(Framing::MoreInMessage, 0, MAX, None),
        FrameStep::ReadHeader {
            want: RECV_CHUNK,
            exact: false,
            in_message: true
        }
    );
    // An exact read from an empty buffer is ambiguous on its own, the next message's first read for a length-prefix
    // framer or a continuation for one that consumed its head. Only the framer knows, and a `Need` that should have
    // been `NeedInMessage` arms no receipt budget and takes the idle clock.
    assert_eq!(
        frame_step(Framing::Need(64), 0, MAX, None),
        FrameStep::ReadHeader {
            want: 64,
            exact: true,
            in_message: false
        }
    );
    assert_eq!(
        frame_step(Framing::NeedInMessage(64), 0, MAX, None),
        FrameStep::ReadHeader {
            want: 64,
            exact: true,
            in_message: true
        }
    );
    // The twin inherits every guard, not just the flag.
    assert_eq!(
        frame_step(Framing::NeedInMessage(0), 0, MAX, None),
        FrameStep::Close(CloseReason::Malformed)
    );
    assert_eq!(
        frame_step(Framing::NeedInMessage(usize::MAX), 8, MAX, None),
        FrameStep::Close(CloseReason::TooLarge)
    );
    assert_eq!(
        frame_step(Framing::NeedInMessage(MAX), 1, MAX, None),
        FrameStep::Close(CloseReason::TooLarge)
    );
    // Invalid closes.
    assert_eq!(
        frame_step(Framing::Invalid, 0, MAX, None),
        FrameStep::Close(CloseReason::Malformed)
    );
}

#[test]
fn frame_step_complete_paths() {
    // Overflowing header+body is rejected before any slice.
    assert_eq!(
        frame_step(
            Framing::Complete {
                header_len: 8,
                body_len: usize::MAX
            },
            0,
            MAX,
            None
        ),
        FrameStep::Close(CloseReason::TooLarge)
    );
    // A zero-length message is malformed.
    assert_eq!(
        frame_step(
            Framing::Complete {
                header_len: 0,
                body_len: 0
            },
            0,
            MAX,
            None
        ),
        FrameStep::Close(CloseReason::Malformed)
    );
    // Over the cap closes.
    assert_eq!(
        frame_step(
            Framing::Complete {
                header_len: 4,
                body_len: MAX
            },
            0,
            MAX,
            None
        ),
        FrameStep::Close(CloseReason::TooLarge)
    );
    // Fully buffered -> deliver with the split.
    assert_eq!(
        frame_step(
            Framing::Complete {
                header_len: 4,
                body_len: 16
            },
            20,
            MAX,
            None
        ),
        FrameStep::Deliver {
            header_len: 4,
            body_len: 16
        }
    );
    // Body not yet buffered -> read the remainder; no placement (small).
    assert_eq!(
        frame_step(
            Framing::Complete {
                header_len: 4,
                body_len: 16
            },
            4,
            MAX,
            Some(64 * 1024)
        ),
        FrameStep::ReadBody {
            want: 16,
            header_len: 4,
            body_len: 16,
            place: false
        }
    );
    // A large body at/over the threshold is placed (header fully buffered).
    assert_eq!(
        frame_step(
            Framing::Complete {
                header_len: 4,
                body_len: 128 * 1024
            },
            4,
            MAX,
            Some(64 * 1024)
        ),
        FrameStep::ReadBody {
            want: 128 * 1024,
            header_len: 4,
            body_len: 128 * 1024,
            place: true
        }
    );
}

/// `ForceAsync` stamps `IOSQE_ASYNC` on the class it names and on no other. The wrong-class arm is the control: a
/// reactor configured for `RECV` submits the same send, so an assertion that only checked for the bit's presence
/// would pass there too and prove nothing about which knob reached the SQE.
#[cfg(feature = "net-server")]
#[test]
fn a_send_carries_iosqe_async_only_for_its_own_class() {
    let staged_send_flags = |classes: ForceAsync| -> Option<u8> {
        let mut r = reactor_with_force_async(None, None, classes)?;
        r.table.conn_mut(0).enqueue_reply(b"reply".to_vec());
        r.submit_send(0, 0).expect("stage the send");
        Some(r.engine.staged_sqe(0).flags)
    };
    let Some(armed) = staged_send_flags(ForceAsync::SEND) else {
        return;
    };
    assert_eq!(
        armed & IOSQE_ASYNC,
        IOSQE_ASYNC,
        "ForceAsync::SEND must reach the send SQE"
    );
    assert_eq!(
        armed & IOSQE_FIXED_FILE,
        IOSQE_FIXED_FILE,
        "the flag is added to the fixed-file bit, not instead of it"
    );
    for wrong in [ForceAsync::empty(), ForceAsync::RECV] {
        let flags = staged_send_flags(wrong).expect("ring was available");
        assert_eq!(flags & IOSQE_ASYNC, 0, "a send must stay unflagged under {wrong:?}");
    }
}

#[cfg(feature = "net-server")]
#[test]
fn a_deadline_armed_late_in_a_turn_starts_from_when_it_is_armed() {
    const CLOCK: u64 = 10_000_000; // 10 ms
    let Some((mut r, _closes)) = clock_reactor(|c| {
        c.request_timeout = Some(Duration::from_nanos(CLOCK));
        c.send_timeout = Some(Duration::from_nanos(CLOCK));
    }) else {
        return;
    };
    // The reading of a turn that has already spent longer than the clock these arms carry.
    r.now -= 2 * CLOCK;
    let turn = r.now;
    r.table.conn_mut(0).enqueue_reply(b"reply".to_vec());
    let before = super::clocks::mono_ns();
    arm_body_read(&mut r);
    r.submit_send(0, 0).expect("send");
    let after = super::clocks::mono_ns();
    assert!(turn + CLOCK < before, "the premise: the turn outlasted the clock");
    let conn = r.table.conn(0);
    for (due, what) in [(conn.recv_due, "recv"), (conn.send_due, "send")] {
        assert!(
            due >= before + CLOCK && due <= after + CLOCK,
            "the {what} deadline did not start when it was armed: due {due}, armed in {before}..{after}"
        );
    }
}

/// One arm stamps both deadlines from one reading. The 1 ns margin depends on it.
#[cfg(feature = "net-server")]
#[test]
fn the_earlier_of_two_due_clocks_answers() {
    let Some((mut r, closes)) = clock_reactor(|c| {
        c.request_timeout = Some(Duration::from_millis(300));
        c.max_receipt_time = Some(Duration::from_nanos(300_000_001));
    }) else {
        return;
    };
    let read = pack(Op::RecvBody, 0, 0);
    arm_body_read(&mut r);
    let (recv_due, receipt_due) = (r.table.conn(0).recv_due, r.table.conn(0).receipt_due);
    assert_eq!(
        receipt_due.checked_sub(recv_due),
        Some(1),
        "the configured margin did not survive the arm: recv {recv_due}, receipt {receipt_due}"
    );
    r.now = receipt_due + 1;
    r.on_sweep().expect("sweep");
    assert_eq!(cancels_of(&r, read), 1, "the recv clock did not answer first");
    assert!(closes.borrow().is_empty(), "the budget closed it instead: {closes:?}");
}

/// A later read of the same message pushes the recv deadline past the budget. That is the only way the budget can be
/// the earlier clock because `validate` refuses a budget at or under the request clock.
#[cfg(feature = "net-server")]
#[test]
fn the_budget_answers_when_the_recv_clock_is_later() {
    let Some((mut r, closes)) = clock_reactor(|c| {
        c.request_timeout = Some(Duration::from_millis(300));
        c.max_receipt_time = Some(Duration::from_millis(301));
    }) else {
        return;
    };
    arm_body_read(&mut r);
    let receipt_due = r.table.conn(0).receipt_due;
    std::thread::sleep(Duration::from_millis(2));
    arm_body_read(&mut r);
    assert_eq!(
        r.table.conn(0).receipt_due,
        receipt_due,
        "the later read re-stamped the budget"
    );
    let recv_due = r.table.conn(0).recv_due;
    assert!(
        recv_due > receipt_due,
        "the later read did not push the recv deadline past the budget"
    );
    // Both deadlines have run out and the budget is the earlier one.
    r.now = recv_due + 1;
    r.on_sweep().expect("sweep");
    assert_eq!(*closes.borrow(), [CloseReason::ReceiptTimeout]);
}

/// The ops of a turn reach the kernel at the end of the turn. A stamp that moved the turn's reading could make the
/// sweep cancel an op that the kernel has not seen yet.
#[cfg(feature = "net-server")]
#[test]
fn a_stamp_does_not_move_the_reading_of_the_turn() {
    const CLOCK: u64 = 10_000_000; // 10 ms
    let Some((mut r, closes)) = clock_reactor(|c| {
        c.request_timeout = Some(Duration::from_nanos(CLOCK));
        c.send_timeout = Some(Duration::from_secs(10));
    }) else {
        return;
    };
    let read = pack(Op::RecvBody, 0, 0);
    // The turn's reading is two clocks old, as a long handler leaves it. Each arm must stamp from its own reading.
    r.now -= 2 * CLOCK;
    let turn = r.now;
    arm_body_read(&mut r);
    let tcp = ClientAddr::Inet("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap());
    r.table.install(1, Connection::new(tcp, (), 1));
    arm_body_read_on(&mut r, 1);
    assert_eq!(r.now, turn, "a recv stamp moved the reading of the turn");
    r.table.conn_mut(0).enqueue_reply(b"reply".to_vec());
    r.submit_send(0, 0).expect("send");
    assert_eq!(r.now, turn, "a send stamp moved the reading of the turn");
    // The next turn reads the clock before it sweeps. A deadline stamped from the old reading would be in the past by
    // now.
    r.now = super::clocks::mono_ns();
    r.on_sweep().expect("sweep");
    assert_eq!(
        cancels_of(&r, read),
        0,
        "the sweep cancelled an op armed in the last turn"
    );
    assert!(closes.borrow().is_empty(), "the sweep closed a connection: {closes:?}");
}

/// `on_sweep` also sets the send flag only after it staged the cancel. A flag without a cancel would leave a deadline
/// that nothing acts on.
#[cfg(feature = "net-server")]
#[test]
fn a_sweep_whose_send_cancel_cannot_be_staged_leaves_no_flag() {
    let Some((mut r, closes)) = clock_reactor(|c| c.send_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    let send = pack(Op::Send, 0, 0);
    r.table.conn_mut(0).enqueue_reply(b"reply".to_vec());
    r.submit_send(0, 0).expect("send");
    r.now += 2 * SEC;

    r.engine.stage_seam.refuse_next = true;
    assert_eq!(
        r.on_sweep().expect_err("the cancel could not be staged"),
        crate::errno::Errno::EBUSY
    );
    let conn = r.table.conn(0);
    assert!(
        !conn.send_timed_out,
        "a cancel that no ring took flagged the connection"
    );
    assert_ne!(conn.send_due, 0, "the deadline is gone");
    assert!(conn.sending, "the send is no longer in flight");
    assert_eq!(cancels_of(&r, send), 0, "a cancel reached the ring");
    assert!(closes.borrow().is_empty(), "the connection closed: {closes:?}");

    // A later sweep finds the same deadline because no flag hides it.
    r.now += 2 * SEC;
    r.on_sweep().expect("the second sweep");
    assert_eq!(cancels_of(&r, send), 1, "the expiry was not tried again");
    assert!(r.table.conn(0).send_timed_out, "the cancel left no flag");
}

/// The flag makes every later sweep skip the connection. A flag without a cancel would leave a deadline that nothing
/// acts on.
#[cfg(feature = "net-server")]
#[test]
fn a_sweep_whose_cancel_cannot_be_staged_leaves_no_flag() {
    let Some((mut r, closes)) = clock_reactor(|c| c.request_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    let read = pack(Op::RecvBody, 0, 0);
    arm_body_read(&mut r);
    r.now += 2 * SEC;

    // What `push_sqe` answers for a full submission queue that a flush does not empty.
    r.engine.stage_seam.refuse_next = true;
    assert_eq!(
        r.on_sweep().expect_err("the cancel could not be staged"),
        crate::errno::Errno::EBUSY
    );
    let conn = r.table.conn(0);
    assert!(
        !conn.recv_timed_out,
        "a cancel that no ring took flagged the connection"
    );
    assert_ne!(conn.recv_due, 0, "the deadline is gone");
    assert!(conn.recving, "the read is no longer in flight");
    assert_eq!(cancels_of(&r, read), 0, "a cancel reached the ring");
    assert!(closes.borrow().is_empty(), "the connection closed: {closes:?}");

    // A later sweep finds the same deadline because no flag hides it.
    r.now += 2 * SEC;
    r.on_sweep().expect("the second sweep");
    assert_eq!(cancels_of(&r, read), 1, "the expiry was not tried again");
    assert!(r.table.conn(0).recv_timed_out, "the cancel left no flag");
}

/// `on_recv_retry` reads the latch as a timer in the ring. A latch without a timer would park every later read of the
/// connection.
#[cfg(feature = "net-server")]
#[test]
fn a_shortage_park_whose_timer_cannot_be_staged_leaves_no_latch() {
    let tcp = ClientAddr::Inet("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap());
    let Some(mut r) = reactor_with_cfg(|c| c.recv_shortage_retry = Some(Duration::from_millis(5)), tcp, 1) else {
        return;
    };
    const BUF: usize = 64;
    // A pool at its limit with every buffer lent cannot grow. The shortage therefore parks the read.
    let mut pool = crate::uring::bufring::BufPool::new(
        r.engine.ring.raw_fd(),
        crate::uring::bufring::BGID_RECV,
        BUF,
        64,
        crate::uring::bufring::PoolSizing {
            initial_bytes: 0,
            max_step_bytes: usize::MAX,
            max_bytes: Some(BUF * 8),
        },
    )
    .expect("registers");
    for bid in 0..pool.allocated() {
        assert!(pool.lend_as_the_kernel(bid), "lend {bid}");
    }
    r.recv_bufs = Some(pool);
    r.table.conn_mut(0).set_recv_pooled();

    r.engine.stage_seam.refuse_next = true;
    assert_eq!(
        r.recv_buffer_shortage(0, 0).expect_err("the timer could not be staged"),
        crate::errno::Errno::EBUSY
    );
    assert!(
        !r.table.conn(0).recv_retry_armed,
        "a timer that no ring took latched the connection"
    );
    // The next shortage parks for real.
    assert!(!r.recv_buffer_shortage(0, 0).expect("parks"), "it took owned storage");
    assert!(r.table.conn(0).recv_retry_armed, "the timer left no latch");
    assert_eq!(
        r.engine
            .staged_sqes()
            .iter()
            .filter(|sqe| sqe.opcode == IORING_OP_TIMEOUT)
            .count(),
        1,
        "the park that was not refused staged no timer"
    );
}

#[cfg(feature = "net-server")]
#[test]
fn the_sweep_walks_only_the_serving_slots() {
    let Some((mut r, _closes)) = clock_reactor(|c| c.request_timeout = Some(Duration::from_secs(1))) else {
        return;
    };
    let last = r.table.len() as u32 - 1;
    assert!(last > 0, "the pool has room for a gap ahead of the serving slot");
    assert!(r.table.free(0), "the slot the fixture installed is freed");
    let tcp = ClientAddr::Inet("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap());
    r.table.install(last, Connection::new(tcp, (), 1));
    assert_eq!(r.table.active(), 1, "one serving slot, behind an empty gap");
    let read = pack(Op::RecvBody, last, r.table.generation_low(last));
    arm_body_read_on(&mut r, last);
    r.now += 2 * SEC;
    r.on_sweep().expect("sweep");
    assert_eq!(cancels_of(&r, read), 1, "the last serving slot's clock never fired");
    assert!(r.table.conn(last).recv_timed_out, "the expiry left no mark");
}

/// Every armed read records the op it was armed with, whatever clocks are set. A cancel of the read in flight names
/// that op in its `user_data`, and a role may cancel one with no clock set at all (`Client::start_tls`). This catches
/// the op being recorded only where a receive clock stamps a deadline, which leaves a stale op behind and a cancel
/// that matches nothing.
#[cfg(feature = "net-server")]
#[test]
fn an_armed_read_records_its_op_whatever_the_clocks() {
    for clocked in [false, true] {
        let Some((mut r, _closes)) = clock_reactor(|c| {
            if clocked {
                c.request_timeout = Some(Duration::from_secs(1));
            }
        }) else {
            return;
        };
        r.submit_recv(0, 0, Op::RecvHeader, 4, true, false, false).expect("arm");
        assert_eq!(r.table.conn(0).recv_op, Op::RecvHeader, "clocked {clocked}");
        r.table.conn_mut(0).recving = false;
        r.table.conn_mut(0).ops -= 1;
        r.submit_recv(0, 0, Op::RecvBody, 16, true, false, true).expect("arm");
        assert_eq!(
            r.table.conn(0).recv_op,
            Op::RecvBody,
            "clocked {clocked}: a cancel of this read would name the wrong op"
        );
    }
}
