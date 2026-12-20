//! The API client on a `truenas_ros` [`ClientLoop`], beside whatever else the loop carries.
//!
//! [`attach`] installs a driver in a loop that runs the sessions of [`ApiClient`](crate::ApiClient) with no pump. The
//! loop's callbacks bring each dial, frame and close to its session, and its timers bring each deadline. Each answer
//! runs a callback with the loop, as the loop's own operations do, so a callback can start the next operation.
//! [`ApiLoopExt`] holds the operations, each with a future form that a task of the loop ([`ClientLoop::spawn`]) or any
//! other executor on the loop thread polls, and an [`ApiHandle`] runs them from any other thread.
//!
//! The loop runs on its own thread with [`ClientLoop::run`], or another loop drives it on the same thread. A server
//! watches its ring with `add_reader`, or an async runtime with its fd watcher, and calls [`ClientLoop::turn_ready`]
//! whenever the ring reads ready.
//!
//! A host that carries other protocols on the loop composes its connection state and its framer. Its `U` implements
//! [`ApiConn`], and its framer calls [`frame`] on each connection that [`ApiConn::api_conn`] made. [`api_loop`] builds
//! a loop that carries the API client alone.
//!
//! - **An operation never runs a callback before it returns**, so its caller may hold a borrow that the callback also
//!   takes. A refusal returns `Err`, and an answer that the operation causes at once runs from a timer of no delay.
//! - **No callback runs while the driver is borrowed.** Each callback is taken out of the driver before it runs.
//! - **A callback that panics loses nothing else.** The panic goes on to the host, a handler goes back to its session
//!   or subscription, and the answers still queued run in a later turn.
//! - **No timer is armed while nothing is in flight.** A session has one timer at its next deadline while it has one,
//!   an open has one until it is answered, and the bulk tick runs while items are queued.

mod fut;
mod handle;

pub use fut::{ApiFuture, OpenFuture};
pub use handle::ApiHandle;

// What a host names to build and run a loop, so that a consumer of this client alone need not import `truenas_ros`.
pub use truenas_ros::net::Framing;
pub use truenas_ros::net::client::{
    ClientConfig, ClientLoop, Dropped, JoinError, JoinHandle, LoopHandle, LoopOptions, OffloadBounds, Pending, Stopped,
    TaskLoop,
};
pub use truenas_ros::ws::WsState;

use crate::config::validate_endpoint;
use crate::core::{ApiCore, Transport};
use crate::{
    ApiConfig, ApiError, ApiEvent, AttachError, BulkTicket, CallId, CollectionUpdate, OwnedResult, SessionId,
    SessionOpts,
};
use crate::{SubscriptionId, ros_err};
use serde::Serialize;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::rc::Rc;
use std::time::{Duration, Instant};
use truenas_ros::Errno;
use truenas_ros::net::client::{ConnId, ConnectOpts, Message, TimerId, oneshot};
use truenas_ros::net::{CloseReason, ServerAddr};

/// A host's per-connection state, which an API session's connection is made from.
///
/// The driver makes each of its connections' state with [`api_conn`](Self::api_conn) and never touches it again, so
/// the host's framer is what reads it.
pub trait ApiConn: 'static {
    /// The state of a new API connection, holding `ws` for [`frame`].
    fn api_conn(ws: WsState) -> Self;
}

impl ApiConn for WsState {
    fn api_conn(ws: WsState) -> Self {
        ws
    }
}

/// Frame the bytes that an API connection has received, for a host's framer to call on the connections that
/// [`ApiConn::api_conn`] made.
pub fn frame(buf: &[u8], ws: &mut WsState) -> Framing {
    truenas_ros::ws::ws_frame(buf, ws)
}

/// The framer of a loop that carries the API client alone.
pub type ApiFramer = fn(&[u8], &mut WsState) -> Framing;

/// A loop that carries the API client alone, from [`api_loop`].
pub type ApiLoop = ClientLoop<WsState, ApiFramer>;

/// Build a loop that carries the API client alone, on the client configuration that `cfg` projects to
/// ([`ApiConfig::client_config`]), and attach the client to it.
///
/// A loop whose sessions dial under minted identities runs on a ring from
/// [`ApiClient::setup_ring`](crate::ApiClient::setup_ring), passed in `opts`.
///
/// # Errors
///
/// [`ApiError::Io`] where the loop cannot be built, such as where io_uring is unavailable, and the refusals of
/// [`attach`].
pub fn api_loop(cfg: ApiConfig, opts: LoopOptions) -> Result<(ApiLoop, ApiHandle<WsState, ApiFramer>), ApiError> {
    let mut lp = ClientLoop::with_options(cfg.client_config(), frame as ApiFramer, opts).map_err(ros_err)?;
    let handle = attach(&mut lp, cfg)?;
    Ok((lp, handle))
}

/// Attach the API client to the host's loop `lp`, and return a handle through which other threads use it.
///
/// The loop's [`ClientConfig`] must let the client's frames through. Every frame arrives with no request awaiting it,
/// so the loop needs `expect_server_push` or no `match_replies`. A message may be as long as
/// [`ApiConfig::max_message_bytes`], and a subscribed session may be silent for hours, so `idle_timeout` and
/// `response_timeout` must be `None`. The driver holds the client to [`ApiConfig::max_sessions`] sessions itself,
/// whatever the loop's pool holds. A dial that a close abandons still holds its pool slot until it ends. A send that
/// the loop refuses for want of room ends its session, so a host whose sessions upload gives the loop the
/// `max_send_backlog` of [`ApiConfig::client_config`].
///
/// Each dial passes [`ApiConfig::connect_timeout`] as its connect timeout, which links a timeout to the connect. A
/// loop's ring is sized for that link only when its own `ClientConfig::connect_timeout` is set, so a host sets one, or
/// a pool of dials at once forces the ring to submit in the middle of a batch. The ring is sized for a send and a
/// receive in flight on each connection only when `max_in_flight` is above 1.
///
/// # Errors
///
/// [`ApiError::Attach`] with the rule that the loop breaks, the refusals of [`validate_endpoint`], and
/// [`ApiError::Io`] for an [`ApiConfig`] under which no session could open.
pub fn attach<U, F>(lp: &mut ClientLoop<U, F>, cfg: ApiConfig) -> Result<ApiHandle<U, F>, ApiError>
where
    U: ApiConn,
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    let host = lp.config();
    if host.match_replies && !host.expect_server_push {
        return Err(ApiError::Attach(AttachError::MatchReplies));
    }
    if host.max_reply_bytes < cfg.max_message_bytes {
        return Err(ApiError::Attach(AttachError::MaxReplyBytes));
    }
    if host.idle_timeout.is_some() {
        return Err(ApiError::Attach(AttachError::IdleTimeout));
    }
    if host.response_timeout.is_some() {
        return Err(ApiError::Attach(AttachError::ResponseTimeout));
    }
    validate_endpoint(&cfg.endpoint)?;
    cfg.validate()?;
    if lp.local::<Shared<U, F>>().is_some() {
        return Err(ApiError::Attach(AttachError::AlreadyAttached));
    }
    lp.insert_local::<Shared<U, F>>(Rc::new(RefCell::new(Driver::new(cfg))));
    Ok(ApiHandle::new(lp.handle()))
}

impl<U, F> Transport for ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    fn send(&mut self, conn: ConnId, frame: Vec<u8>) -> io::Result<()> {
        ClientLoop::send(self, conn, frame)
    }

    fn close(&mut self, conn: ConnId) {
        ClientLoop::close(self, conn);
    }

    fn close_now(&mut self, conn: ConnId) {
        ClientLoop::close_now(self, conn);
    }
}

type OnOpen<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, Result<SessionId, ApiError>)>;
type OnResult<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, Result<OwnedResult, ApiError>)>;
type OnSubscribed<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, Result<SubscriptionId, ApiError>)>;
type OnUnsubscribed<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, Result<(), ApiError>)>;
type OnUpdate<U, F> = Box<dyn FnMut(&mut ClientLoop<U, F>, CollectionUpdate)>;
type OnEvent<U, F> = Box<dyn FnMut(&mut ClientLoop<U, F>, ApiEvent)>;
type OnClosed<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, String)>;
/// A synchronous refusal, with the callback handed back so that a caller can answer it with the refusal itself.
type Refused<D> = (ApiError, D);

/// The driver, kept in the loop's slot for its type, where work that another thread submits finds it.
type Shared<U, F> = Rc<RefCell<Driver<U, F>>>;

fn shared<U, F>(lp: &ClientLoop<U, F>) -> Option<Shared<U, F>>
where
    U: 'static,
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    lp.local::<Shared<U, F>>().cloned()
}

/// The least delay of the bulk tick's timer.
const MIN_TICK_DELAY: Duration = Duration::from_millis(1);

/// Why an operation on a loop with no client attached fails.
const NOT_ATTACHED: &str = "no API client is attached to this loop";

fn not_attached() -> ApiError {
    ApiError::Closed {
        reason: NOT_ATTACHED.into(),
    }
}

/// What the driver keeps for one session of its own, from its open until its failure or its close is reported.
struct Slot<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    /// The open's callback, until the session is ready or fails.
    open: Option<OnOpen<U, F>>,
    /// The timer that bounds the open, until the open is answered.
    open_timer: Option<TimerId>,
    on_event: Option<OnEvent<U, F>>,
    on_closed: Option<OnClosed<U, F>>,
}

/// The callback of a call in flight, by what the call was for.
enum Waiter<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    Call(OnResult<U, F>),
    Subscribe(OnSubscribed<U, F>),
    Unsubscribe(OnUnsubscribed<U, F>),
}

/// One subscription and the handler of its updates, from its `core.subscribe` until it ends.
struct Sub<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    conn: ConnId,
    /// The `core.subscribe` call, which names the subscription until its answer gives it an id.
    call: CallId,
    collection: String,
    sub: Option<SubscriptionId>,
    /// `None` only while the handler runs.
    on_update: Option<OnUpdate<U, F>>,
}

/// A callback taken out of the driver, with what it is called with.
enum Delivery<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    Open(OnOpen<U, F>, Result<SessionId, ApiError>),
    Result(OnResult<U, F>, Result<OwnedResult, ApiError>),
    Subscribed(OnSubscribed<U, F>, Result<SubscriptionId, ApiError>),
    Unsubscribed(OnUnsubscribed<U, F>, Result<(), ApiError>),
    /// Each handler goes back to its subscription, named by its call, once it has run.
    Updates(Vec<(CallId, OnUpdate<U, F>)>, CollectionUpdate),
    /// The handler goes back to the session once it has run.
    Event(ConnId, OnEvent<U, F>, ApiEvent),
    Closed(OnClosed<U, F>, String),
}

/// What one event comes to: the callback to run, and what the event ended, which drops once the driver is free.
struct Routed<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    run: Option<Delivery<U, F>>,
    slot: Option<Slot<U, F>>,
    subs: Vec<Sub<U, F>>,
}

/// The API client's state on one loop: the sessions' core, the events it has reported and not yet delivered, the
/// callbacks that wait for them, and the timers that it keeps.
struct Driver<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    core: ApiCore,
    out: VecDeque<ApiEvent>,
    sessions: HashMap<ConnId, Slot<U, F>>,
    waiters: HashMap<CallId, Waiter<U, F>>,
    /// Few per session, so a scan finds an update's subscriptions.
    subs: Vec<Sub<U, F>>,
    bulk: HashMap<BulkTicket, OnResult<U, F>>,
    /// Each session's timer, with the deadline that it was set for.
    deadlines: HashMap<ConnId, (TimerId, Instant)>,
    /// The bulk tick's timer, with the instant that it was set for.
    tick: Option<(TimerId, Instant)>,
    /// Whether a timer will deliver what an operation left in `out`.
    drain_armed: bool,
}

impl<U, F> Driver<U, F>
where
    U: ApiConn,
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    fn new(cfg: ApiConfig) -> Self {
        Driver {
            core: ApiCore::new(cfg),
            out: VecDeque::new(),
            sessions: HashMap::new(),
            waiters: HashMap::new(),
            subs: Vec::new(),
            bulk: HashMap::new(),
            deadlines: HashMap::new(),
            tick: None,
            drain_armed: false,
        }
    }

    /// Dial a session and keep `done` for its answer.
    fn open(
        lp: &mut ClientLoop<U, F>,
        opts: SessionOpts,
        done: OnOpen<U, F>,
    ) -> Result<SessionId, Refused<OnOpen<U, F>>> {
        let Some(rc) = shared(lp) else {
            return Err((not_attached(), done));
        };
        let mut guard = rc.borrow_mut();
        let d = &mut *guard;
        let cfg = d.core.config();
        if d.core.session_count() >= cfg.max_sessions as usize {
            let full = io::Error::new(
                io::ErrorKind::WouldBlock,
                "the API client is at ApiConfig::max_sessions",
            );
            return Err((ApiError::Io(full), done));
        }
        let addr = ServerAddr::Unix(cfg.socket_path.clone());
        let limit = cfg.open_timeout();
        let copts = ConnectOpts {
            connect_timeout: cfg.connect_timeout,
            personality: opts.personality,
            ..ConnectOpts::default()
        };
        // A failed dial reports no connection, so its callback learns which it was from here.
        let dialed = Rc::new(Cell::new(None));
        let seen = Rc::clone(&dialed);
        let state = U::api_conn(WsState::default());
        let conn = match lp.connect(addr, copts, state, move |lp, up| Self::on_dialed(lp, seen.get(), up)) {
            Ok(conn) => conn,
            Err(e) => return Err((ApiError::Io(e), done)),
        };
        dialed.set(Some(conn));
        lp.on_message(conn, move |lp, message| Self::on_message(lp, conn, message));
        lp.on_close(conn, move |lp, reason| Self::on_close(lp, conn, reason));
        let session = d.core.add_session(conn, &opts);
        let open_timer = limit.map(|after| lp.timer(after, move |lp| Self::on_open_timeout(lp, conn)));
        d.sessions.insert(
            conn,
            Slot {
                open: Some(done),
                open_timer,
                on_event: None,
                on_closed: None,
            },
        );
        Ok(session)
    }

    fn call<P: Serialize + ?Sized>(
        lp: &mut ClientLoop<U, F>,
        session: SessionId,
        method: &str,
        params: &P,
        done: OnResult<U, F>,
    ) -> Result<CallId, Refused<OnResult<U, F>>> {
        let Some(rc) = shared(lp) else {
            return Err((not_attached(), done));
        };
        let mut guard = rc.borrow_mut();
        let d = &mut *guard;
        match d.core.call_start(lp, &mut d.out, session, method, params) {
            Ok(call) => {
                d.waiters.insert(call, Waiter::Call(done));
                d.settle(lp, session.0);
                Ok(call)
            }
            Err(e) => Err((e, done)),
        }
    }

    fn subscribe(
        lp: &mut ClientLoop<U, F>,
        session: SessionId,
        collection: &str,
        on_update: OnUpdate<U, F>,
        done: OnSubscribed<U, F>,
    ) -> Result<CallId, Refused<OnSubscribed<U, F>>> {
        let Some(rc) = shared(lp) else {
            return Err((not_attached(), done));
        };
        let mut guard = rc.borrow_mut();
        let d = &mut *guard;
        match d.core.subscribe_start(lp, &mut d.out, session, collection) {
            Ok(call) => {
                d.waiters.insert(call, Waiter::Subscribe(done));
                d.subs.push(Sub {
                    conn: session.0,
                    call,
                    collection: collection.to_owned(),
                    sub: None,
                    on_update: Some(on_update),
                });
                d.settle(lp, session.0);
                Ok(call)
            }
            Err(e) => Err((e, done)),
        }
    }

    fn unsubscribe(
        lp: &mut ClientLoop<U, F>,
        session: SessionId,
        sub: SubscriptionId,
        done: OnUnsubscribed<U, F>,
    ) -> Result<CallId, Refused<OnUnsubscribed<U, F>>> {
        let Some(rc) = shared(lp) else {
            return Err((not_attached(), done));
        };
        let mut guard = rc.borrow_mut();
        let d = &mut *guard;
        match d.core.unsubscribe_start(lp, &mut d.out, session, sub) {
            Ok(call) => {
                d.waiters.insert(call, Waiter::Unsubscribe(done));
                d.settle(lp, session.0);
                Ok(call)
            }
            Err(e) => Err((e, done)),
        }
    }

    fn queue_bulk<P: Serialize + ?Sized>(
        lp: &mut ClientLoop<U, F>,
        session: SessionId,
        method: &str,
        args: &P,
        done: OnResult<U, F>,
    ) -> Result<BulkTicket, Refused<OnResult<U, F>>> {
        let Some(rc) = shared(lp) else {
            return Err((not_attached(), done));
        };
        let mut d = rc.borrow_mut();
        match d.core.queue_bulk(session, method, args) {
            Ok(ticket) => {
                d.bulk.insert(ticket, done);
                d.rearm_tick(lp);
                Ok(ticket)
            }
            Err(e) => Err((e, done)),
        }
    }

    fn flush_bulk(lp: &mut ClientLoop<U, F>) {
        let Some(rc) = shared(lp) else {
            return;
        };
        let mut guard = rc.borrow_mut();
        let d = &mut *guard;
        d.core.flush_bulk_now(lp, &mut d.out);
        d.rearm_all(lp);
        d.rearm_tick(lp);
        d.schedule_drain(lp);
    }

    fn close(lp: &mut ClientLoop<U, F>, session: SessionId) {
        let Some(rc) = shared(lp) else {
            return;
        };
        let mut guard = rc.borrow_mut();
        let d = &mut *guard;
        // Ahead of what the close itself reports, which then finds the session gone.
        if d.sessions.get(&session.0).is_some_and(|slot| slot.open.is_some()) {
            d.out.push_back(ApiEvent::SessionFailed {
                session,
                error: ApiError::Closed {
                    reason: "the session was closed before it was ready".into(),
                },
            });
        }
        d.core.close(lp, &mut d.out, session);
        d.settle(lp, session.0);
    }

    fn is_open(lp: &ClientLoop<U, F>, session: SessionId) -> bool {
        shared(lp).is_some_and(|rc| {
            let d = rc.borrow();
            d.sessions.contains_key(&session.0) && d.core.is_open(session)
        })
    }

    /// Set `session`'s event handler, and drop the one it replaces, or `handler` when the session is gone, once the
    /// driver is free.
    fn set_on_event(lp: &mut ClientLoop<U, F>, session: SessionId, handler: OnEvent<U, F>) {
        let Some(rc) = shared(lp) else {
            return;
        };
        let spare = {
            let mut d = rc.borrow_mut();
            match d.sessions.get_mut(&session.0) {
                Some(slot) => slot.on_event.replace(handler),
                None => Some(handler),
            }
        };
        drop(spare);
    }

    /// Set `session`'s close handler, as [`set_on_event`](Self::set_on_event) sets its event handler. A handler for a
    /// session that has ended already runs from a timer of no delay, so that one set too late still runs once.
    fn set_on_closed(lp: &mut ClientLoop<U, F>, session: SessionId, handler: OnClosed<U, F>) {
        let (spare, late) = match shared(lp) {
            Some(rc) => match rc.borrow_mut().sessions.get_mut(&session.0) {
                Some(slot) => (slot.on_closed.replace(handler), None),
                None => (None, Some((handler, "the session is not open".to_owned()))),
            },
            None => (None, Some((handler, NOT_ATTACHED.to_owned()))),
        };
        drop(spare);
        if let Some((handler, reason)) = late {
            lp.timer(Duration::ZERO, move |lp| handler(lp, reason));
        }
    }

    /// The dial of a session's connection, which `conn` names, ended.
    fn on_dialed(lp: &mut ClientLoop<U, F>, conn: Option<ConnId>, up: Result<ConnId, Errno>) {
        if let Some(rc) = shared(lp) {
            let mut guard = rc.borrow_mut();
            let d = &mut *guard;
            match (up, conn) {
                (Ok(conn), _) => {
                    d.core.on_connected(lp, &mut d.out, conn);
                    d.rearm(lp, conn);
                }
                (Err(err), Some(conn)) => {
                    d.core.on_connect_failed(&mut d.out, conn, err.into());
                    d.rearm(lp, conn);
                }
                (Err(_), None) => {}
            }
        }
        Self::drain(lp);
    }

    fn on_message(lp: &mut ClientLoop<U, F>, conn: ConnId, mut message: Message) {
        if let Some(rc) = shared(lp) {
            let mut guard = rc.borrow_mut();
            let d = &mut *guard;
            d.core
                .on_frame(lp, &mut d.out, conn, &message.header, message.body.take());
            // A `-32000` arms its backoff here, since nothing else gives it a clock.
            d.core.expire_one(lp, &mut d.out, conn, Instant::now());
            d.rearm(lp, conn);
        }
        Self::drain(lp);
    }

    fn on_close(lp: &mut ClientLoop<U, F>, conn: ConnId, reason: CloseReason) {
        if let Some(rc) = shared(lp) {
            let mut guard = rc.borrow_mut();
            let d = &mut *guard;
            d.core.on_closed(lp, &mut d.out, conn, reason);
            d.rearm(lp, conn);
        }
        Self::drain(lp);
    }

    fn on_deadline(lp: &mut ClientLoop<U, F>, conn: ConnId) {
        if let Some(rc) = shared(lp) {
            let mut guard = rc.borrow_mut();
            let d = &mut *guard;
            d.deadlines.remove(&conn);
            d.core.expire_one(lp, &mut d.out, conn, Instant::now());
            d.rearm(lp, conn);
        }
        Self::drain(lp);
    }

    /// The open of `conn`'s session ran out of time. A session still dialing is dropped, and the connection that its
    /// dial opens later is closed as one that no session serves.
    fn on_open_timeout(lp: &mut ClientLoop<U, F>, conn: ConnId) {
        if let Some(rc) = shared(lp) {
            let mut guard = rc.borrow_mut();
            let d = &mut *guard;
            let open = d.sessions.get_mut(&conn).is_some_and(|slot| {
                slot.open_timer = None;
                slot.open.is_some()
            });
            if open {
                let session = SessionId(conn);
                d.out.push_back(ApiEvent::SessionFailed {
                    session,
                    error: ApiError::Timeout,
                });
                d.core.close(lp, &mut d.out, session);
                d.rearm(lp, conn);
            }
        }
        Self::drain(lp);
    }

    fn on_tick(lp: &mut ClientLoop<U, F>) {
        if let Some(rc) = shared(lp) {
            let mut guard = rc.borrow_mut();
            let d = &mut *guard;
            d.tick = None;
            if d.core.bulk_tick_due(Instant::now()) {
                d.core.flush_bulk_now(lp, &mut d.out);
                d.rearm_all(lp);
            }
            d.rearm_tick(lp);
        }
        Self::drain(lp);
    }

    fn on_drain(lp: &mut ClientLoop<U, F>) {
        if let Some(rc) = shared(lp) {
            rc.borrow_mut().drain_armed = false;
        }
        Self::drain(lp);
    }

    /// After an operation on `conn`'s session, set its timer and have a timer deliver what the operation reported.
    fn settle(&mut self, lp: &mut ClientLoop<U, F>, conn: ConnId) {
        self.rearm(lp, conn);
        self.schedule_drain(lp);
    }

    /// Set `conn`'s timer at its session's next deadline, or cancel it when the session has none.
    fn rearm(&mut self, lp: &mut ClientLoop<U, F>, conn: ConnId) {
        let want = self.core.next_deadline_of(conn);
        if self.deadlines.get(&conn).map(|&(_, at)| at) == want {
            return;
        }
        if let Some((timer, _)) = self.deadlines.remove(&conn) {
            lp.cancel_timer(timer);
        }
        if let Some(at) = want {
            let timer = lp.timer(at.saturating_duration_since(Instant::now()), move |lp| {
                Self::on_deadline(lp, conn);
            });
            self.deadlines.insert(conn, (timer, at));
        }
    }

    /// [`rearm`](Self::rearm) every session, after a flush that may have sent on any of them.
    fn rearm_all(&mut self, lp: &mut ClientLoop<U, F>) {
        let conns: Vec<ConnId> = self.sessions.keys().chain(self.deadlines.keys()).copied().collect();
        for conn in conns {
            self.rearm(lp, conn);
        }
    }

    /// Set the bulk tick's timer while items are queued, and cancel it when none are. A timer set for later than the
    /// tick is set again, and one set for earlier finds the tick not due and sets itself again when it fires.
    fn rearm_tick(&mut self, lp: &mut ClientLoop<U, F>) {
        match (self.core.next_tick(Instant::now()), self.tick) {
            (None, Some((timer, _))) => {
                lp.cancel_timer(timer);
                self.tick = None;
            }
            (Some(at), armed) if armed.is_none_or(|(_, set)| at < set) => {
                if let Some((timer, _)) = armed {
                    lp.cancel_timer(timer);
                }
                // A tick of zero would otherwise fire on every turn while its items wait on a session that is not
                // ready, as the pump's own wait is floored too.
                let after = at.saturating_duration_since(Instant::now()).max(MIN_TICK_DELAY);
                let timer = lp.timer(after, Self::on_tick);
                self.tick = Some((timer, at));
            }
            _ => {}
        }
    }

    /// Have a timer of no delay deliver what an operation left in `out`, since the operation's caller may hold a borrow
    /// that a callback takes.
    fn schedule_drain(&mut self, lp: &mut ClientLoop<U, F>) {
        if !self.out.is_empty() && !self.drain_armed {
            self.drain_armed = true;
            lp.timer(Duration::ZERO, Self::on_drain);
        }
    }

    /// Deliver every event in `out`, one at a time, with the driver free while each callback runs. A callback that
    /// panics leaves the rest to a timer of no delay.
    fn drain(lp: &mut ClientLoop<U, F>) {
        let Some(rc) = shared(lp) else {
            return;
        };
        loop {
            let routed = {
                let mut d = rc.borrow_mut();
                let Some(event) = d.out.pop_front() else {
                    break;
                };
                d.route(lp, event)
            };
            if let Err(panic) = panic::catch_unwind(AssertUnwindSafe(|| routed.run(lp, &rc))) {
                if let Ok(mut d) = rc.try_borrow_mut() {
                    d.schedule_drain(lp);
                }
                panic::resume_unwind(panic);
            }
        }
    }

    /// Take the callbacks that `event` answers out of the driver.
    fn route(&mut self, lp: &mut ClientLoop<U, F>, event: ApiEvent) -> Routed<U, F> {
        let mut routed = Routed {
            run: None,
            slot: None,
            subs: Vec::new(),
        };
        match event {
            ApiEvent::SessionReady(session) => {
                if let Some(slot) = self.sessions.get_mut(&session.0) {
                    if let Some(timer) = slot.open_timer.take() {
                        lp.cancel_timer(timer);
                    }
                    routed.run = slot.open.take().map(|done| Delivery::Open(done, Ok(session)));
                }
            }
            // A session that never became ready reports to its open alone, and its other handlers drop unrun. A failure
            // that an operation queued behind the session's readiness finds its open answered, and the session then
            // closes as a ready one does.
            ApiEvent::SessionFailed { session, error } => {
                if self.sessions.get(&session.0).is_some_and(|slot| slot.open.is_some())
                    && let Some(mut slot) = self.end(lp, session.0, &mut routed)
                {
                    routed.run = slot.open.take().map(|done| Delivery::Open(done, Err(error)));
                    routed.slot = Some(slot);
                }
            }
            ApiEvent::SessionClosed { session, reason } => {
                if let Some(mut slot) = self.end(lp, session.0, &mut routed) {
                    routed.run = match slot.open.take() {
                        Some(done) => Some(Delivery::Open(done, Err(ApiError::Closed { reason }))),
                        None => slot.on_closed.take().map(|done| Delivery::Closed(done, reason)),
                    };
                    routed.slot = Some(slot);
                }
            }
            ApiEvent::CallDone { call, result } => match self.waiters.remove(&call) {
                Some(Waiter::Call(done)) => routed.run = Some(Delivery::Result(done, result)),
                Some(Waiter::Subscribe(done)) => {
                    routed.subs = self.take_subs(|s| s.call == call);
                    let failed = result.and(Err(ApiError::Protocol("core.subscribe answered with no subscription")));
                    routed.run = Some(Delivery::Subscribed(done, failed));
                }
                Some(Waiter::Unsubscribe(done)) => {
                    routed.run = Some(Delivery::Unsubscribed(done, result.map(drop)));
                }
                None => {}
            },
            ApiEvent::SubscriptionReady { call, sub } => {
                if let Some(entry) = self.subs.iter_mut().find(|s| s.call == call) {
                    entry.sub = Some(sub);
                }
                if let Some(Waiter::Subscribe(done)) = self.waiters.remove(&call) {
                    routed.run = Some(Delivery::Subscribed(done, Ok(sub)));
                }
            }
            ApiEvent::Unsubscribed { call, sub } => {
                routed.subs = self.take_subs(|s| s.sub == Some(sub));
                if let Some(Waiter::Unsubscribe(done)) = self.waiters.remove(&call) {
                    routed.run = Some(Delivery::Unsubscribed(done, Ok(())));
                }
            }
            // A pending subscription takes updates too, since an event source sends its first state before the
            // subscribe's answer. An update that came while the server subscription to its collection was ending is
            // that subscription's, so only an answered subscription takes it.
            ApiEvent::CollectionUpdate { session, update } => {
                let handlers: Vec<(CallId, OnUpdate<U, F>)> = self
                    .subs
                    .iter_mut()
                    .filter(|s| s.conn == session.0 && (s.collection == update.collection || s.collection == "*"))
                    .filter(|s| s.sub.is_some() || !update.ending)
                    .filter_map(|s| s.on_update.take().map(|handler| (s.call, handler)))
                    .collect();
                routed.run = if handlers.is_empty() {
                    self.for_handler(ApiEvent::CollectionUpdate { session, update })
                } else {
                    Some(Delivery::Updates(handlers, update))
                };
            }
            // The server ends what it has answered, as the session forgets it. The session has failed the subscribes
            // still in flight for the collection already.
            ApiEvent::SubscriptionEnded {
                session,
                collection,
                error,
            } => {
                routed.subs = self.take_subs(|s| s.conn == session.0 && s.sub.is_some() && s.collection == collection);
                routed.run = self.for_handler(ApiEvent::SubscriptionEnded {
                    session,
                    collection,
                    error,
                });
            }
            event @ (ApiEvent::Notification { .. } | ApiEvent::ServerError { .. }) => {
                routed.run = self.for_handler(event);
            }
            ApiEvent::BulkItemDone { ticket, result } => {
                routed.run = self.bulk.remove(&ticket).map(|done| Delivery::Result(done, result));
            }
            // Each item's own answer follows, so the batch's departure has no one to tell.
            ApiEvent::BulkFlushed { .. } => {}
        }
        routed
    }

    /// Forget the session of `conn`, whose failure or close is being reported, and return what the driver kept for it.
    fn end(&mut self, lp: &mut ClientLoop<U, F>, conn: ConnId, routed: &mut Routed<U, F>) -> Option<Slot<U, F>> {
        routed.subs = self.take_subs(|s| s.conn == conn);
        let mut slot = self.sessions.remove(&conn)?;
        if let Some(timer) = slot.open_timer.take() {
            lp.cancel_timer(timer);
        }
        Some(slot)
    }

    fn take_subs(&mut self, mut ended: impl FnMut(&Sub<U, F>) -> bool) -> Vec<Sub<U, F>> {
        self.subs.extract_if(.., |s| ended(s)).collect()
    }

    /// The delivery of a session-level `event` to its session's handler, or `None` when it has none and the event
    /// drops.
    fn for_handler(&mut self, event: ApiEvent) -> Option<Delivery<U, F>> {
        let session = match &event {
            ApiEvent::CollectionUpdate { session, .. }
            | ApiEvent::SubscriptionEnded { session, .. }
            | ApiEvent::Notification { session, .. }
            | ApiEvent::ServerError { session, .. } => *session,
            _ => return None,
        };
        let handler = self.sessions.get_mut(&session.0)?.on_event.take()?;
        Some(Delivery::Event(session.0, handler, event))
    }
}

impl<U, F> Routed<U, F>
where
    U: ApiConn,
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    /// Drop what the event ended, then run the callback with the driver free. A panic in a drop neither stops the
    /// callback nor loses a handler that it carries, and the callback's own panic goes on first.
    fn run(self, lp: &mut ClientLoop<U, F>, rc: &Shared<U, F>) {
        let Routed { run, slot, subs } = self;
        let dropped = panic::catch_unwind(AssertUnwindSafe(move || drop((slot, subs))));
        let delivered = panic::catch_unwind(AssertUnwindSafe(|| Self::deliver(run, lp, rc)));
        for outcome in [delivered, dropped] {
            if let Err(panic) = outcome {
                panic::resume_unwind(panic);
            }
        }
    }

    /// Run the callback, and give a handler back to the driver unless the callback replaced it or its session or
    /// subscription ended meanwhile. A handler goes back when it panics too. Every handler of an update hears it before
    /// the first panic goes on.
    fn deliver(run: Option<Delivery<U, F>>, lp: &mut ClientLoop<U, F>, rc: &Shared<U, F>) {
        let Some(run) = run else {
            return;
        };
        match run {
            Delivery::Open(done, result) => done(lp, result),
            Delivery::Result(done, result) => done(lp, result),
            Delivery::Subscribed(done, result) => done(lp, result),
            Delivery::Unsubscribed(done, result) => done(lp, result),
            Delivery::Closed(done, reason) => done(lp, reason),
            Delivery::Event(conn, mut handler, event) => {
                let ran = panic::catch_unwind(AssertUnwindSafe(|| handler(lp, event)));
                let spare = match rc.borrow_mut().sessions.get_mut(&conn) {
                    Some(slot) if slot.on_event.is_none() => slot.on_event.replace(handler),
                    _ => Some(handler),
                };
                drop(spare);
                if let Err(panic) = ran {
                    panic::resume_unwind(panic);
                }
            }
            Delivery::Updates(handlers, update) => {
                let mut update = Some(update);
                let last = handlers.len() - 1;
                let mut first_panic = None;
                for (i, (call, mut handler)) in handlers.into_iter().enumerate() {
                    let this = if i == last { update.take() } else { update.clone() };
                    let this = this.expect("the last handler takes the update");
                    let ran = panic::catch_unwind(AssertUnwindSafe(|| handler(lp, this)));
                    let spare = match rc.borrow_mut().subs.iter_mut().find(|s| s.call == call) {
                        Some(sub) if sub.on_update.is_none() => sub.on_update.replace(handler),
                        _ => Some(handler),
                    };
                    drop(spare);
                    if let Err(panic) = ran {
                        first_panic.get_or_insert(panic);
                    }
                }
                if let Some(panic) = first_panic {
                    panic::resume_unwind(panic);
                }
            }
        }
    }
}

/// The API client's operations on a loop that it is [attached](attach) to.
///
/// Each callback runs on the loop thread with the loop, once, after the operation that took it has returned. A
/// callback that the loop drops unrun, because the loop went first, drops what it captured. Each operation has a future
/// form, which a task of the loop or any other executor on the loop thread polls, that resolves with what the callback
/// would have been given.
/// On a loop with no client attached each operation is refused with [`ApiError::Closed`]. It is sealed, so that
/// operations can be added to it. [`ClientLoop`] is its only implementation.
pub trait ApiLoopExt: sealed::Sealed {
    /// Open a session: the dial, under [`SessionOpts::personality`] when it names one, the upgrade and the setup.
    /// `done` runs once with the session when it is ready, or with why it never became ready.
    ///
    /// [`ApiConfig::connect_timeout`] bounds the open, or [`ApiConfig::pinned_connect_timeout`] on an endpoint that
    /// pins an API version, and past it the open fails with [`ApiError::Timeout`]. A call on the session before it is
    /// ready is refused with [`ApiError::Closed`].
    ///
    /// # Errors
    ///
    /// [`ApiError::Io`] when the dial cannot start, `WouldBlock` among them at [`ApiConfig::max_sessions`] or when the
    /// loop's pool is full. `done` does not run.
    fn api_open(
        &mut self,
        opts: SessionOpts,
        done: impl FnOnce(&mut Self, Result<SessionId, ApiError>) + 'static,
    ) -> Result<SessionId, ApiError>;

    /// [`api_open`](Self::api_open) as a future, which resolves with a refusal at once. Dropping the future before it
    /// resolves closes the session.
    fn api_open_fut(&mut self, opts: SessionOpts) -> OpenFuture;

    /// Call `method` on `session` and run `done` once with the result, or with why there is none. `params` must
    /// serialize to a JSON Array ([`params!`](crate::params) builds one). Calls past the session's concurrency budget
    /// queue and go out as earlier answers land, and [`ApiConfig::call_timeout`] bounds each.
    ///
    /// # Errors
    ///
    /// The refusals of [`ApiClient::call_start`](crate::ApiClient::call_start). `done` does not run.
    fn api_call<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        params: &P,
        done: impl FnOnce(&mut Self, Result<OwnedResult, ApiError>) + 'static,
    ) -> Result<CallId, ApiError>;

    /// [`api_call`](Self::api_call) as a future, which resolves with a refusal at once.
    fn api_call_fut<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        params: &P,
    ) -> ApiFuture<OwnedResult>;

    /// Subscribe to `collection` (`core.subscribe`), and run `on_update` with each update for it on `session` until the
    /// subscription ends. `done` runs once with the subscription, or with why it failed. `"*"` subscribes to every
    /// collection.
    ///
    /// The updates of an event source's first state come before `done` runs. The session's
    /// [event handler](Self::api_on_event) hears when the server ends the subscription.
    ///
    /// Avoid two subscriptions to one collection on one session. They share one subscription on the server, which
    /// sends each update once, and each handler hears it once. The later one misses the first state that some event
    /// sources send a new subscription. One handler that passes each update on to the parts of a program that want it
    /// misses nothing.
    ///
    /// # Errors
    ///
    /// The refusals of [`ApiClient::subscribe_start`](crate::ApiClient::subscribe_start). Neither callback runs.
    fn api_subscribe(
        &mut self,
        session: SessionId,
        collection: &str,
        on_update: impl FnMut(&mut Self, CollectionUpdate) + 'static,
        done: impl FnOnce(&mut Self, Result<SubscriptionId, ApiError>) + 'static,
    ) -> Result<CallId, ApiError>;

    /// [`api_subscribe`](Self::api_subscribe) as a future, which resolves with a refusal at once. Dropping the future
    /// before it resolves ends the subscription once the server has answered.
    fn api_subscribe_fut(
        &mut self,
        session: SessionId,
        collection: &str,
        on_update: impl FnMut(&mut Self, CollectionUpdate) + 'static,
    ) -> ApiFuture<SubscriptionId>;

    /// End `sub`, whose handler hears no more updates once `done` runs. The last subscription of its session to its
    /// collection ends the server's with `core.unsubscribe`. One that times out keeps its handler until the server's
    /// late answer ends the subscription.
    ///
    /// # Errors
    ///
    /// The refusals of [`ApiClient::unsubscribe_start`](crate::ApiClient::unsubscribe_start). `done` does not run.
    fn api_unsubscribe(
        &mut self,
        session: SessionId,
        sub: SubscriptionId,
        done: impl FnOnce(&mut Self, Result<(), ApiError>) + 'static,
    ) -> Result<CallId, ApiError>;

    /// [`api_unsubscribe`](Self::api_unsubscribe) as a future, which resolves with a refusal at once.
    fn api_unsubscribe_fut(&mut self, session: SessionId, sub: SubscriptionId) -> ApiFuture<()>;

    /// Queue one call of `method` for the deferred `core.bulk` path, as
    /// [`ApiClient::queue_bulk`](crate::ApiClient::queue_bulk) does, and run `done` once with its own result. The bulk
    /// tick ([`ApiConfig::bulk_tick`]) sends what is queued.
    ///
    /// # Errors
    ///
    /// The refusals of [`ApiClient::queue_bulk`](crate::ApiClient::queue_bulk). `done` does not run.
    fn api_queue_bulk<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        args: &P,
        done: impl FnOnce(&mut Self, Result<OwnedResult, ApiError>) + 'static,
    ) -> Result<BulkTicket, ApiError>;

    /// [`api_queue_bulk`](Self::api_queue_bulk) as a future, which resolves with a refusal at once.
    fn api_queue_bulk_fut<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        args: &P,
    ) -> ApiFuture<OwnedResult>;

    /// Send what is queued for `core.bulk` now rather than at the next tick.
    fn api_flush_bulk(&mut self);

    /// Close `session` with the WebSocket close handshake. Its calls still pending fail with [`ApiError::Closed`], and
    /// then its [close handler](Self::api_on_closed) runs. An open not yet answered fails with [`ApiError::Closed`],
    /// and a session whose upgrade is still unanswered closes at once, with no handshake.
    fn api_close(&mut self, session: SessionId);

    /// Whether `session` is live, from its open until its failure or its close is reported.
    fn api_is_open(&self, session: SessionId) -> bool;

    /// Run `handler` with each of `session`'s events that no other callback takes, until the session ends. These are
    /// its notifications ([`ApiEvent::Notification`]), the server's errors that name no call
    /// ([`ApiEvent::ServerError`]), the ends of its subscriptions ([`ApiEvent::SubscriptionEnded`]) and the updates
    /// that no subscription of its takes ([`ApiEvent::CollectionUpdate`]). It replaces the session's earlier handler.
    /// An event that arrives with no handler set is dropped.
    fn api_on_event(&mut self, session: SessionId, handler: impl FnMut(&mut Self, ApiEvent) + 'static);

    /// Run `handler` with the reason once `session` closes, after its pending calls have failed. It replaces the
    /// session's earlier handler. A session that never became ready reports to its open instead, and drops this
    /// handler unrun. A session that has ended already runs it at the loop's next turn, with the reason "the session is
    /// not open".
    fn api_on_closed(&mut self, session: SessionId, handler: impl FnOnce(&mut Self, String) + 'static);
}

mod sealed {
    pub trait Sealed {}
}

impl<U, F> sealed::Sealed for ClientLoop<U, F> where F: FnMut(&[u8], &mut U) -> Framing {}

impl<U, F> ApiLoopExt for ClientLoop<U, F>
where
    U: ApiConn,
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    fn api_open(
        &mut self,
        opts: SessionOpts,
        done: impl FnOnce(&mut Self, Result<SessionId, ApiError>) + 'static,
    ) -> Result<SessionId, ApiError> {
        Driver::open(self, opts, Box::new(done)).map_err(|(e, _)| e)
    }

    fn api_open_fut(&mut self, opts: SessionOpts) -> OpenFuture {
        let (settle, settled) = oneshot();
        match self.api_open(opts, move |_, result| settle.settle(result)) {
            Ok(session) => {
                let handle = self.handle();
                OpenFuture::waiting(session, settled, move |session| {
                    let _ = handle.submit(move |lp| lp.api_close(session));
                })
            }
            Err(e) => OpenFuture::refused(e),
        }
    }

    fn api_call<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        params: &P,
        done: impl FnOnce(&mut Self, Result<OwnedResult, ApiError>) + 'static,
    ) -> Result<CallId, ApiError> {
        Driver::call(self, session, method, params, Box::new(done)).map_err(|(e, _)| e)
    }

    fn api_call_fut<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        params: &P,
    ) -> ApiFuture<OwnedResult> {
        let (settle, settled) = oneshot();
        match self.api_call(session, method, params, move |_, result| settle.settle(result)) {
            Ok(_) => ApiFuture::waiting(settled),
            Err(e) => ApiFuture::refused(e),
        }
    }

    fn api_subscribe(
        &mut self,
        session: SessionId,
        collection: &str,
        on_update: impl FnMut(&mut Self, CollectionUpdate) + 'static,
        done: impl FnOnce(&mut Self, Result<SubscriptionId, ApiError>) + 'static,
    ) -> Result<CallId, ApiError> {
        Driver::subscribe(self, session, collection, Box::new(on_update), Box::new(done)).map_err(|(e, _)| e)
    }

    fn api_subscribe_fut(
        &mut self,
        session: SessionId,
        collection: &str,
        on_update: impl FnMut(&mut Self, CollectionUpdate) + 'static,
    ) -> ApiFuture<SubscriptionId> {
        let (settle, settled) = oneshot();
        // A subscription whose future went first, or drops it untaken, has nobody to end it.
        let subscribed = self.api_subscribe(session, collection, on_update, move |lp, result| {
            if let Err(Ok(sub)) = settle.try_settle(result) {
                let _ = lp.api_unsubscribe(session, sub, |_, _| {});
            }
        });
        match subscribed {
            Ok(_) => {
                let handle = self.handle();
                ApiFuture::waiting(settled).undone_by(move |sub| {
                    let _ = handle.submit(move |lp| {
                        let _ = lp.api_unsubscribe(session, sub, |_, _| {});
                    });
                })
            }
            Err(e) => ApiFuture::refused(e),
        }
    }

    fn api_unsubscribe(
        &mut self,
        session: SessionId,
        sub: SubscriptionId,
        done: impl FnOnce(&mut Self, Result<(), ApiError>) + 'static,
    ) -> Result<CallId, ApiError> {
        Driver::unsubscribe(self, session, sub, Box::new(done)).map_err(|(e, _)| e)
    }

    fn api_unsubscribe_fut(&mut self, session: SessionId, sub: SubscriptionId) -> ApiFuture<()> {
        let (settle, settled) = oneshot();
        match self.api_unsubscribe(session, sub, move |_, result| settle.settle(result)) {
            Ok(_) => ApiFuture::waiting(settled),
            Err(e) => ApiFuture::refused(e),
        }
    }

    fn api_queue_bulk<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        args: &P,
        done: impl FnOnce(&mut Self, Result<OwnedResult, ApiError>) + 'static,
    ) -> Result<BulkTicket, ApiError> {
        Driver::queue_bulk(self, session, method, args, Box::new(done)).map_err(|(e, _)| e)
    }

    fn api_queue_bulk_fut<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        args: &P,
    ) -> ApiFuture<OwnedResult> {
        let (settle, settled) = oneshot();
        match self.api_queue_bulk(session, method, args, move |_, result| settle.settle(result)) {
            Ok(_) => ApiFuture::waiting(settled),
            Err(e) => ApiFuture::refused(e),
        }
    }

    fn api_flush_bulk(&mut self) {
        Driver::flush_bulk(self);
    }

    fn api_close(&mut self, session: SessionId) {
        Driver::close(self, session);
    }

    fn api_is_open(&self, session: SessionId) -> bool {
        Driver::is_open(self, session)
    }

    fn api_on_event(&mut self, session: SessionId, handler: impl FnMut(&mut Self, ApiEvent) + 'static) {
        Driver::set_on_event(self, session, Box::new(handler));
    }

    fn api_on_closed(&mut self, session: SessionId, handler: impl FnOnce(&mut Self, String) + 'static) {
        Driver::set_on_closed(self, session, Box::new(handler));
    }
}
