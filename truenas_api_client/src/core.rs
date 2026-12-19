//! The sessions of one client and their deferred queues, apart from the connections that carry them.
//!
//! [`ApiCore`] feeds each session what its connection reports and carries out the session's [`Act`]s, sending through a
//! [`Transport`] and appending [`ApiEvent`]s to the queue that its driver passes in. The driver owns the connections
//! and decides when the core runs.

use crate::bulk::BulkQueue;
use crate::config::{ApiConfig, SessionOpts};
use crate::error::{ApiError, CallError};
use crate::session::{Act, Kind, Phase, Session};
use crate::{ApiEvent, BulkTicket, CallId, Framer, OwnedResult, SessionId, SubscriptionId, array_params, deadline_in};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::time::Instant;
use truenas_ros::net::CloseReason;
use truenas_ros::net::client::{Client, ConnId};
use truenas_ros::ws::{self, WsState};

/// The connections that a core runs on, as its driver provides them.
pub(crate) trait Transport {
    /// Queue `frame` on `conn` with nothing on the transport waiting for an answer, since the JSON-RPC id is the only
    /// correlator.
    fn send(&mut self, conn: ConnId, frame: Vec<u8>) -> io::Result<()>;

    /// Close `conn` once what is queued on it has gone.
    fn close(&mut self, conn: ConnId);

    /// Close `conn` at once and drop what is queued on it.
    fn close_now(&mut self, conn: ConnId);
}

impl Transport for Client<WsState, Framer> {
    fn send(&mut self, conn: ConnId, frame: Vec<u8>) -> io::Result<()> {
        self.send_oneway(conn, frame)
    }

    fn close(&mut self, conn: ConnId) {
        Client::close(self, conn);
    }

    fn close_now(&mut self, conn: ConnId) {
        Client::close_now(self, conn);
    }
}

/// One client's sessions, their deferred queues and the ids they share.
pub(crate) struct ApiCore {
    cfg: ApiConfig,
    sessions: HashMap<ConnId, Session>,
    next_call: u64,
    next_sub: u64,
    /// The deferred bulk queues, one per session, in first-queued order for a deterministic flush. At most
    /// `max_sessions` long, so a linear lookup is cheap.
    bulk: Vec<(ConnId, BulkQueue)>,
    /// core.bulk calls in flight, each mapped to what it carries, so the batch's array result fans back out to per-item
    /// events.
    bulk_carriers: HashMap<CallId, (String, Vec<BulkTicket>)>,
    next_ticket: u64,
    /// When the deferred queue last flushed, for the tick clock.
    last_tick: Option<Instant>,
}

impl ApiCore {
    pub(crate) fn new(cfg: ApiConfig) -> ApiCore {
        ApiCore {
            cfg,
            sessions: HashMap::new(),
            next_call: 1,
            next_sub: 1,
            bulk: Vec::new(),
            bulk_carriers: HashMap::new(),
            next_ticket: 1,
            last_tick: None,
        }
    }

    pub(crate) fn config(&self) -> &ApiConfig {
        &self.cfg
    }

    /// Start a session on `conn`, which its driver has begun to dial.
    pub(crate) fn add_session(&mut self, conn: ConnId, opts: &SessionOpts) -> SessionId {
        self.sessions.insert(
            conn,
            Session::new(
                ws::ws_key(),
                opts.legacy_jobs,
                opts.max_outbound_bytes,
                self.cfg.max_message_bytes,
                self.cfg.max_queued_calls,
                self.cfg.max_queued_bytes,
            ),
        );
        SessionId(conn)
    }

    /// Whether `session` is still known (not yet closed).
    pub(crate) fn is_open(&self, session: SessionId) -> bool {
        self.sessions.contains_key(&session.0)
    }

    /// Submit one caller's call. `params` must serialize to a JSON Array.
    pub(crate) fn call_start<P: Serialize + ?Sized>(
        &mut self,
        t: &mut impl Transport,
        out: &mut VecDeque<ApiEvent>,
        session: SessionId,
        method: &str,
        params: &P,
    ) -> Result<CallId, ApiError> {
        let raw = array_params(params)?;
        let call = self.mint_call();
        let acts = self.submit(session, call, Kind::User, method, &raw)?;
        self.apply(t, out, session.0, acts);
        Ok(call)
    }

    /// Subscribe to `collection` with `core.subscribe`.
    pub(crate) fn subscribe_start(
        &mut self,
        t: &mut impl Transport,
        out: &mut VecDeque<ApiEvent>,
        session: SessionId,
        collection: &str,
    ) -> Result<CallId, ApiError> {
        let raw = array_params(&[collection])?;
        let call = self.mint_call();
        let sub = SubscriptionId(self.next_sub);
        self.next_sub += 1;
        let kind = Kind::Subscribe {
            collection: collection.to_owned(),
            sub,
        };
        let acts = self.submit(session, call, kind, "core.subscribe", &raw)?;
        self.apply(t, out, session.0, acts);
        Ok(call)
    }

    /// Tear down `sub` with `core.unsubscribe` and the ident that the server issued.
    pub(crate) fn unsubscribe_start(
        &mut self,
        t: &mut impl Transport,
        out: &mut VecDeque<ApiEvent>,
        session: SessionId,
        sub: SubscriptionId,
    ) -> Result<CallId, ApiError> {
        let call = self.mint_call();
        let deadline = deadline_in(self.cfg.call_timeout);
        let acts = {
            let sess = self.session_mut(session)?;
            // This call reaches `Act::Send` through `submit`, past the backlog's phase gate, so without this guard a
            // call after `close()` would put a data frame behind our Close (RFC 6455 §5.5.1).
            if !matches!(sess.phase, Phase::Open) {
                return Err(ApiError::Closed {
                    reason: "session is not open".into(),
                });
            }
            let Some(ident) = sess.sub_ident(sub) else {
                return Err(ApiError::UnknownSession);
            };
            let raw = array_params(&[ident])?;
            sess.submit(call, Kind::Unsubscribe { sub }, "core.unsubscribe", &raw, deadline)?
        };
        self.apply(t, out, session.0, acts);
        Ok(call)
    }

    /// Account `call` on `session`, refused unless the session is open, and return the acts that send it.
    fn submit(
        &mut self,
        session: SessionId,
        call: CallId,
        kind: Kind,
        method: &str,
        raw: &RawValue,
    ) -> Result<Vec<Act>, ApiError> {
        let deadline = deadline_in(self.cfg.call_timeout);
        let sess = self.session_mut(session)?;
        if !matches!(sess.phase, Phase::Open) {
            return Err(ApiError::Closed {
                reason: "session is not open".into(),
            });
        }
        sess.submit(call, kind, method, raw, deadline)
    }

    /// Queue one call of `method` for the deferred `core.bulk` path on `session`.
    pub(crate) fn queue_bulk<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        args: &P,
    ) -> Result<BulkTicket, ApiError> {
        // The session must exist so a flush has somewhere to go; the credential check is middlewared's, per item.
        if !self.sessions.contains_key(&session.0) {
            return Err(ApiError::UnknownSession);
        }
        let raw = array_params(args)?;
        // Both caps are client-wide, charged against every session's queue together.
        let cap = self.cfg.max_queued_bulk_items;
        let queued: usize = self.bulk.iter().map(|(_, q)| q.len()).sum();
        if queued >= cap {
            return Err(ApiError::QueueFull {
                queue: "the deferred bulk queue, in items",
                cap,
            });
        }
        let bytes_cap = self.cfg.max_queued_bulk_bytes;
        let queued_bytes: usize = self.bulk.iter().map(|(_, q)| q.bytes()).sum();
        if queued_bytes.saturating_add(raw.get().len()) > bytes_cap {
            return Err(ApiError::QueueFull {
                queue: "the deferred bulk queue, in bytes",
                cap: bytes_cap,
            });
        }
        let ticket = BulkTicket(self.next_ticket);
        self.next_ticket += 1;
        let queue = match self.bulk.iter_mut().find(|(id, _)| *id == session.0) {
            Some((_, q)) => q,
            None => {
                self.bulk.push((session.0, BulkQueue::default()));
                &mut self.bulk.last_mut().expect("just pushed").1
            }
        };
        // The cap was charged client-wide just above, so the per-queue bound is not the one that governs here.
        queue.enqueue(ticket, method, raw, usize::MAX)?;
        Ok(ticket)
    }

    /// Begin closing `session` with the WebSocket close handshake. A session whose upgrade is unanswered, still dialing
    /// or awaiting its `101`, ends at once instead, since nothing may follow the upgrade request before its answer (RFC
    /// 6455 §4.1), and a head that arrives later finds no session.
    pub(crate) fn close(&mut self, t: &mut impl Transport, out: &mut VecDeque<ApiEvent>, session: SessionId) {
        let Some(sess) = self.sessions.get_mut(&session.0) else {
            return;
        };
        if matches!(sess.phase, Phase::AwaitingHead) {
            let why = "closed before the upgrade was answered";
            self.fail_session(t, out, session.0, why);
            out.push_back(ApiEvent::SessionClosed {
                session,
                reason: why.to_owned(),
            });
            return;
        }
        let acts = sess.start_close();
        self.apply(t, out, session.0, acts);
        // Flush the close frame, then FIN; the Closed event completes it.
        t.close(session.0);
    }

    fn mint_call(&mut self) -> CallId {
        let id = CallId(self.next_call);
        self.next_call += 1;
        id
    }

    fn session_mut(&mut self, session: SessionId) -> Result<&mut Session, ApiError> {
        self.sessions.get_mut(&session.0).ok_or(ApiError::UnknownSession)
    }

    /// The dial of `conn` is up: the upgrade request goes out, the head comes back through the framer's handshake
    /// phase.
    pub(crate) fn on_connected(&mut self, t: &mut impl Transport, out: &mut VecDeque<ApiEvent>, conn: ConnId) {
        let Some(sess) = self.sessions.get(&conn) else {
            // Its session closed while the dial was in flight, so nothing else will ever close this connection.
            t.close_now(conn);
            return;
        };
        match sess.upgrade(&self.cfg.endpoint) {
            Ok(up) => self.send_or_fault(t, out, conn, up),
            Err(e) => self.apply(t, out, conn, vec![Act::Failed(e)]),
        }
    }

    /// The dial of `conn` failed.
    pub(crate) fn on_connect_failed(&mut self, out: &mut VecDeque<ApiEvent>, conn: ConnId, err: io::Error) {
        if self.sessions.remove(&conn).is_some() {
            out.push_back(ApiEvent::SessionFailed {
                session: SessionId(conn),
                error: ApiError::Io(err),
            });
        }
    }

    /// One framed message arrived on `conn`, which is the upgrade's response head while the session awaits it and a
    /// WebSocket frame after that.
    pub(crate) fn on_frame(
        &mut self,
        t: &mut impl Transport,
        out: &mut VecDeque<ApiEvent>,
        conn: ConnId,
        header: &[u8],
        body: Vec<u8>,
    ) {
        let Some(sess) = self.sessions.get_mut(&conn) else {
            return;
        };
        // A session leaves `AwaitingHead` only through its head, since a close ends one that is still waiting, so the
        // phase says whether this is the head.
        let acts = if matches!(sess.phase, Phase::AwaitingHead) {
            // The setup call's id: internal, surfaced only as Ready/SetupFailed. (Field-disjoint with the live `sess`
            // borrow of `self.sessions`.)
            let call = CallId(self.next_call);
            self.next_call += 1;
            sess.on_head(header, call)
        } else {
            // The framer only completes frames whose header it validated, so this parse cannot fail.
            let ws::HeadVerdict::Done(head) = ws::frame_head(header) else {
                unreachable!("framer delivered an unparsed header");
            };
            sess.on_frame(head, body)
        };
        self.apply(t, out, conn, acts);
    }

    /// `conn` closed.
    pub(crate) fn on_closed(
        &mut self,
        t: &mut impl Transport,
        out: &mut VecDeque<ApiEvent>,
        conn: ConnId,
        reason: CloseReason,
    ) {
        if let Some(mut sess) = self.sessions.remove(&conn) {
            let why = sess.close_reason.take().unwrap_or_else(|| format!("{reason:?}"));
            let acts = sess.fail_all(&why);
            for act in acts {
                self.surface(t, out, conn, act);
            }
            out.push_back(ApiEvent::SessionClosed {
                session: SessionId(conn),
                reason: why,
            });
        }
    }

    /// Perform a session's actions: sends go to the wire, the rest become [`ApiEvent`]s.
    fn apply(&mut self, t: &mut impl Transport, out: &mut VecDeque<ApiEvent>, conn: ConnId, acts: Vec<Act>) {
        for act in acts {
            match act {
                Act::Send(bytes) => self.send_or_fault(t, out, conn, bytes),
                other => self.surface(t, out, conn, other),
            }
        }
    }

    /// Translate one non-send action into its [`ApiEvent`].
    fn surface(&mut self, t: &mut impl Transport, out: &mut VecDeque<ApiEvent>, conn: ConnId, act: Act) {
        let session = SessionId(conn);
        match act {
            Act::Send(_) => unreachable!("apply() routes sends"),
            Act::Ready => out.push_back(ApiEvent::SessionReady(session)),
            Act::Failed(e) => {
                let why = e.to_string();
                self.fail_session(t, out, conn, &why);
                out.push_back(ApiEvent::SessionFailed {
                    session,
                    error: ApiError::Handshake(e),
                });
            }
            Act::SetupFailed(e) => {
                let why = e.to_string();
                self.fail_session(t, out, conn, &why);
                out.push_back(ApiEvent::SessionFailed { session, error: e });
            }
            Act::CallDone { call, result } => {
                let result = result.map(OwnedResult);
                // A core.bulk carrier's answer is not a user CallDone: fan it out to the tickets it carried instead of
                // surfacing it.
                match self.bulk_carriers.remove(&call) {
                    Some((method, tickets)) => fan_out_bulk(&method, tickets, result, out),
                    None => out.push_back(ApiEvent::CallDone { call, result }),
                }
            }
            Act::Subscribed { call, sub } => {
                out.push_back(ApiEvent::SubscriptionReady { call, sub });
            }
            Act::Unsubscribed { call, sub } => {
                out.push_back(ApiEvent::Unsubscribed { call, sub });
            }
            Act::Update(update) => {
                out.push_back(ApiEvent::CollectionUpdate { session, update });
            }
            Act::SubscriptionEnded { collection, error } => {
                out.push_back(ApiEvent::SubscriptionEnded {
                    session,
                    collection,
                    error,
                });
            }
            Act::Notification { method, params } => {
                out.push_back(ApiEvent::Notification {
                    session,
                    method,
                    params,
                });
            }
            Act::PeerClosing => {
                // The echo is queued (a Send preceding this act); flush it and FIN. The Closed event finishes the
                // story.
                t.close(conn);
            }
            Act::ServerError(error) => {
                out.push_back(ApiEvent::ServerError { session, error });
            }
            Act::Fault(what) => {
                t.close_now(conn);
                if let Some(mut sess) = self.sessions.remove(&conn) {
                    let why = format!("protocol violation: {what}");
                    for act in sess.fail_all(&why) {
                        self.surface(t, out, conn, act);
                    }
                    out.push_back(ApiEvent::SessionClosed { session, reason: why });
                }
            }
        }
    }

    /// Drop `conn` and fail everything it had accepted.
    ///
    /// Every route that removes a session must fail its pending calls as this does. A call left in `Session::pending`
    /// is never answered, and `ApiClient::call` would wait on its `CallDone` for ever under the default `call_timeout`.
    /// `SessionFailed` does not stand in, since `wait_for` waits for the call's own event.
    fn fail_session(&mut self, t: &mut impl Transport, out: &mut VecDeque<ApiEvent>, conn: ConnId, why: &str) {
        t.close_now(conn);
        let Some(mut sess) = self.sessions.remove(&conn) else {
            return;
        };
        for act in sess.fail_all(why) {
            self.surface(t, out, conn, act);
        }
    }

    /// Send, or treat a refused send as the session's death (a backlog past its transport cap, or a race with the close
    /// path).
    fn send_or_fault(&mut self, t: &mut impl Transport, out: &mut VecDeque<ApiEvent>, conn: ConnId, bytes: Vec<u8>) {
        if let Err(e) = t.send(conn, bytes) {
            t.close_now(conn);
            if let Some(mut sess) = self.sessions.remove(&conn) {
                let why = format!("send failed: {e}");
                for act in sess.fail_all(&why) {
                    self.surface(t, out, conn, act);
                }
                out.push_back(ApiEvent::SessionClosed {
                    session: SessionId(conn),
                    reason: why,
                });
            }
        }
    }

    /// Fire expired call deadlines across every session.
    ///
    /// `pump` calls this on every idle iteration, so it collects only the sessions with something due, and the common
    /// case of nothing due never allocates.
    pub(crate) fn expire(&mut self, t: &mut impl Transport, out: &mut VecDeque<ApiEvent>, now: Instant) {
        let mut due: Vec<(ConnId, Vec<Act>)> = Vec::new();
        for (&conn, sess) in self.sessions.iter_mut() {
            let acts = sess.expire(now);
            if !acts.is_empty() {
                due.push((conn, acts));
            }
        }
        for (conn, acts) in due {
            self.apply(t, out, conn, acts);
        }
    }

    /// Fire the expired call deadlines of `conn`'s session alone.
    #[cfg(feature = "loop")]
    pub(crate) fn expire_one(
        &mut self,
        t: &mut impl Transport,
        out: &mut VecDeque<ApiEvent>,
        conn: ConnId,
        now: Instant,
    ) {
        let Some(sess) = self.sessions.get_mut(&conn) else {
            return;
        };
        let acts = sess.expire(now);
        self.apply(t, out, conn, acts);
    }

    /// The earliest live call deadline across every session, a running backoff included.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.sessions.values().filter_map(Session::next_deadline).min()
    }

    /// The earliest live call deadline of `conn`'s session, a running backoff included.
    #[cfg(feature = "loop")]
    pub(crate) fn next_deadline_of(&self, conn: ConnId) -> Option<Instant> {
        self.sessions.get(&conn).and_then(Session::next_deadline)
    }

    /// How many sessions the core holds, dialing and closing ones included.
    #[cfg(feature = "loop")]
    pub(crate) fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// When the deferred queue next flushes, while anything is queued.
    pub(crate) fn next_tick(&self, now: Instant) -> Option<Instant> {
        // `checked_add`, since `bulk_tick` is the caller's and `Instant + Duration` panics on overflow. An
        // unrepresentable tick reads as no tick yet.
        self.bulk_pending()
            .then(|| {
                self.last_tick
                    .map_or(Some(now), |last| last.checked_add(self.cfg.bulk_tick))
            })
            .flatten()
    }

    /// Send every queued method as one `core.bulk` call on the nominated session. Items too large to fit a frame even
    /// alone fail their tickets here rather than wedging the queue.
    pub(crate) fn flush_bulk_now(&mut self, t: &mut impl Transport, out: &mut VecDeque<ApiEvent>) {
        self.last_tick = Some(Instant::now());
        // Each session's queue flushes on that session: `core.bulk` runs its items under the calling session's
        // credentials, so sending one session's items on another would execute them as the wrong principal.
        for conn in self.bulk.iter().map(|(id, _)| *id).collect::<Vec<_>>() {
            // A dead session drops its own queue with a clear failure rather than silently holding items no flush can
            // ever send.
            let Some(sess) = self.sessions.get(&conn) else {
                self.drain_bulk_to_closed(out, conn, "bulk session is gone");
                continue;
            };
            // A session not yet open keeps its items for a later tick. The tick starts due, so the first `pump` after
            // `connect_start` gets here while the session is still dialing, and only a session that is gone may drop
            // its queue.
            if !matches!(sess.phase, Phase::Open) {
                continue;
            }
            let cap = sess.max_outbound();
            let session = SessionId(conn);
            for method in self.bulk_methods(conn) {
                loop {
                    let mut oversized = Vec::new();
                    let chunk = self
                        .bulk_queue(conn)
                        .and_then(|q| q.take_chunk(&method, cap, &mut oversized));
                    for (ticket, len) in oversized {
                        out.push_back(ApiEvent::BulkItemDone {
                            ticket,
                            result: Err(ApiError::TooLarge { len, cap }),
                        });
                    }
                    let Some(chunk) = chunk else { break };
                    let n = chunk.tickets.len();
                    // chunk.params is the whole `core.bulk` argument array already: `[method, [[args]...]]`. core.bulk
                    // is a job, so with legacy_jobs off its answer is the per-item array when the batch finishes.
                    let call = self.mint_call();
                    match self.submit(session, call, Kind::User, "core.bulk", &chunk.params) {
                        Ok(acts) => {
                            // The carrier is recorded before the call goes out, since a send that fails answers the
                            // call at once.
                            self.bulk_carriers.insert(call, (method.clone(), chunk.tickets));
                            self.apply(t, out, conn, acts);
                            out.push_back(ApiEvent::BulkFlushed {
                                method: method.clone(),
                                items: n,
                            });
                        }
                        Err(e) => {
                            // The flush call itself could not be submitted;
                            // fail this chunk's tickets and stop the method.
                            let reason = e.to_string();
                            for ticket in chunk.tickets {
                                out.push_back(ApiEvent::BulkItemDone {
                                    ticket,
                                    result: Err(ApiError::Closed { reason: reason.clone() }),
                                });
                            }
                            break;
                        }
                    }
                }
            }
        }
        self.bulk.retain(|(_, q)| !q.is_empty());
    }

    /// `conn`'s deferred queue, if it has one.
    fn bulk_queue(&mut self, conn: ConnId) -> Option<&mut BulkQueue> {
        self.bulk.iter_mut().find(|(id, _)| *id == conn).map(|(_, q)| q)
    }

    /// The methods `conn` has queued, in flush order.
    fn bulk_methods(&self, conn: ConnId) -> Vec<String> {
        self.bulk
            .iter()
            .find(|(id, _)| *id == conn)
            .map(|(_, q)| q.methods())
            .unwrap_or_default()
    }

    /// Whether the tick has elapsed since the last flush (or nothing has flushed yet and items are waiting).
    pub(crate) fn bulk_tick_due(&self, now: Instant) -> bool {
        if !self.bulk_pending() {
            return false;
        }
        match self.last_tick {
            None => true,
            Some(last) => now.duration_since(last) >= self.cfg.bulk_tick,
        }
    }

    /// Whether any session has deferred items waiting.
    fn bulk_pending(&self) -> bool {
        self.bulk.iter().any(|(_, q)| !q.is_empty())
    }

    /// Fail every item `conn` has queued (its session died before a flush).
    fn drain_bulk_to_closed(&mut self, out: &mut VecDeque<ApiEvent>, conn: ConnId, why: &str) {
        let mut oversized = Vec::new();
        for method in self.bulk_methods(conn) {
            while let Some(chunk) = self
                .bulk_queue(conn)
                .and_then(|q| q.take_chunk(&method, usize::MAX, &mut oversized))
            {
                for ticket in chunk.tickets {
                    out.push_back(ApiEvent::BulkItemDone {
                        ticket,
                        result: Err(ApiError::Closed { reason: why.to_owned() }),
                    });
                }
            }
        }
    }
}

/// A `core.bulk` carrier call resolved: translate its array result into one [`ApiEvent::BulkItemDone`] per ticket it
/// carried, in the batch's order (the `BulkFlushed` marker was queued at flush).
fn fan_out_bulk(
    method: &str,
    tickets: Vec<BulkTicket>,
    result: Result<OwnedResult, ApiError>,
    out: &mut VecDeque<ApiEvent>,
) {
    match result {
        Err(e) => {
            // The whole batch failed (transport, or core.bulk itself erroring); every item shares the fate.
            let reason = format!("core.bulk[{method}] failed: {e}");
            for ticket in tickets {
                out.push_back(ApiEvent::BulkItemDone {
                    ticket,
                    result: Err(ApiError::Closed { reason: reason.clone() }),
                });
            }
        }
        Ok(res) => {
            // core.bulk answers a per-item array `[{result, error}, ...]` in submission order.
            #[derive(Deserialize)]
            struct BulkItem {
                #[serde(default)]
                result: Option<Box<RawValue>>,
                #[serde(default)]
                error: Option<Value>,
            }
            let items: Result<Vec<BulkItem>, _> = serde_json::from_str(res.get());
            match items {
                Ok(items) if items.len() == tickets.len() => {
                    for (ticket, item) in tickets.into_iter().zip(items) {
                        let r = match item.error {
                            Some(Value::Null) | None => Ok(OwnedResult(item.result.unwrap_or_else(null_raw))),
                            Some(err) => Err(ApiError::Call(Box::new(bulk_item_error(&err)))),
                        };
                        out.push_back(ApiEvent::BulkItemDone { ticket, result: r });
                    }
                }
                _ => {
                    // A shape we cannot trust to split safely: fail the batch rather than mis-pair results.
                    for ticket in tickets {
                        out.push_back(ApiEvent::BulkItemDone {
                            ticket,
                            result: Err(ApiError::Protocol("core.bulk result shape")),
                        });
                    }
                }
            }
        }
    }
}

/// A JSON `null` as an owned `RawValue`.
fn null_raw() -> Box<RawValue> {
    RawValue::from_string("null".to_owned()).expect("null is valid JSON")
}

/// Render one `core.bulk` per-item `error` (middlewared sends a string there) into a [`CallError`].
fn bulk_item_error(err: &Value) -> CallError {
    let reason = match err {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    CallError {
        message: "bulk item failed".to_owned(),
        errno: None,
        errname: None,
        reason: Some(reason),
        trace: None,
        extra: None,
        extra_raw: None,
    }
}
