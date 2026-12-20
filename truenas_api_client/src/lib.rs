//! A non-blocking client for TrueNAS middlewared's JSON-RPC 2.0 API.
//!
//! middlewared serves JSON-RPC behind a WebSocket route (`GET /api/current`, text frames) on its AF_UNIX socket. This
//! crate speaks it on `truenas_ros`'s io_uring `net-client` role, one upgrade per connection and RFC 6455 client frames
//! after that.
//!
//! Everything is submit-and-pump. [`ApiClient::call_start`] returns a [`CallId`] at once, and [`ApiClient::pump`]
//! surfaces completions and notifications as [`ApiEvent`]s, with no thread per call. [`ApiClient::connect`] and
//! [`ApiClient::call`] are blocking pump-until wrappers for tools and tests.
#![cfg_attr(feature = "loop", doc = "")]
#![cfg_attr(
    feature = "loop",
    doc = "Under the `loop` feature, [`on_loop`] runs the same sessions on a `truenas_ros` client loop instead, \
           with callbacks, futures and a handle for other threads, beside any other protocol that the loop carries."
)]
//!
//! # Identity
//!
//! A session dials under an io_uring [`Personality`], and middlewared authenticates it by `SO_PEERCRED` alone. Uid 0
//! from a non-interactive daemon is a full-admin session, and any other uid authenticates as that TrueNAS user when its
//! groups compose a privilege and PAM admits it. A non-root personality is minted by the parent crate's credential
//! broker on a ring created before the broker forks, in the order [`ApiClient::setup_ring`], [`CredBroker::spawn`],
//! [`ApiClient::with_ring`], then [`SessionOpts::personality`] per session.
//!
//! # Correlation
//!
//! The JSON-RPC `id` is the only correlator, never the transport's FIFO reply pairing. An inbound frame with a `method`
//! member is a notification, and any other answers the `id` it names.

#![deny(unsafe_code)]

mod bulk;
mod config;
mod core;
mod error;
#[cfg(feature = "loop")]
pub mod on_loop;
mod server;
mod session;

pub use config::{
    ApiConfig, MIDDLEWARE_MSG_CAP, MIDDLEWARE_MSG_CAP_EXTENDED, MIN_API_VERSION, MSG_SIZE_EXTENDED_METHODS,
    SessionOpts, validate_endpoint,
};
pub use error::{
    ApiError, AttachError, CALL_ERROR, CallError, ExtraError, INVALID_PARAMS, TOO_MANY_CONCURRENT_CALLS, Trace,
};
pub use server::{JsonRpcServer, ServerAct, ServerStep};
pub use session::{CALL_BUDGET, CollectionUpdate, MAX_CALL_RETRIES};
// Re-exported so a consumer can match a handshake refusal, or a mock answer a live handshake, without importing the
// parent crate.
pub use truenas_ros::ws::{HandshakeError, accept_for};

// The broker recipe's vocabulary, so a consumer can mint identities without importing `truenas_ros`.
pub use truenas_ros::net::client::{Personality, RingFd};
pub use truenas_ros::uring_fs::{AsUser, Caps, CredBroker, CredHandle, IdentityCache, Lease};

use crate::core::ApiCore;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use serde_json::value::RawValue;
use std::collections::VecDeque;
use std::fmt;
use std::time::{Duration, Instant};
use truenas_ros::net::client::{Client, ConnId, ConnectOpts, Event};
use truenas_ros::net::{Framing, ServerAddr};
use truenas_ros::ws::{self, WsState};

/// Re-exported for the [`params!`] macro's expansion; not API.
#[doc(hidden)]
pub use serde_json as __json;

/// Build the positional-params array middlewared requires: `params!()` is the empty array (send it for zero-argument
/// methods - middlewared defaults an absent member, but an explicit `[]` keeps every call the same shape), `params!(a,
/// b)` is `[a, b]` with mixed types welcome.
#[macro_export]
macro_rules! params {
    () => { $crate::__json::json!([]) };
    ($($v:expr),+ $(,)?) => { $crate::__json::json!([$($v),+]) };
}

/// A live session: one connection, one identity, one JSON-RPC id space.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SessionId(ConnId);

/// One submitted call, to be matched against [`ApiEvent::CallDone`]/[`ApiEvent::SubscriptionReady`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct CallId(u64);

/// One subscription, usable with [`ApiClient::unsubscribe_start`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SubscriptionId(pub(crate) u64);

/// One item queued into the deferred [`queue_bulk`](ApiClient::queue_bulk) path, matched against
/// [`ApiEvent::BulkItemDone`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct BulkTicket(u64);

/// An owned, still-encoded JSON-RPC `result`: decode it into the type the method returns, or keep it raw.
///
/// [`Debug`] reports its size and not its content, since a result may hold secrets such as `auth.*` tokens and `{:?}`
/// is how it would reach a log. middlewared draws the same line for its audit record
/// (`api/base/handler/remove_secrets.py`).
pub struct OwnedResult(Box<RawValue>);

impl fmt::Debug for OwnedResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OwnedResult(<{} bytes>)", self.0.get().len())
    }
}

impl OwnedResult {
    /// Decode into `R`.
    pub fn decode<R: DeserializeOwned>(&self) -> Result<R, ApiError> {
        serde_json::from_str(self.0.get()).map_err(ApiError::Decode)
    }

    /// The raw JSON text.
    pub fn get(&self) -> &str {
        self.0.get()
    }
}

/// What [`ApiClient::pump`] surfaces.
#[non_exhaustive]
pub enum ApiEvent {
    /// The session finished its handshake and setup; calls flow.
    SessionReady(SessionId),
    /// The session never became ready (dial, upgrade, or setup failed);
    /// its id is dead.
    SessionFailed {
        /// The session that failed.
        session: SessionId,
        /// Why.
        error: ApiError,
    },
    /// A call completed - the result, or the failure middlewared reported.
    CallDone {
        /// The call this answers.
        call: CallId,
        /// The outcome.
        result: Result<OwnedResult, ApiError>,
    },
    /// A [`subscribe_start`](ApiClient::subscribe_start) completed;
    /// [`ApiEvent::CollectionUpdate`]s for its collection follow.
    SubscriptionReady {
        /// The subscribe call.
        call: CallId,
        /// The subscription handle.
        sub: SubscriptionId,
    },
    /// An [`unsubscribe_start`](ApiClient::unsubscribe_start) completed. One that timed out reports it too, after its
    /// [`CallDone`](ApiEvent::CallDone), when the server's answer comes late.
    Unsubscribed {
        /// The unsubscribe call.
        call: CallId,
        /// The subscription that ended.
        sub: SubscriptionId,
    },
    /// A `collection_update` event.
    CollectionUpdate {
        /// The session it arrived on.
        session: SessionId,
        /// The decoded event.
        update: CollectionUpdate,
    },
    /// The server ended a subscription (`notify_unsubscribed`).
    SubscriptionEnded {
        /// The session it arrived on.
        session: SessionId,
        /// The collection whose subscription ended.
        collection: String,
        /// The server's error, when it sent one.
        error: Option<Value>,
    },
    /// A notification this client does not model - forward compatibility, surfaced rather than dropped.
    Notification {
        /// The session it arrived on.
        session: SessionId,
        /// The JSON-RPC method member.
        method: String,
        /// Its params, when decodable.
        params: Option<Value>,
    },
    /// One deferred item's result, from the `core.bulk` batch it rode.
    BulkItemDone {
        /// The item this answers.
        ticket: BulkTicket,
        /// Its per-item outcome.
        result: Result<OwnedResult, ApiError>,
    },
    /// One `core.bulk` batch was *sent*: `items` of `method` went out together this flush. Emitted when the batch
    /// leaves; each item's [`ApiEvent::BulkItemDone`] follows when the batch completes.
    BulkFlushed {
        /// The method every item in the batch called.
        method: String,
        /// How many items the batch carried.
        items: usize,
    },
    /// The server reported an error naming no call of ours, a Response with `id: null` (JSON-RPC 2.0 §5). The session
    /// keeps serving, but every call in flight on it fails, since the one that provoked the error will never be
    /// answered.
    ServerError {
        /// The session it arrived on.
        session: SessionId,
        /// What the server said.
        error: ApiError,
    },
    /// The session is gone (peer close, protocol fault, transport close, or a local [`close`](ApiClient::close)); every
    /// call still pending on it has already surfaced as a failed [`ApiEvent::CallDone`].
    SessionClosed {
        /// The session that ended.
        session: SessionId,
        /// Why, as well as the transport could tell.
        reason: String,
    },
}

// Written out rather than derived, and exhaustive on purpose, so a new variant carrying server data has to decide
// whether `{:?}` prints it. See `OwnedResult`.
impl fmt::Debug for ApiEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionReady(s) => f.debug_tuple("SessionReady").field(s).finish(),
            Self::SessionFailed { session, error } => f
                .debug_struct("SessionFailed")
                .field("session", session)
                .field("error", error)
                .finish(),
            Self::CallDone { call, result } => f
                .debug_struct("CallDone")
                .field("call", call)
                .field("result", result)
                .finish(),
            Self::SubscriptionReady { call, sub } => f
                .debug_struct("SubscriptionReady")
                .field("call", call)
                .field("sub", sub)
                .finish(),
            Self::Unsubscribed { call, sub } => f
                .debug_struct("Unsubscribed")
                .field("call", call)
                .field("sub", sub)
                .finish(),
            Self::CollectionUpdate { session, update } => f
                .debug_struct("CollectionUpdate")
                .field("session", session)
                .field("update", update)
                .finish(),
            // An error payload, not a result: it exists to be reported.
            Self::SubscriptionEnded {
                session,
                collection,
                error,
            } => f
                .debug_struct("SubscriptionEnded")
                .field("session", session)
                .field("collection", collection)
                .field("error", error)
                .finish(),
            // Unread server data, the same question a result asks.
            Self::Notification {
                session,
                method,
                params,
            } => f
                .debug_struct("Notification")
                .field("session", session)
                .field("method", method)
                .field("params", &Opaque(params.as_ref()))
                .finish(),
            Self::BulkItemDone { ticket, result } => f
                .debug_struct("BulkItemDone")
                .field("ticket", ticket)
                .field("result", result)
                .finish(),
            Self::BulkFlushed { method, items } => f
                .debug_struct("BulkFlushed")
                .field("method", method)
                .field("items", items)
                .finish(),
            Self::ServerError { session, error } => f
                .debug_struct("ServerError")
                .field("session", session)
                .field("error", error)
                .finish(),
            Self::SessionClosed { session, reason } => f
                .debug_struct("SessionClosed")
                .field("session", session)
                .field("reason", reason)
                .finish(),
        }
    }
}

/// A `Value` reported by size rather than content, for the same reason [`OwnedResult`]'s [`Debug`] is.
pub(crate) struct Opaque<'a>(pub(crate) Option<&'a Value>);

impl fmt::Debug for Opaque<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => f.write_str("None"),
            Some(v) => write!(f, "<{} bytes>", v.to_string().len()),
        }
    }
}

/// The reply framer type driving the underlying client.
type Framer = fn(&[u8], &mut WsState) -> Framing;

/// `now + d`, or `None` when there is no bound or the sum is unrepresentable.
///
/// Never plain `Instant + Duration`, which panics on overflow. These durations come from the caller, and
/// `Duration::MAX` is an ordinary way to ask for no bound.
fn deadline_in(d: Option<Duration>) -> Option<Instant> {
    Instant::now().checked_add(d?)
}

/// The non-blocking middlewared client: one io_uring ring, any number of sessions, caller-pumped. `!Send` like the
/// client it embeds - one ring, one thread.
pub struct ApiClient {
    client: Client<WsState, Framer>,
    core: ApiCore,
    /// Ready-to-return events (the pump's hand-off queue).
    out: VecDeque<ApiEvent>,
}

impl ApiClient {
    /// A client on its own fresh ring. Sessions dial as the daemon itself;
    /// for minted identities use [`setup_ring`](ApiClient::setup_ring) / [`with_ring`](ApiClient::with_ring) so the
    /// credential broker can inherit the ring at its fork.
    pub fn new(cfg: ApiConfig) -> Result<ApiClient, ApiError> {
        cfg.validate()?;
        let client = Client::new(cfg.client_config(), ws::ws_frame as Framer).map_err(ros_err)?;
        Ok(Self::assemble(client, cfg))
    }

    /// Create the ring a client under `cfg` will run on, without building the client - the broker recipe's first step,
    /// on the main thread before any other thread exists.
    pub fn setup_ring(cfg: &ApiConfig) -> Result<RingFd, ApiError> {
        truenas_ros::net::client::setup_ring(&cfg.client_config()).map_err(ros_err)
    }

    /// A client on a ring from [`setup_ring`](ApiClient::setup_ring) - after the broker forked over it, on the thread
    /// that will pump it.
    pub fn with_ring(cfg: ApiConfig, ring: RingFd) -> Result<ApiClient, ApiError> {
        cfg.validate()?;
        let client = Client::with_ring(cfg.client_config(), ws::ws_frame as Framer, ring).map_err(ros_err)?;
        Ok(Self::assemble(client, cfg))
    }

    fn assemble(client: Client<WsState, Framer>, cfg: ApiConfig) -> ApiClient {
        ApiClient {
            client,
            core: ApiCore::new(cfg),
            out: VecDeque::new(),
        }
    }

    /// Open a session without blocking: the dial, the upgrade, and the setup all ride the pump, which surfaces
    /// [`ApiEvent::SessionReady`] (or [`ApiEvent::SessionFailed`]). Calls submitted before ready are refused with
    /// [`ApiError::Closed`].
    pub fn connect_start(&mut self, opts: SessionOpts) -> Result<SessionId, ApiError> {
        let cfg = self.core.config();
        // Before the dial: the endpoint is spliced into the request line and decides which API version answers, so both
        // refusals belong here rather than at a half-open connection.
        crate::config::validate_endpoint(&cfg.endpoint)?;
        let mut copts = ConnectOpts::default();
        if let Some(who) = opts.personality {
            copts = copts.personality(who);
        }
        let conn = self
            .client
            .connect_start(ServerAddr::Unix(cfg.socket_path.clone()), copts)
            .map_err(ApiError::Io)?;
        Ok(self.core.add_session(conn, &opts))
    }

    /// Open a session and pump until it is ready - the blocking convenience over
    /// [`connect_start`](ApiClient::connect_start), bounded by [`ApiConfig::connect_timeout`], or by
    /// [`ApiConfig::pinned_connect_timeout`] on an endpoint that pins an API version. On a timeout the half-open
    /// session is closed before returning. A session that closes before it is ready fails the open with
    /// [`ApiError::Closed`] and the reason.
    pub fn connect(&mut self, opts: SessionOpts) -> Result<SessionId, ApiError> {
        let sid = self.connect_start(opts)?;
        let deadline = deadline_in(self.core.config().open_timeout());
        let got = self.wait_for(deadline, |ev| {
            matches!(ev, ApiEvent::SessionReady(s) if *s == sid)
                || matches!(
                    ev,
                    ApiEvent::SessionFailed { session, .. } | ApiEvent::SessionClosed { session, .. }
                        if *session == sid
                )
        });
        match got {
            Ok(ApiEvent::SessionReady(_)) => Ok(sid),
            Ok(ApiEvent::SessionFailed { error, .. }) => Err(error),
            Ok(ApiEvent::SessionClosed { reason, .. }) => Err(ApiError::Closed { reason }),
            Ok(_) => unreachable!("wait_for returns only matched events"),
            Err(e) => {
                self.close(sid);
                Err(e)
            }
        }
    }

    /// Submit one call and return its handle immediately; the outcome arrives as [`ApiEvent::CallDone`]. `params` must
    /// serialize to a JSON Array ([`params!`] builds one) - middlewared rejects named params. Calls beyond the
    /// per-session concurrency budget queue locally and go out as earlier answers land.
    pub fn call_start<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        params: &P,
    ) -> Result<CallId, ApiError> {
        self.core
            .call_start(&mut self.client, &mut self.out, session, method, params)
    }

    /// Subscribe to `collection` (`core.subscribe`); completion arrives as [`ApiEvent::SubscriptionReady`], the events
    /// themselves as [`ApiEvent::CollectionUpdate`]. `"*"` subscribes to everything.
    ///
    /// Avoid two subscriptions to one collection on one session. They share one subscription on the server, which
    /// sends each update once. The later one misses the first state that some event sources send a new subscription.
    pub fn subscribe_start(&mut self, session: SessionId, collection: &str) -> Result<CallId, ApiError> {
        self.core
            .subscribe_start(&mut self.client, &mut self.out, session, collection)
    }

    /// Tear down a subscription. Completion arrives as [`ApiEvent::Unsubscribed`]. The last one of its session to its
    /// collection ends the server's with `core.unsubscribe`.
    pub fn unsubscribe_start(&mut self, session: SessionId, sub: SubscriptionId) -> Result<CallId, ApiError> {
        self.core
            .unsubscribe_start(&mut self.client, &mut self.out, session, sub)
    }

    /// Queue one call for deferred, batched submission on `session` and return its ticket at once. Nothing goes on the
    /// wire until the next tick ([`ApiConfig::bulk_tick`]), when each queued method flushes as one `core.bulk` call.
    /// Each item's outcome arrives as [`ApiEvent::BulkItemDone`], and each batch's dispatch as
    /// [`ApiEvent::BulkFlushed`].
    ///
    /// `args` is the argument array for one call of `method` ([`params!`] builds one). Use this for background work
    /// whose latency does not matter and whose volume would otherwise flood middlewared.
    ///
    /// `core.bulk` runs the items under `session`'s credentials, so an item flushes on the session named here and no
    /// other, and that session's identity must be allowed the call. [`ApiConfig::max_queued_bulk_items`] and
    /// [`ApiConfig::max_queued_bulk_bytes`] bound all the client's queues together, and past either this fails with
    /// [`ApiError::QueueFull`].
    pub fn queue_bulk<P: Serialize + ?Sized>(
        &mut self,
        session: SessionId,
        method: &str,
        args: &P,
    ) -> Result<BulkTicket, ApiError> {
        self.core.queue_bulk(session, method, args)
    }

    /// Flush the deferred queue now rather than waiting for the tick - every queued method goes out as one `core.bulk`
    /// call at once.
    pub fn flush_bulk(&mut self) {
        self.core.flush_bulk_now(&mut self.client, &mut self.out);
    }

    /// Close a session: the WebSocket close handshake, then the transport teardown, surfaced as
    /// [`ApiEvent::SessionClosed`]. Calls still pending fail with [`ApiError::Closed`]. A session whose upgrade is
    /// still unanswered closes at once, with no handshake.
    pub fn close(&mut self, session: SessionId) {
        self.core.close(&mut self.client, &mut self.out, session);
    }

    /// Drive everything: transport completions, control-frame replies, handshake steps, call deadlines. Returns the
    /// next [`ApiEvent`], or `None` when `timeout` elapsed first (or, with no timeout, when no session remains).
    pub fn pump(&mut self, timeout: Option<Duration>) -> Result<Option<ApiEvent>, ApiError> {
        let until = deadline_in(timeout);
        loop {
            if let Some(ev) = self.out.pop_front() {
                return Ok(Some(ev));
            }
            let now = Instant::now();
            self.core.expire(&mut self.client, &mut self.out, now);
            if self.core.bulk_tick_due(now) {
                self.core.flush_bulk_now(&mut self.client, &mut self.out);
            }
            if !self.out.is_empty() {
                continue;
            }
            let next_deadline = self.core.next_deadline();
            let next_tick = self.core.next_tick(now);
            let base_wait = match (until, next_deadline) {
                (Some(u), Some(d)) => Some(u.min(d)),
                (Some(u), None) => Some(u),
                (None, Some(d)) => Some(d),
                (None, None) => None,
            };
            let wait = [base_wait, next_tick].into_iter().flatten().min();
            let ev = match wait {
                Some(at) => {
                    let dur = at.saturating_duration_since(now).max(Duration::from_millis(1));
                    self.client.next_event_timeout(dur).map_err(ApiError::Io)?
                }
                None => self.client.next_event().map_err(ApiError::Io)?,
            };
            match ev {
                Some(ev) => self.on_transport(ev),
                None => {
                    // A timeout tick, or no live work at all. Deadlines and the bulk tick may have come due; loop to
                    // fire them. Only report idle when the caller's own bound elapsed, or nothing is left to wait on.
                    if let Some(u) = until
                        && Instant::now() >= u
                    {
                        return Ok(None);
                    }
                    let Some(at) = wait else {
                        return Ok(None);
                    };
                    // Returning before `at` means that the client has no live work, so nothing can happen until `at`
                    // and looping back would spin.
                    std::thread::sleep(at.saturating_duration_since(Instant::now()));
                }
            }
        }
    }

    /// [`call_start`](ApiClient::call_start), pumped to completion and decoded - the blocking convenience. Events for
    /// other sessions and calls are queued for later pumps, not lost.
    pub fn call<P: Serialize + ?Sized, R: DeserializeOwned>(
        &mut self,
        session: SessionId,
        method: &str,
        params: &P,
    ) -> Result<R, ApiError> {
        let call = self.call_start(session, method, params)?;
        let ev = self.wait_for(
            None,
            |ev| matches!(ev, ApiEvent::CallDone { call: c, .. } if *c == call),
        )?;
        let ApiEvent::CallDone { result, .. } = ev else {
            unreachable!("wait_for returns only matched events");
        };
        result.and_then(|r| r.decode())
    }

    /// Pump until `pred` claims an event and return it, keeping every other event (in order) for later pumps.
    /// `deadline` bounds the whole wait; expiry is [`ApiError::Timeout`]. With no deadline and nothing left alive,
    /// [`ApiError::Closed`] - a blocking wait on a dead client would otherwise never return.
    fn wait_for(
        &mut self,
        deadline: Option<Instant>,
        mut pred: impl FnMut(&ApiEvent) -> bool,
    ) -> Result<ApiEvent, ApiError> {
        let mut skipped: VecDeque<ApiEvent> = VecDeque::new();
        // Events queued before this wait began are not charged against `max_waiting_events`. They go back to `self.out`
        // on the way out and `pump` drains `self.out` first, so counting them would let one refused wait refuse every
        // later one without any I/O.
        let mut carried = self.out.len();
        let mut buffered = 0usize;
        let out = loop {
            let remaining = match deadline {
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        break Err(ApiError::Timeout);
                    }
                    Some(d - now)
                }
                None => None,
            };
            match self.pump(remaining) {
                Err(e) => break Err(e),
                Ok(Some(ev)) if pred(&ev) => break Ok(ev),
                Ok(Some(ev)) if carried > 0 => {
                    // Already queued before the wait began: set it aside without charging it. See `carried` above.
                    carried -= 1;
                    skipped.push_back(ev);
                }
                Ok(Some(ev)) => {
                    // The one queue the peer fills, since a subscribed session pushes updates for as long as the call
                    // takes. Past the cap the wait fails, and `pump`, which buffers nothing, stays available.
                    let cap = self.core.config().max_waiting_events;
                    if buffered >= cap {
                        skipped.push_back(ev);
                        break Err(ApiError::QueueFull {
                            queue: "events set aside by a blocking wait",
                            cap,
                        });
                    }
                    buffered += 1;
                    skipped.push_back(ev);
                }
                Ok(None) => {
                    break Err(if deadline.is_some() {
                        ApiError::Timeout
                    } else {
                        ApiError::Closed {
                            reason: "no live session to wait on".into(),
                        }
                    });
                }
            }
        };
        // Whatever was skipped goes back in front of anything queued meanwhile, preserving arrival order.
        skipped.append(&mut self.out);
        self.out = skipped;
        out
    }

    /// Whether `session` is still known (not yet closed).
    pub fn is_open(&self, session: SessionId) -> bool {
        self.core.is_open(session)
    }

    /// Route one transport event into the core.
    fn on_transport(&mut self, ev: Event) {
        let (t, out) = (&mut self.client, &mut self.out);
        match ev {
            Event::Connected { conn } => self.core.on_connected(t, out, conn),
            Event::ConnectFailed { conn, err } => self.core.on_connect_failed(out, conn, err.into()),
            Event::Reply {
                conn, header, mut body, ..
            } => self.core.on_frame(t, out, conn, &header, body.take()),
            Event::Closed { conn, reason } => self.core.on_closed(t, out, conn, reason),
            // No framer in this crate returns SpliceBody, and the connect/TLS surfaces that could produce other events
            // are unused; anything else reaching here is a routing bug.
            other => unreachable!("unexpected transport event: {other:?}"),
        }
    }
}

/// Serialize `params` and require the one shape middlewared accepts.
fn array_params<P: Serialize + ?Sized>(params: &P) -> Result<Box<RawValue>, ApiError> {
    let raw = serde_json::value::to_raw_value(params).map_err(|e| ApiError::Build(e.to_string()))?;
    if raw.get().as_bytes().first() != Some(&b'[') {
        return Err(ApiError::ParamsNotArray);
    }
    Ok(raw)
}

/// Map the parent crate's error into ours, keeping a raw errno raw so a caller (and the test skip discipline) can still
/// read it.
fn ros_err(e: truenas_ros::Error) -> ApiError {
    match e {
        truenas_ros::Error::Errno(no) => ApiError::Io(std::io::Error::from_raw_os_error(no as i32)),
        other => ApiError::Io(std::io::Error::other(other.to_string())),
    }
}
