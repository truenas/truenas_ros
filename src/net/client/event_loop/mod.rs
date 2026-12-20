//! A loop that runs a [`Client`] through callbacks, and the handle through which other threads share it.

mod fut;
mod oneshot;
mod reply;
mod task;

pub use fut::{ConnectFuture, JobFuture, JoinError, ReplyFuture, RequestError, Sleep};
pub use oneshot::{Gone, Settle, Settled, oneshot};
pub use reply::{Dropped, Pending, Reply};
pub use task::{JoinHandle, TaskLoop};

#[cfg(feature = "net-client-udp")]
use super::SockId;
use super::{Client, ConnId, ConnectOpts, Event, RequestId, RingFd};
use crate::errno::Errno;
use crate::error::Error;
use crate::net::core::protocol::{Body, CloseReason, Framing, ServerAddr};
use crate::sync::{Arc, Mutex};
use crate::uring::offload_pool::{Job, MAX_OFFLOAD_THREADS, OffloadBounds, SharedPool, flush_pool, publish};
use crate::uring::task::{Tasks, in_pass};
use crate::uring::wake::{LoopShared, Park};
use std::any::{Any, TypeId};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// The name of a loop's job threads, short enough that `ps` shows it whole.
const JOB_WORKER: &str = "truenas-net-job";

/// The period that a timer too long for the clock is cut to. `CLOCK_MONOTONIC` counts from boot, so adding this to it
/// cannot overflow.
const FAR_OFF: Duration = Duration::from_secs(u32::MAX as u64);

/// A reply or an unsolicited message, as the framer delimited it.
#[derive(Debug)]
pub struct Message {
    /// The frame's header bytes.
    pub header: Vec<u8>,
    /// The frame's body.
    pub body: Body<'static>,
}

/// A timer of a [`ClientLoop`], for [`cancel_timer`](ClientLoop::cancel_timer).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TimerId {
    at: Instant,
    seq: u64,
}

/// What a future dropped before it resolved leaves for the loop's next turn to undo.
enum Abandoned {
    /// A sleep's timer, cancelled so that the loop does not wake for it.
    Timer(TimerId),
    /// A dial's connection, which came up with nobody to take it, closed at once.
    Conn(ConnId),
}

/// The loop has stopped, or is gone, so it takes no more work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the loop has stopped")
    }
}

impl std::error::Error for Stopped {}

/// How [`ClientLoop::with_options`] builds a loop. The default builds what [`ClientLoop::new`] builds.
///
/// `#[non_exhaustive]`, so build one by mutating [`LoopOptions::default`].
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct LoopOptions {
    /// A ring from [`setup_ring`](super::setup_ring) to run on, for a process that forks its credential broker before
    /// any thread exists. `None` (the default) sets up a ring of the loop's own.
    pub ring: Option<RingFd>,
    /// Sizing for the pool that runs [`offload`](ClientLoop::offload) and
    /// [`run_blocking`](LoopHandle::run_blocking) jobs. A floor of 0 keeps no worker thread while the pool is idle.
    pub pool: OffloadBounds,
}

type OnConnect<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, Result<ConnId, Errno>)>;
type OnReply<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, Result<Message, CloseReason>)>;
type OnMessage<U, F> = Box<dyn FnMut(&mut ClientLoop<U, F>, Message)>;
type OnClose<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, CloseReason)>;
#[cfg(feature = "net-client-starttls")]
type OnTls<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, Result<(), CloseReason>)>;
#[cfg(feature = "net-client-udp")]
type OnDatagram<U, F> = Box<dyn FnMut(&mut ClientLoop<U, F>, Result<Vec<u8>, Errno>)>;
type OnTimer<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>)>;
type OnJob<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>, Box<dyn Any + Send>)>;
type Work<U, F> = Box<dyn FnOnce(&mut ClientLoop<U, F>) + Send>;
/// The work handles queue for the loop. `None` once the loop is gone, so a late submit is refused rather than queued
/// where nothing will run it.
type Inbox<U, F> = Mutex<Option<VecDeque<Work<U, F>>>>;
/// A finished job's token and its boxed result.
type Finished = (u64, Box<dyn Any + Send>);

/// Marks the loop as running a turn until it drops, and then puts back what was there before, so a turn that a
/// callback starts is refused.
struct InTurn(Rc<Cell<bool>>, bool);

impl InTurn {
    fn mark(in_turn: &Rc<Cell<bool>>) -> InTurn {
        InTurn(Rc::clone(in_turn), in_turn.replace(true))
    }
}

impl Drop for InTurn {
    fn drop(&mut self) {
        self.0.set(self.1);
    }
}

/// A single-threaded loop that runs a [`Client`] through callbacks.
///
/// It owns a client and its ring and runs on one thread. Each operation takes a callback, which the loop runs on that
/// thread with the loop itself when the operation ends, so a callback can start the next operation. A timer and a
/// blocking job, which runs on the loop's elastic pool, answer the same way. A [`LoopHandle`] is `Send` and `Sync`. It
/// runs work on the loop thread from any other, and [`LoopHandle::call`] answers through a [`Pending`] that the caller
/// awaits or blocks for. The loop sleeps in its ring until a completion, a timer, a finished job or a handle's work
/// wakes it.
///
/// A callback that the loop drops unrun, because its connection or the loop went first, is dropped with what it
/// captured, so a [`Reply`] inside it answers [`Dropped`].
///
/// Each operation also has a future form, such as [`request_fut`](Self::request_fut), which the operation's callback
/// fills. A task ([`spawn`](Self::spawn)) is a future that the loop polls on its thread, so a task can await them, and
/// so can any other executor on the loop thread. Since each turn polls the tasks, [`run`](Self::run),
/// [`turn`](Self::turn) and [`turn_ready`](Self::turn_ready) need `'static` connection state and framer.
///
/// Another loop can drive this one instead of [`run`](Self::run), on the same thread. The host polls the ring's
/// descriptor ([`as_fd`](std::os::fd::AsFd::as_fd)) and calls [`turn_ready`](Self::turn_ready) whenever it reads
/// ready, as a server does with `Server::add_reader` or an async runtime with its own fd watcher. When the host's own
/// code starts operations on the loop, it calls [`flush`](Self::flush) at the end of its tick.
pub struct ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    // First, so the client drains its ring before the callbacks drop.
    client: Client<U, F>,
    connects: HashMap<ConnId, OnConnect<U, F>>,
    /// The callbacks of requests awaiting a reply, with their connections.
    replies: HashMap<RequestId, (ConnId, OnReply<U, F>)>,
    messages: HashMap<ConnId, OnMessage<U, F>>,
    closes: HashMap<ConnId, OnClose<U, F>>,
    #[cfg(feature = "net-client-starttls")]
    tls: HashMap<ConnId, OnTls<U, F>>,
    #[cfg(feature = "net-client-udp")]
    datagrams: HashMap<SockId, OnDatagram<U, F>>,
    /// Timers by deadline, then by the order they were set.
    timers: BTreeMap<(Instant, u64), OnTimer<U, F>>,
    next_timer: u64,
    /// The values of [`insert_local`](Self::insert_local), by type. After `client`, so they drop once its ring has
    /// drained, as the callbacks do.
    locals: HashMap<TypeId, Box<dyn Any>>,
    pool: Arc<SharedPool>,
    /// The continuations of jobs on the pool, by token.
    jobs: HashMap<u64, OnJob<U, F>>,
    next_job: u64,
    /// Jobs queued since the pool was last flushed.
    unflushed: usize,
    finished: Arc<Mutex<VecDeque<Finished>>>,
    inbox: Arc<Inbox<U, F>>,
    shared: Arc<LoopShared>,
    /// What futures dropped before they resolved left behind, which the next turn undoes before it waits.
    abandoned: Rc<RefCell<Vec<Abandoned>>>,
    /// Set while a turn runs or a task is polled, so that [`turn`](Self::turn), [`turn_ready`](Self::turn_ready) and
    /// [`run`](Self::run) can refuse to run inside one.
    in_turn: Rc<Cell<bool>>,
    /// This loop's identity, which a [`TaskLoop`] checks, since two loops on one thread both number their tasks from
    /// the same start.
    loop_id: u64,
    /// **Last**, since fields drop in declaration order, so the tasks still pending drop after every callback that
    /// could still settle one of their futures.
    tasks: Tasks<()>,
}

/// A `Send` and `Sync` handle to a [`ClientLoop`], which runs work on the loop thread. Cloning it is cheap.
pub struct LoopHandle<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    inbox: Arc<Inbox<U, F>>,
    shared: Arc<LoopShared>,
    pool: Arc<SharedPool>,
}

impl<U, F> Clone for LoopHandle<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    fn clone(&self) -> Self {
        LoopHandle {
            inbox: Arc::clone(&self.inbox),
            shared: Arc::clone(&self.shared),
            pool: Arc::clone(&self.pool),
        }
    }
}

impl<U, F> std::fmt::Debug for LoopHandle<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopHandle").finish_non_exhaustive()
    }
}

impl<U, F> LoopHandle<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    /// Run `work` on the loop thread at the loop's next turn.
    ///
    /// # Errors
    ///
    /// [`Stopped`] once the loop is stopped or gone, and `work` is dropped.
    pub fn submit(&self, work: impl FnOnce(&mut ClientLoop<U, F>) + Send + 'static) -> Result<(), Stopped> {
        if self.shared.stop_requested() {
            return Err(Stopped);
        }
        // Queue under the lock, then poke, or the loop can drain before the work is there and park again.
        {
            let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            let Some(queue) = inbox.as_mut() else {
                return Err(Stopped);
            };
            queue.push_back(Box::new(work));
        }
        self.shared.wake.poke();
        Ok(())
    }

    /// Run `work` on the loop thread with the [`Reply`] that answers the returned [`Pending`]. The work may answer at
    /// once or keep the reply in a callback that answers later. A call that the loop refuses or drops answers
    /// [`Dropped`].
    pub fn call<R: Send + 'static>(
        &self,
        work: impl FnOnce(&mut ClientLoop<U, F>, Reply<R>) + Send + 'static,
    ) -> Pending<R> {
        let (reply, pending) = reply::pair();
        let _ = self.submit(move |event_loop| work(event_loop, reply));
        pending
    }

    /// Run `job` on the loop's pool, off the loop thread, for blocking work whose result reaches the loop by other
    /// means. A TLS handshake of [`set_tls_handshake`](ClientLoop::set_tls_handshake) is one.
    ///
    /// # Errors
    ///
    /// [`Errno::EAGAIN`] when no worker thread can take the job. The job is dropped unrun rather than run on the
    /// calling thread, which is the loop thread for a handler that the loop called.
    pub fn run_blocking(&self, job: impl FnOnce() + Send + 'static) -> crate::Result<()> {
        self.pool
            .try_submit(Box::new(job), &self.shared.wake)
            .map_err(|_| Errno::EAGAIN.into())
    }

    /// Stop the loop. [`ClientLoop::run`] returns at its next turn, and the loop takes no more work.
    pub fn stop(&self) {
        self.shared.request_stop();
        self.shared.wake.poke();
    }
}

impl<U, F> ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    /// A loop over a client with the given config and reply `framer`. Where io_uring is unavailable it fails as
    /// [`Client::new`] does.
    pub fn new(config: super::ClientConfig, framer: F) -> crate::Result<Self> {
        Self::with_options(config, framer, LoopOptions::default())
    }

    /// As [`new`](Self::new), on the ring and with the pool that `opts` gives. It refuses a ring as
    /// [`Client::with_ring`] does, and pool bounds past the thread cap with [`Error::Validation`]. It fails with
    /// [`Errno::EAGAIN`] when the kernel refuses the first submit for want of memory.
    pub fn with_options(config: super::ClientConfig, framer: F, opts: LoopOptions) -> crate::Result<Self> {
        let widest = opts.pool.floor.max(opts.pool.ceiling);
        if widest > MAX_OFFLOAD_THREADS {
            return Err(Error::Validation(format!(
                "LoopOptions::pool asks for {widest} worker threads; the pool is bounded at {MAX_OFFLOAD_THREADS}"
            )));
        }
        let mut client = match opts.ring {
            Some(ring) => Client::with_ring(config, framer, ring)?,
            None => Client::new(config, framer)?,
        };
        client.pin_wake()?;
        let shared = Arc::clone(&client.core.engine.shared);
        // `activate` needs the wake READ armed first. The READ goes to the kernel and the loop parks before any turn,
        // so a host that waits on the descriptor before its first `turn_ready` hears a poke.
        client.core.engine.submit_and_flush_overflow()?;
        if client.core.engine.ring.staged_count() > 0 {
            return Err(Errno::EAGAIN.into());
        }
        shared.wake.activate();
        shared.wake.rest();
        Ok(ClientLoop {
            client,
            connects: HashMap::new(),
            replies: HashMap::new(),
            messages: HashMap::new(),
            closes: HashMap::new(),
            #[cfg(feature = "net-client-starttls")]
            tls: HashMap::new(),
            #[cfg(feature = "net-client-udp")]
            datagrams: HashMap::new(),
            timers: BTreeMap::new(),
            next_timer: 0,
            locals: HashMap::new(),
            pool: SharedPool::new(JOB_WORKER, opts.pool),
            jobs: HashMap::new(),
            next_job: 0,
            unflushed: 0,
            finished: Arc::new(Mutex::new(VecDeque::new())),
            inbox: Arc::new(Mutex::new(Some(VecDeque::new()))),
            shared,
            abandoned: Rc::new(RefCell::new(Vec::new())),
            in_turn: Rc::new(Cell::new(false)),
            loop_id: {
                // Plain std atomic: an id fetch is not a cross-thread protocol, and loom need not model it.
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            },
            tasks: Tasks::new(),
        })
    }

    /// A handle for other threads.
    pub fn handle(&self) -> LoopHandle<U, F> {
        LoopHandle {
            inbox: Arc::clone(&self.inbox),
            shared: Arc::clone(&self.shared),
            pool: Arc::clone(&self.pool),
        }
    }

    /// Install the kernel-TLS handshake handler, as [`Client::set_tls_handshake`] does. The handler runs on the loop
    /// thread, so it hands the handshake to [`LoopHandle::run_blocking`] or another thread of its own.
    pub fn set_tls_handshake<H>(&mut self, handler: H)
    where
        H: FnMut(OwnedFd, super::TlsConnectContext<'_>, super::ConnectDeferral) + 'static,
    {
        self.client.set_tls_handshake(handler);
    }

    /// Dial `addr` with the per-connection state `state`, and run `done` with the connection once it is up or with
    /// the errno of its failure.
    ///
    /// # Errors
    ///
    /// The synchronous failures of [`Client::connect_start_with_state`], after which `done` is dropped unrun.
    pub fn connect(
        &mut self,
        addr: ServerAddr,
        opts: ConnectOpts,
        state: U,
        done: impl FnOnce(&mut Self, Result<ConnId, Errno>) + 'static,
    ) -> io::Result<ConnId> {
        let conn = self.client.connect_start_with_state(addr, opts, state)?;
        self.connects.insert(conn, Box::new(done));
        Ok(conn)
    }

    /// Send `pdu` on `conn` as a request, and run `done` with its reply, or with the reason the connection closed
    /// first. It needs [`match_replies`](super::ClientConfig::match_replies), without which no reply is matched to a
    /// request and `done` runs only at the close.
    ///
    /// # Errors
    ///
    /// The errors of [`Client::send`], after which `done` is dropped unrun.
    pub fn request(
        &mut self,
        conn: ConnId,
        pdu: Vec<u8>,
        done: impl FnOnce(&mut Self, Result<Message, CloseReason>) + 'static,
    ) -> io::Result<RequestId> {
        let id = self.client.send(conn, pdu)?;
        self.replies.insert(id, (conn, Box::new(done)));
        Ok(id)
    }

    /// Send `pdu` on `conn` with nothing awaiting a reply, as [`Client::send_oneway`] does.
    ///
    /// # Errors
    ///
    /// The errors of [`Client::send_oneway`].
    pub fn send(&mut self, conn: ConnId, pdu: Vec<u8>) -> io::Result<()> {
        self.client.send_oneway(conn, pdu)
    }

    /// Run `handler` with each message on `conn` that answers no request, which is a push, or any reply when
    /// [`match_replies`](super::ClientConfig::match_replies) is off. It replaces the connection's earlier handler and
    /// lasts until the connection closes. A message that arrives with no handler is dropped, and a client that scrubs
    /// its buffers scrubs it.
    pub fn on_message(&mut self, conn: ConnId, handler: impl FnMut(&mut Self, Message) + 'static) {
        if self.knows(conn) {
            self.messages.insert(conn, Box::new(handler));
        }
    }

    /// Run `done` with the reason once `conn` closes. It replaces the connection's earlier close callback. A connect
    /// that fails drops it unrun, since the connect's own callback has the failure.
    pub fn on_close(&mut self, conn: ConnId, done: impl FnOnce(&mut Self, CloseReason) + 'static) {
        if self.knows(conn) {
            self.closes.insert(conn, Box::new(done));
        }
    }

    /// Whether the loop will still report on `conn`, which is serving or still connecting.
    fn knows(&self, conn: ConnId) -> bool {
        self.client.is_open(conn) || self.connects.contains_key(&conn)
    }

    /// Close `conn` once what is queued is sent, as [`Client::close`] does. Its callbacks run as it closes.
    pub fn close(&mut self, conn: ConnId) {
        self.client.close(conn);
    }

    /// Close `conn` at once and drop what is queued to send, as [`Client::close_now`] does. Its callbacks run as it
    /// closes. A connection that is still dialing is not open, and this does not reach it.
    pub fn close_now(&mut self, conn: ConnId) {
        self.client.close_now(conn);
    }

    /// Whether `conn` is open, as [`Client::is_open`] answers. A connection that is still dialing is not open yet, and
    /// one that is closing stays open until it has closed.
    pub fn is_open(&self, conn: ConnId) -> bool {
        self.client.is_open(conn)
    }

    /// The configuration of the loop's client.
    pub fn config(&self) -> &super::ClientConfig {
        &self.client.cfg
    }

    /// The per-connection state of `conn`, as [`Client::conn_state`] gives it.
    pub fn conn_state(&mut self, conn: ConnId) -> Option<&mut U> {
        self.client.conn_state(conn)
    }

    /// Keep `value` on the loop as its value of type `T`, and return the value it replaces. Work that a
    /// [`LoopHandle`] submits must be `Send`, so a module keeps its per-loop state here, where that work finds it by
    /// type. The value drops with the loop, once the client has drained its ring.
    pub fn insert_local<T: 'static>(&mut self, value: T) -> Option<T> {
        let old = self.locals.insert(TypeId::of::<T>(), Box::new(value))?;
        let old = old
            .downcast::<T>()
            .unwrap_or_else(|_| unreachable!("a local is kept under its own type"));
        Some(*old)
    }

    /// The loop's value of type `T`, from [`insert_local`](Self::insert_local).
    pub fn local<T: 'static>(&self) -> Option<&T> {
        self.locals.get(&TypeId::of::<T>())?.downcast_ref()
    }

    /// The loop's value of type `T`, mutably.
    pub fn local_mut<T: 'static>(&mut self) -> Option<&mut T> {
        self.locals.get_mut(&TypeId::of::<T>())?.downcast_mut()
    }

    /// Start TLS on `conn`, as [`Client::start_tls`] does, and run `done` once it is up or with the reason the
    /// connection closed first.
    ///
    /// # Errors
    ///
    /// The errors of [`Client::start_tls`], after which `done` is dropped unrun.
    #[cfg(feature = "net-client-starttls")]
    pub fn start_tls(
        &mut self,
        conn: ConnId,
        done: impl FnOnce(&mut Self, Result<(), CloseReason>) + 'static,
    ) -> io::Result<()> {
        self.client.start_tls(conn)?;
        self.tls.insert(conn, Box::new(done));
        Ok(())
    }

    /// Open a UDP socket connected to `peer`, as [`Client::open_udp`] does, and run `handler` with each datagram that
    /// arrives on it or each failure the socket reports, until the socket closes.
    ///
    /// # Errors
    ///
    /// The errors of [`Client::open_udp`].
    #[cfg(feature = "net-client-udp")]
    pub fn open_udp(
        &mut self,
        peer: std::net::SocketAddr,
        handler: impl FnMut(&mut Self, Result<Vec<u8>, Errno>) + 'static,
    ) -> io::Result<SockId> {
        let sock = self.client.open_udp(peer)?;
        self.datagrams.insert(sock, Box::new(handler));
        Ok(sock)
    }

    /// Send a datagram on `sock`, as [`Client::send_datagram`] does.
    ///
    /// # Errors
    ///
    /// The errors of [`Client::send_datagram`].
    #[cfg(feature = "net-client-udp")]
    pub fn send_datagram(&mut self, sock: SockId, datagram: Vec<u8>) -> io::Result<()> {
        self.client.send_datagram(sock, datagram)
    }

    /// Close `sock`, as [`Client::close_udp`] does. Its handler runs no more.
    #[cfg(feature = "net-client-udp")]
    pub fn close_udp(&mut self, sock: SockId) {
        self.client.close_udp(sock);
        self.datagrams.remove(&sock);
    }

    /// Run `fire` on the loop thread once `after` has passed. A period too long for the clock to hold is cut to
    /// `u32::MAX` seconds.
    pub fn timer(&mut self, after: Duration, fire: impl FnOnce(&mut Self) + 'static) -> TimerId {
        let now = Instant::now();
        let id = TimerId {
            at: now.checked_add(after).unwrap_or_else(|| now + FAR_OFF),
            seq: self.next_timer,
        };
        self.next_timer += 1;
        self.timers.insert((id.at, id.seq), Box::new(fire));
        id
    }

    /// Cancel a timer that has not fired, and answer whether it was still set.
    pub fn cancel_timer(&mut self, id: TimerId) -> bool {
        self.timers.remove(&(id.at, id.seq)).is_some()
    }

    /// Run `job` on the loop's pool, off the loop thread, and run `done` on the loop thread with its result. `done`
    /// gets [`JoinError::Panic`] with the payload of the job's panic, or [`JoinError::Refused`] when no worker thread
    /// can take the job. It is for work that blocks and that the ring cannot do, such as a call into a library that
    /// talks to a server over sockets of its own, so the job never runs on the loop thread.
    pub fn offload<T: Send + 'static>(
        &mut self,
        job: impl FnOnce() -> T + Send + 'static,
        done: impl FnOnce(&mut Self, Result<T, JoinError>) + 'static,
    ) {
        let token = self.next_job;
        self.next_job += 1;
        self.jobs.insert(
            token,
            Box::new(move |event_loop: &mut Self, outcome: Box<dyn Any + Send>| {
                let outcome = outcome
                    .downcast::<Result<T, JoinError>>()
                    .unwrap_or_else(|_| unreachable!("a job's outcome is its own type"));
                done(event_loop, *outcome);
            }),
        );
        let finished = Arc::clone(&self.finished);
        let shared = Arc::clone(&self.shared);
        let run: Job = Box::new(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).map_err(JoinError::Panic);
            publish(&finished, &shared.wake, (token, Box::new(outcome)));
        });
        match self.pool.try_enqueue(run) {
            Ok(()) => self.unflushed += 1,
            // The refusal reaches `done` in a later turn, as an answer does.
            Err(refused) => {
                drop(refused);
                let outcome: Result<T, JoinError> = Err(JoinError::Refused);
                publish(&self.finished, &self.shared.wake, (token, Box::new(outcome)));
            }
        }
    }

    /// Stop the loop from its own thread, as [`LoopHandle::stop`] does.
    pub fn stop(&mut self) {
        self.shared.request_stop();
        // The park reads the wake and never the stop flag, so a stop that does not poke leaves the next turn waiting
        // in the ring for a completion that nothing owes it.
        self.shared.wake.poke();
    }

    /// Take the inbox and drop the work still in it, so a reply that the work holds answers and a later submit is
    /// refused.
    fn close_inbox(&mut self) {
        let queued = self.inbox.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(queued);
    }

    /// Mark a turn as running, or refuse it inside one, which would otherwise wait in the ring for work that only its
    /// caller's return can bring.
    fn enter_turn(&self) -> crate::Result<InTurn> {
        if self.in_turn.get() {
            return Err(Errno::EDEADLK.into());
        }
        Ok(InTurn::mark(&self.in_turn))
    }

    /// Undo what futures dropped before they resolved left behind.
    fn cancel_abandoned(&mut self) {
        // Taken out first, since dropping a timer's callback may drop a sleep that joins the list.
        let abandoned = std::mem::take(&mut *self.abandoned.borrow_mut());
        for left in abandoned {
            match left {
                Abandoned::Timer(timer) => {
                    self.cancel_timer(timer);
                }
                Abandoned::Conn(conn) => self.close_now(conn),
            }
        }
    }

    /// Run the work handles queued, finished jobs, due timers and the client's events.
    ///
    /// Work and finished jobs are taken one at a time, up to what was queued when the pass began, so a callback that
    /// panics leaves the rest queued for the next turn rather than dropping it in the unwind.
    fn deliver_ready(&mut self) {
        let queued = self
            .inbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(0, VecDeque::len);
        for _ in 0..queued {
            let next = self
                .inbox
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
                .and_then(VecDeque::pop_front);
            let Some(work) = next else {
                break;
            };
            work(self);
        }
        let finished = self.finished.lock().unwrap_or_else(|e| e.into_inner()).len();
        for _ in 0..finished {
            let next = self.finished.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
            let Some((token, outcome)) = next else {
                break;
            };
            if let Some(done) = self.jobs.remove(&token) {
                done(self, outcome);
            }
        }
        let now = Instant::now();
        let due: Vec<(Instant, u64)> = self.timers.range(..=(now, u64::MAX)).map(|(key, _)| *key).collect();
        for key in due {
            if let Some(fire) = self.timers.remove(&key) {
                fire(self);
            }
        }
        while let Some(event) = self.client.events.pop_front() {
            self.route(event);
        }
    }

    /// Run the callback that `event` answers.
    fn route(&mut self, event: Event) {
        match event {
            Event::Connected { conn } => {
                if let Some(done) = self.connects.remove(&conn) {
                    done(self, Ok(conn));
                }
            }
            Event::ConnectFailed { conn, err } => {
                // A connection that never came up reports nothing more, so what was set on its id goes.
                self.messages.remove(&conn);
                self.closes.remove(&conn);
                #[cfg(feature = "net-client-starttls")]
                self.tls.remove(&conn);
                if let Some(done) = self.connects.remove(&conn) {
                    done(self, Err(err));
                }
            }
            Event::Reply { conn, id, header, body } => {
                let message = Message { header, body };
                if id == RequestId::UNSOLICITED {
                    self.deliver_message(conn, message);
                } else if let Some((_, done)) = self.replies.remove(&id) {
                    done(self, Ok(message));
                }
            }
            Event::Closed { conn, reason } => {
                let mut owed: Vec<RequestId> = self
                    .replies
                    .iter()
                    .filter(|(_, (owner, _))| *owner == conn)
                    .map(|(id, _)| *id)
                    .collect();
                owed.sort();
                // No later event answers what this one owes, so every callback runs before a panic among them goes on.
                let mut first_panic = None;
                let mut ran = |outcome: std::thread::Result<()>| {
                    if let Err(panic) = outcome {
                        first_panic.get_or_insert(panic);
                    }
                };
                for id in owed {
                    if let Some((_, done)) = self.replies.remove(&id) {
                        ran(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            done(self, Err(reason))
                        })));
                    }
                }
                self.messages.remove(&conn);
                #[cfg(feature = "net-client-starttls")]
                if let Some(done) = self.tls.remove(&conn) {
                    ran(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        done(self, Err(reason))
                    })));
                }
                if let Some(done) = self.closes.remove(&conn) {
                    ran(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        done(self, reason)
                    })));
                }
                if let Some(panic) = first_panic {
                    std::panic::resume_unwind(panic);
                }
            }
            #[cfg(feature = "net-client-starttls")]
            Event::TlsStarted { conn } => {
                if let Some(done) = self.tls.remove(&conn) {
                    done(self, Ok(()));
                }
            }
            #[cfg(feature = "net-client-udp")]
            Event::Datagram { sock, data } => self.deliver_datagram(sock, Ok(data)),
            #[cfg(feature = "net-client-udp")]
            Event::DatagramFailed { sock, err } => self.deliver_datagram(sock, Err(err)),
        }
    }

    /// Run the message handler of `conn`, which goes back unless the call replaced it or the connection went. It goes
    /// back when it panics too, so the connection is not left open with nobody to hear it. A message with no handler
    /// reaches nobody who could scrub it, so it is scrubbed here where the client scrubs.
    fn deliver_message(&mut self, conn: ConnId, mut message: Message) {
        let Some(mut handler) = self.messages.remove(&conn) else {
            if self.client.cfg.scrub_buffers {
                crate::scrub::scrub_vec(&mut message.header);
                message.body.scrub_owned();
            }
            return;
        };
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(self, message)));
        if self.client.is_open(conn) {
            self.messages.entry(conn).or_insert(handler);
        }
        if let Err(panic) = ran {
            std::panic::resume_unwind(panic);
        }
    }

    /// Run the handler of `sock`, which goes back unless the call replaced it or closed the socket. It goes back when
    /// it panics too.
    #[cfg(feature = "net-client-udp")]
    fn deliver_datagram(&mut self, sock: SockId, outcome: Result<Vec<u8>, Errno>) {
        let Some(mut handler) = self.datagrams.remove(&sock) else {
            return;
        };
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(self, outcome)));
        if self.client.udp.is_live(sock) {
            self.datagrams.entry(sock).or_insert(handler);
        }
        if let Err(panic) = ran {
            std::panic::resume_unwind(panic);
        }
    }
}

impl<U: 'static, F> ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing + 'static,
{
    /// Run the loop until it is stopped. Work that a handle queued and the loop did not run is dropped as `run`
    /// returns, so a call that it held answers [`Dropped`].
    ///
    /// A callback's panic goes on to the host, and the loop is left as [`turn`](Self::turn) leaves it.
    ///
    /// # Errors
    ///
    /// A failure of the ring, and [`Errno::EDEADLK`] when a callback of this loop calls it, since the turn that runs it
    /// has not returned.
    pub fn run(&mut self) -> crate::Result<()> {
        let _in_turn = self.enter_turn()?;
        self.shared.wake.unpark_awake();
        self.or_recover(|event_loop| {
            while !event_loop.shared.stop_requested() {
                event_loop.turn_once(None)?;
            }
            Ok(())
        })?;
        self.close_inbox();
        Ok(())
    }

    /// Run what is ready, then wait in the ring for at most `wait`, or until the next timer when that is sooner, and
    /// run what the wait brought. `None` waits until something happens.
    ///
    /// A callback's panic goes on to the host. The loop is left with its descriptor ready, so the next turn runs what
    /// the panic left.
    ///
    /// # Errors
    ///
    /// A failure of the ring, and [`Errno::EDEADLK`] when a callback of this loop calls it, since the turn that runs it
    /// has not returned.
    pub fn turn(&mut self, wait: Option<Duration>) -> crate::Result<()> {
        let _in_turn = self.enter_turn()?;
        self.shared.wake.unpark_awake();
        self.or_recover(|event_loop| event_loop.turn_once(wait))
    }

    /// Run what is ready and return without waiting, for a host loop that drives this one on the same thread in place
    /// of [`run`](Self::run). The host polls the descriptor of [`as_fd`](std::os::fd::AsFd::as_fd) and calls this
    /// whenever it reads ready.
    ///
    /// Before it returns, it arms a ring timer for the earliest of the loop's timers and leaves the loop parked, so a
    /// completion, a timer that comes due, a finished job and a handle's work each make the descriptor read ready. It
    /// runs a bounded number of passes, so a flood of completions cannot hold the host, and what is left keeps the
    /// descriptor ready. It does not end the loop at a [`stop`](Self::stop), which the host reads with
    /// [`is_stopped`](Self::is_stopped).
    ///
    /// A callback's panic goes on to the host. The loop is left with its descriptor ready, so the next turn runs what
    /// the panic left.
    ///
    /// # Errors
    ///
    /// A failure of the ring, and [`Errno::EDEADLK`] when a callback of this loop calls it. [`Errno::EAGAIN`] when the
    /// kernel refuses the last submit for want of memory. The descriptor may then never read ready, so the host calls
    /// [`flush`](Self::flush) again after a delay.
    pub fn turn_ready(&mut self) -> crate::Result<()> {
        let _in_turn = self.enter_turn()?;
        self.shared.wake.unpark_awake();
        self.or_recover(Self::ready_passes)?;
        self.submitted_all()
    }

    /// Run `body`, a run, a turn or a flush, and pass on its result or its panic. One that ends early has skipped its
    /// last submit and its park, so what it staged goes out, and a `NOP` makes the descriptor read ready for the next
    /// turn to finish the work. The wake READ goes back first, since an early end can leave none in flight.
    fn or_recover(&mut self, body: impl FnOnce(&mut Self) -> crate::Result<()>) -> crate::Result<()> {
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(self)));
        if !matches!(ran, Ok(Ok(()))) {
            let _ = self.client.ensure_wake_armed();
            let _ = self.client.stage_nop();
            let _ = self.client.core.engine.submit_and_flush_overflow();
            self.shared.wake.rest();
        }
        match ran {
            Ok(ran) => ran,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// The passes of [`turn_ready`](Self::turn_ready).
    fn ready_passes(&mut self) -> crate::Result<()> {
        /// Passes before the host gets its thread back.
        const PASSES: u32 = 8;
        self.client.ensure_wake_armed()?;
        for pass in 1..=PASSES {
            self.client.core.engine.submit_and_flush_overflow()?;
            self.client.core.tick_clock();
            let mut reaped = false;
            while let Some(cqe) = self.client.core.engine.ring.reap() {
                reaped = true;
                self.client.dispatch(cqe)?;
            }
            let _ = self.client.core.take_pool_freed();
            self.run_ready()?;
            self.cancel_abandoned();
            let pool = flush_pool(&self.pool, std::mem::take(&mut self.unflushed));
            // A timer a callback set that is due already, such as one of no delay, runs in the next pass rather than
            // through a ring timer and the host's wait.
            let due = self.timers.keys().next().is_some_and(|(at, _)| *at <= Instant::now());
            if (reaped || due) && pass < PASSES {
                continue;
            }
            self.arm_ring_timer(pool)?;
            // What the callbacks staged goes out before the host waits.
            self.client.core.engine.submit_and_flush_overflow()?;
            match self.shared.wake.park() {
                Park::Block => return Ok(()),
                Park::Drain if pass < PASSES => {}
                Park::Drain => {
                    // The passes are spent with a poke owed, so the loop rests and pokes itself to leave the descriptor
                    // ready.
                    self.shared.wake.rest();
                    self.shared.wake.poke();
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Hand the kernel what the host's own code started on the loop outside [`turn_ready`](Self::turn_ready), as a host
    /// does at the end of each of its ticks. An operation started there is only staged until a turn submits it, and a
    /// timer set or a job queued there waits for one too, so a host whose code starts operations calls this once that
    /// code is done. Inside a turn it does nothing, since the turn submits what its callbacks start.
    ///
    /// It leaves the loop parked, as `turn_ready` does, so a host that turned the loop with [`turn`](Self::turn) calls
    /// this before it waits on the descriptor.
    ///
    /// # Errors
    ///
    /// A failure of the ring, and [`Errno::EAGAIN`] as [`turn_ready`](Self::turn_ready) answers it.
    pub fn flush(&mut self) -> crate::Result<()> {
        if self.in_turn.get() {
            return Ok(());
        }
        self.or_recover(|event_loop| {
            event_loop.shared.wake.rest();
            event_loop.cancel_abandoned();
            let pool = flush_pool(&event_loop.pool, std::mem::take(&mut event_loop.unflushed));
            event_loop.arm_ring_timer(pool)?;
            event_loop.client.core.engine.submit_and_flush_overflow()?;
            Ok(())
        })?;
        self.submitted_all()
    }

    /// Submit once more what the kernel left staged, and fail with [`Errno::EAGAIN`] if it takes none of it again. It
    /// refuses a submit only for want of memory, and a host that then waits on the descriptor would wait for
    /// operations, the wake's `READ` among them, that the kernel never saw.
    fn submitted_all(&mut self) -> crate::Result<()> {
        let engine = &mut self.client.core.engine;
        if engine.ring.staged_count() > 0 {
            engine.submit_and_flush_overflow()?;
        }
        if engine.ring.staged_count() > 0 {
            return Err(Errno::EAGAIN.into());
        }
        Ok(())
    }

    /// Whether the loop was asked to stop, by [`stop`](Self::stop) or [`LoopHandle::stop`]. [`run`](Self::run) returns
    /// once it is, and a host that drives the loop with [`turn_ready`](Self::turn_ready) lets it go. A server reader
    /// that turns the loop answers `false` then, so the server stops watching the ring.
    pub fn is_stopped(&self) -> bool {
        self.shared.stop_requested()
    }

    /// Arm a ring timer for the earliest of the timers and the pool's next deadline, unless one at least as early is in
    /// flight, and cancel the ring timer when no deadline is left. A ring timer whose timer was cancelled while a later
    /// one remains completes for nothing, and the turn it starts finds nothing due.
    fn arm_ring_timer(&mut self, pool: Option<Duration>) -> crate::Result<()> {
        let now = Instant::now();
        let timer = self.timers.keys().next().map(|(at, _)| *at);
        let pool = pool.map(|d| now.checked_add(d).unwrap_or(now + FAR_OFF));
        let Some(due) = [timer, pool].into_iter().flatten().min() else {
            self.client.cancel_ring_timer()?;
            return Ok(());
        };
        if self.client.ring_timer().is_some_and(|armed| armed <= due) {
            return Ok(());
        }
        self.client.arm_ring_timer(due)?;
        Ok(())
    }

    fn turn_once(&mut self, wait: Option<Duration>) -> crate::Result<()> {
        self.client.ensure_wake_armed()?;
        self.run_ready()?;
        self.cancel_abandoned();
        let now = Instant::now();
        let timer = self
            .timers
            .keys()
            .next()
            .map(|(at, _)| at.saturating_duration_since(now));
        let pool = flush_pool(&self.pool, std::mem::take(&mut self.unflushed));
        let timeout = [wait, timer, pool].into_iter().flatten().min();
        match self.shared.wake.park() {
            Park::Block => {
                let waited = self.client.core.engine.ring.submit_and_wait_for(1, timeout);
                self.shared.wake.unpark_awake();
                waited?;
            }
            Park::Drain => self.client.core.engine.submit_and_flush_overflow()?,
        }
        self.client.core.tick_clock();
        while let Some(cqe) = self.client.core.engine.ring.reap() {
            self.client.dispatch(cqe)?;
        }
        let _ = self.client.core.take_pool_freed();
        self.run_ready()
    }

    /// Run everything that is ready without waiting, the outcomes of TLS handshakes and then the callbacks, and poll
    /// the tasks that they woke.
    fn run_ready(&mut self) -> crate::Result<()> {
        // A handshake's outcome arrives with a poke, which writes no completion while the loop is awake.
        self.client.drain_handshake_outcomes()?;
        // In a pass, so a callback that wakes a task leaves the poke to the drain that ends it.
        in_pass(self, &mut (), |event_loop, _| event_loop.deliver_ready());
        Ok(())
    }
}

/// The ring's descriptor, which reads ready while the loop has something to run, for a host loop that drives this one
/// with [`turn_ready`](ClientLoop::turn_ready).
impl<U, F> std::os::fd::AsFd for ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.client.ring_fd()
    }
}

impl<U, F> Drop for ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    /// Close the inbox, so a handle's later submit is refused, and drop the work still queued in it, so a call it held
    /// answers at once rather than when the last handle goes.
    fn drop(&mut self) {
        self.close_inbox();
    }
}

impl<U, F> std::fmt::Debug for ClientLoop<U, F>
where
    F: FnMut(&[u8], &mut U) -> Framing,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientLoop")
            .field("client", &self.client)
            .field("timers", &self.timers.len())
            .field("jobs", &self.jobs.len())
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, not(loom)))]
mod tests;

// loom models of the handle's hand-off, driving the shipping `submit` and the reply pair.
#[cfg(all(test, loom))]
mod loom_tests;
