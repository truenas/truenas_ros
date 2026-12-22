//! The client's public event vocabulary: connection/request identifiers, the [`Event`] the caller drains from
//! [`next_event`](super::Client::next_event), and the per-connect [`ConnectOpts`].

use crate::errno::Errno;
use crate::net::core::protocol::{Body, CloseReason};
use crate::uring::personality::Personality;
use std::net::SocketAddr;
use std::time::Duration;

/// The 24-bit pool slot a `ConnId`/`RequestId` packs, mirroring the codec's `SLOT_MASK`.
const SLOT_BITS: u32 = 24;
const SLOT_MASK: u64 = (1 << SLOT_BITS) - 1;

/// A stale-safe handle to one client connection: its pool slot plus the slot's generation, so a handle retained past
/// the connection's close never aliases a later connection recycled into the same slot.
///
/// Packed into a `u64` with the slot in the low 24 bits and the generation above it. Dropping the generation's top 24
/// bits is unobservable, since no slot reaches 2^40 recycles.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ConnId(u64);

impl ConnId {
    pub(super) fn new(slot: u32, generation: u64) -> ConnId {
        ConnId((u64::from(slot) & SLOT_MASK) | (generation << SLOT_BITS))
    }

    /// `(slot, generation)` for the liveness check and kernel routing.
    pub(super) fn parts(self) -> (u32, u64) {
        ((self.0 & SLOT_MASK) as u32, self.0 >> SLOT_BITS)
    }
}

/// A stale-safe handle to one datagram socket of a client, from [`open_udp`](super::Client::open_udp) or
/// [`bind_udp`](super::Client::bind_udp). It packs the socket's slot and the slot's generation as a [`ConnId`] does, so
/// a handle kept past the socket's close names nothing.
#[cfg(feature = "net-client-udp")]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SockId(u64);

#[cfg(feature = "net-client-udp")]
impl SockId {
    pub(super) fn new(slot: u32, generation: u64) -> SockId {
        SockId((u64::from(slot) & SLOT_MASK) | (generation << SLOT_BITS))
    }

    /// `(slot, generation)` for the liveness check and kernel routing.
    pub(super) fn parts(self) -> (u32, u64) {
        ((self.0 & SLOT_MASK) as u32, self.0 >> SLOT_BITS)
    }
}

/// Per-socket options for [`open_udp`](super::Client::open_udp) and [`bind_udp`](super::Client::bind_udp).
#[cfg(feature = "net-client-udp")]
#[derive(Clone, Copy, Debug, Default)]
pub struct UdpOpts {
    /// The size to set with `SO_RCVBUF`. Datagrams wait in that buffer until the socket's one armed receive takes
    /// them. The kernel drops a datagram that arrives when the buffer is full. It caps the size at `net.core.rmem_max`,
    /// which is 4 MiB by default, and doubles it. It charges each datagram for its whole allocation, which is more than
    /// its payload. An empty buffer costs nothing. Any sender can fill the buffer of a bound socket. `None` keeps
    /// `net.core.rmem_default`. `Some(0)` is refused.
    pub rcvbuf: Option<usize>,
}

/// A client-global monotonic request identifier, assigned by [`send`](super::Client::send) and echoed back in the
/// matching [`Event::Reply`] so a caller can correlate replies (the client itself correlates a connection's replies to
/// its sent requests in FIFO order).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Debug)]
pub struct RequestId(pub(super) u64);

impl RequestId {
    /// The id reported for a reply that arrived with no request awaiting it on its connection. That is an unsolicited
    /// server push, expected only when [`ClientConfig::expect_server_push`](super::ClientConfig::expect_server_push) is
    /// set, or any reply when [`ClientConfig::match_replies`](super::ClientConfig::match_replies) is off.
    pub const UNSOLICITED: RequestId = RequestId(u64::MAX);
}

/// A completion the caller drains from [`next_event`](super::Client::next_event).
#[non_exhaustive]
#[derive(Debug)]
pub enum Event {
    /// An outbound connect completed: the connection is now serving and can be sent requests.
    Connected {
        /// The connection that came up.
        conn: ConnId,
    },
    /// An outbound connect failed (refused, timed out, unreachable, ...); its slot has been reclaimed and the
    /// [`ConnId`] is now stale.
    ConnectFailed {
        /// The connection that failed to come up.
        conn: ConnId,
        /// The failure errno (`ETIMEDOUT` when a `connect_timeout` fired).
        err: Errno,
    },
    /// A framed reply arrived. `header` is the framer-declared header bytes and `body` the owned body (a zero-copy move
    /// when the body was placed).
    Reply {
        /// The connection the reply arrived on.
        conn: ConnId,
        /// The request this reply answers (FIFO-correlated), or [`RequestId::UNSOLICITED`] for a server push.
        id: RequestId,
        /// The frame header bytes.
        header: Vec<u8>,
        /// The owned reply body.
        body: Body<'static>,
    },
    /// A connection finished closing (peer EOF, a transport error, or a local [`close`](super::Client::close)); its
    /// slot is reclaimed and the [`ConnId`] is now stale.
    Closed {
        /// The connection that closed.
        conn: ConnId,
        /// Why it closed.
        reason: CloseReason,
    },
    /// TLS that [`start_tls`](super::Client::start_tls) began on an open connection is up, so the connection serves
    /// over kernel TLS with the state it had and takes sends again.
    #[cfg(feature = "net-client-starttls")]
    TlsStarted {
        /// The connection now under TLS.
        conn: ConnId,
    },
    /// A datagram arrived on a socket from [`open_udp`](super::Client::open_udp) or
    /// [`bind_udp`](super::Client::bind_udp).
    #[cfg(feature = "net-client-udp")]
    Datagram {
        /// The socket it arrived on.
        sock: SockId,
        /// Who sent it: the peer of a connected socket, or whichever sender a bound socket received it from.
        from: SocketAddr,
        /// The datagram, which may be empty.
        data: Vec<u8>,
    },
    /// A receive or a send on a datagram socket failed. The socket stays open, and a datagram that failed to send is
    /// dropped.
    #[cfg(feature = "net-client-udp")]
    DatagramFailed {
        /// The socket.
        sock: SockId,
        /// The destination of the datagram whose send failed, which on a connected socket is its peer. `None` for a
        /// receive.
        to: Option<SocketAddr>,
        /// Why it failed. `EMSGSIZE` is a received datagram longer than
        /// [`max_datagram`](super::ClientConfig::max_datagram), which is dropped. `ECONNREFUSED` is the peer of a
        /// connected socket answering with an ICMP port unreachable, which a bound socket never hears. `EAFNOSUPPORT`
        /// is a datagram on a bound socket whose sender is neither IPv4 nor IPv6, which is dropped.
        err: Errno,
    },
}

impl Event {
    /// Burn the bytes this event carries, for an event that nobody will take.
    pub(super) fn scrub(&mut self) {
        match self {
            Event::Reply { header, body, .. } => {
                crate::scrub::scrub_vec(header);
                body.scrub_owned();
            }
            #[cfg(feature = "net-client-udp")]
            Event::Datagram { data, .. } => crate::scrub::scrub_vec(data),
            _ => {}
        }
    }
}

/// Per-connect options. `Default` connects immediately with no timeout, no local bind, and no TLS.
#[derive(Clone, Debug, Default)]
pub struct ConnectOpts {
    /// Bound on how long the `IORING_OP_CONNECT` may take before it is cancelled (a linked timeout); the connect then
    /// fails with [`Event::ConnectFailed`]. `None` uses the kernel's own connect timeout.
    pub connect_timeout: Option<Duration>,
    /// Bind the client socket to this local address before connecting (source address/port selection). `None` lets the
    /// kernel pick.
    pub local_addr: Option<SocketAddr>,
    /// Layer kernel TLS over the connection once the TCP connect completes, through the
    /// [`set_tls_handshake`](super::Client::set_tls_handshake) handler. Without that handler, or on a kernel lacking
    /// `IORING_OP_FIXED_FD_INSTALL` or the TLS ULP, the connect fails cleanly. `false` (the default) is plain TCP.
    pub tls: bool,
    /// Run the `IORING_OP_CONNECT` under this registered personality, io-wq punts included. For an `AF_UNIX` dial the
    /// accepting side's `SO_PEERCRED` reports the personality's euid and egid, and the socket file's `MAY_WRITE` check
    /// runs under it. Only the connect is stamped, since peer credentials and path DAC are captured at `connect(2)` and
    /// later send and recv check neither. `None` (the default) connects under the loop thread's own credentials.
    ///
    /// **The id must come from the ring this client runs on**, as with [`with_ring`](super::Client::with_ring) on a
    /// ring the credential broker inherited. An id from another ring silently names whatever this ring registered under
    /// that number (see [`Personality`]).
    pub personality: Option<Personality>,
}

impl ConnectOpts {
    /// Layer kernel TLS over this connection (see [`tls`](ConnectOpts::tls)). Requires
    /// [`Client::set_tls_handshake`](super::Client::set_tls_handshake).
    pub fn tls(mut self) -> ConnectOpts {
        self.tls = true;
        self
    }

    /// Dial under a registered personality (see [`personality`](ConnectOpts::personality)).
    pub fn personality(mut self, who: Personality) -> ConnectOpts {
        self.personality = Some(who);
        self
    }
}
