//! [`CoreConfig`]: the engine-read subset of a role config, shared by the core.

use crate::uring::force_async::ForceAsync;
use std::time::Duration;

/// The engine-read tuning knobs a role config projects into the reactor core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct CoreConfig {
    pub(crate) max_request_bytes: usize,
    pub(crate) body_placement_threshold: Option<usize>,
    pub(crate) max_send_coalesce: usize,
    pub(crate) max_send_backlog: usize,
    pub(crate) max_in_flight_requests: usize,
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) request_timeout: Option<Duration>,
    pub(crate) max_receipt_time: Option<Duration>,
    pub(crate) send_timeout: Option<Duration>,
    pub(crate) tls_handshake_timeout: Option<Duration>,
    pub(crate) recv_shortage_retry: Option<Duration>,
    pub(crate) force_async: ForceAsync,
    // Skip the session tickets a TLS 1.3 server sends after its handshake, which only a client is sent.
    pub(crate) ktls_skip_tickets: bool,
}

/// The connection clocks in nanoseconds. They are converted once from [`CoreConfig`], so stamping a deadline is a
/// single add.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Clocks {
    pub(crate) idle: Option<u64>,
    pub(crate) request: Option<u64>,
    /// The total-receipt budget (`ServerConfig::max_receipt_time`). Only a server has one.
    #[cfg(feature = "net-server")]
    pub(crate) receipt: Option<u64>,
    pub(crate) send: Option<u64>,
    /// Whether either receive clock is set. If so, every recv stamps its deadline, even when that deadline is zero.
    pub(crate) recv: bool,
    /// Whether any clock is set. If so, the loop reads the time and the sweep can run.
    pub(crate) any: bool,
}

/// The shortest sweep period, whatever the clocks are. It limits the sweep to 200 wakeups a second.
const SWEEP_FLOOR: Duration = Duration::from_millis(5);
/// The longest sweep period. It keeps a clock of several minutes accurate to within a second.
const SWEEP_CEILING: Duration = Duration::from_secs(1);

impl CoreConfig {
    /// The clocks this configuration sets. A duration longer than `u64::MAX` nanoseconds (585 years) saturates, and a
    /// deadline that far away is never reached.
    pub(crate) fn clocks(&self) -> Clocks {
        let ns = |d: Option<Duration>| d.map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let (idle, request) = (ns(self.idle_timeout), ns(self.request_timeout));
        let send = ns(self.send_timeout);
        // Only a server uses the receipt budget.
        #[cfg(feature = "net-server")]
        let receipt = ns(self.max_receipt_time);
        #[cfg(not(feature = "net-server"))]
        let receipt: Option<u64> = None;
        let recv = idle.is_some() || request.is_some();
        Clocks {
            idle,
            request,
            #[cfg(feature = "net-server")]
            receipt,
            send,
            recv,
            any: recv || receipt.is_some() || send.is_some(),
        }
    }

    pub(crate) fn sweep_period(&self) -> Option<Duration> {
        [
            self.idle_timeout,
            self.request_timeout,
            self.max_receipt_time,
            self.send_timeout,
        ]
        .into_iter()
        .flatten()
        .min()
        .map(|d| (d / 8).clamp(SWEEP_FLOOR, SWEEP_CEILING))
    }
}
