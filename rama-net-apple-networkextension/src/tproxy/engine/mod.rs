use std::{
    any::Any,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Process-local identity assigned to each immutable engine instance. Together
/// with the provider PID this survives flow-id reuse concerns in copied Dial9
/// traces and lets evidence distinguish adjacent provider configurations.
static NEXT_PROVIDER_GENERATION: AtomicU64 = AtomicU64::new(1);

fn next_provider_generation() -> u64 {
    let Ok(generation) =
        NEXT_PROVIDER_GENERATION.try_update(Ordering::Relaxed, Ordering::Relaxed, |generation| {
            generation.checked_add(1)
        })
    else {
        std::process::abort();
    };
    generation
}

use rama_core::{
    bytes::Bytes,
    combinators::Either,
    extensions::ExtensionsRef,
    futures::{FutureExt, maybe},
    graceful::{Cause, Scope, WeakScope, attach_scope},
    io::{Bridge, BridgeIo},
    rt::{IdleGuard, OwnedRuntimeHandle},
    service::Service,
};
use rama_net::{client::ConnectorTarget, proxy::BridgeCloseReason};
use rama_utils::octets::{kib, mib};

use atomic_waker::AtomicWaker;
use tokio::sync::{
    mpsc::{self, error::TrySendError},
    oneshot,
};

use self::ffi_stream::{CloseReasonCell, FfiBridgeStream, TcpFlowByteCounters};

use std::net::SocketAddr;

use crate::{
    Datagram, NwTcpStream, TcpFlow, UdpFlow,
    tproxy::{FlowRefusalAction, TransparentProxyFlowMeta, types::NwTcpConnectOptions},
    udp::{UdpReply, UdpReplySink},
};

mod network_path;
pub use network_path::{TransparentProxyNetworkPath, TransparentProxyNetworkStatus};

mod svc_context;
pub use self::svc_context::TransparentProxyServiceContext;

pub(crate) mod ffi_stream;

mod boxed;
pub use self::boxed::{
    BoxedClosedSink, BoxedDemandSink, BoxedServerBytesSink, BoxedServerDatagramSink,
    BoxedTransparentProxyEngine, log_engine_build_error, log_engine_build_panic,
};

mod handler;
pub use self::handler::{FlowAction, TransparentProxyHandler, TransparentProxyHandlerFactory};

mod builder;
pub use self::builder::TransparentProxyEngineBuilder;

mod runtime;
pub use self::runtime::{
    DefaultTransparentProxyAsyncRuntimeFactory, TransparentProxyAsyncRuntime,
    TransparentProxyAsyncRuntimeFactory,
};

mod decision_concurrency;
use self::decision_concurrency::{DecisionConcurrencyGate, DecisionPermit};

mod udp_ingress;
pub use self::udp_ingress::{
    DEFAULT_UDP_INGRESS_GLOBAL_MAX_BYTES, DEFAULT_UDP_INGRESS_PER_FLOW_MAX_BYTES,
    DEFAULT_UDP_INGRESS_PROBE_LEASE, MAX_UDP_DATAGRAM_PAYLOAD_SIZE, MAX_UDP_INGRESS_PROBE_LEASE,
    MAX_UDP_INGRESS_QUEUED_DATAGRAMS,
};
use self::udp_ingress::{UdpIngressBudget, UdpIngressDropCounts, UdpIngressFlowControl};

mod promote;
pub use self::promote::{Promote, PromoteError, PromoteHandle, PromoteLayer};

mod passthrough;
use self::passthrough::UdpPassthroughRelay;
pub use self::passthrough::{UdpPassthrough, UdpPassthroughDropCounts};

/// Default deadline for flow-handler decisions. Tuned via
/// [`TransparentProxyEngineBuilder::with_decision_deadline`].
pub const DEFAULT_DECISION_DEADLINE: Duration = Duration::from_secs(3);

/// Maximum flow-policy decisions polled concurrently by one engine
/// generation. This bounds pre-decision futures and FFI callback state when
/// macOS delivers a burst of new TCP and UDP flows concurrently. It is not an
/// admitted-flow limit and has no packet-path cost.
pub const DEFAULT_DECISION_CONCURRENCY_LIMIT: usize = 64;

/// Default per-flow TCP idle backstop. The engine applies this when
/// the builder's `tcp_idle_timeout` is left unset; explicit `None` via
/// [`TransparentProxyEngineBuilder::without_tcp_idle_timeout`] opts
/// out. Generous by design — it backstops wedged flows, not normal
/// idle aging.
pub const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_mins(15);

/// Default backstop on how long `engine.stop()` waits for the engine
/// scope to drain. Tuned via
/// [`TransparentProxyEngineBuilder::with_stop_drain_max_wait`].
///
/// A normal stop completes promptly after every per-flow service task
/// observes cancellation and emits its structured/Dial9 close epilogue.
/// The engine scope is also held by any
/// [`TransparentProxyHandler::on_system_sleep`] /
/// [`TransparentProxyHandler::on_system_wake`] hook tasks. This bound
/// therefore backstops either a flow task or handler hook stuck on
/// un-timed work; the right fix for that is to bound the work, not to
/// raise this. Kept short so a wedged task cannot eat the whole Apple
/// stop grace.
pub const DEFAULT_STOP_DRAIN_MAX_WAIT: Duration = Duration::from_secs(5);

/// Action taken when a flow handler exceeds the configured decision deadline.
///
/// The deadline exists to prevent a hung handler from holding kernel flow
/// ownership indefinitely. On expiry the engine takes one of these actions
/// instead of waiting for the handler to return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionDeadlineAction {
    /// Close the flow with an error (treats it like
    /// [`FlowAction::Blocked`]). This is the default — a handler that cannot
    /// produce a decision in time is treated as untrusted rather than letting
    /// the flow through.
    Block,
    /// Let the flow pass through unintercepted (treats it like
    /// [`FlowAction::Passthrough`]). Use when failing-open is preferable to
    /// failing-closed for your deployment. For a UDP flow a missed deadline is
    /// a refusal, not a handler verdict: the flow is declined only when
    /// [`crate::tproxy::TransparentProxyConfig::udp_flow_refusal_action`] is also
    /// passthrough, and is blocked otherwise. The same holds for a handler panic.
    Passthrough,
}

impl std::fmt::Display for DecisionDeadlineAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Block => "block",
            Self::Passthrough => "passthrough",
        })
    }
}

/// Default for the [`TransparentProxyEngineBuilder::tcp_flow_buffer_size`]
/// setter. This bounds each borrowed Rust→Swift TCP byte callback; the actual
/// limit is the smaller of this value and Swift's configured write-pump cap.
/// It matches the default TCP payload view, so a full TLS record (16 KiB plus
/// record overhead) crosses in one callback.
const DEFAULT_TCP_FLOW_BUFFER_SIZE: usize = kib(64);
/// Number of `Bytes` chunks each TCP per-flow channel (ingress and egress)
/// buffers before backpressuring Swift. Each chunk is whatever Swift hands
/// us in one `flow.readData` / `connection.receive` callback (typically
/// 4–64 KiB).
///
/// This channel is the only per-flow buffer, so deep queues just pin
/// memory; 8 suits L4 forwarding (~128 KiB/direction at 16 KiB chunks).
/// Handlers terminating HTTP/2 (or other heavy fan-in) should raise it via
/// [`TransparentProxyEngineBuilder::tcp_channel_capacity`].
const DEFAULT_TCP_CHANNEL_CAPACITY: usize = 8;
/// Default for [`TransparentProxyEngineBuilder::with_udp_channel_capacity`]: the
/// per-flow client-to-service UDP channel, which drops the datagram when full.
pub const DEFAULT_UDP_CHANNEL_CAPACITY: usize = 32;
/// Largest accepted [`TransparentProxyEngineBuilder::with_udp_channel_capacity`].
pub const MAX_UDP_CHANNEL_CAPACITY: usize = 65_536;
/// Default for [`TransparentProxyEngineBuilder::with_udp_write_pump_max_pending_items`].
pub const DEFAULT_UDP_WRITE_PUMP_MAX_PENDING_ITEMS: usize = 256;
/// Largest accepted [`TransparentProxyEngineBuilder::with_udp_write_pump_max_pending_items`].
pub const MAX_UDP_WRITE_PUMP_MAX_PENDING_ITEMS: usize = 65_536;
/// Default for [`TransparentProxyEngineBuilder::with_udp_write_pump_max_pending_bytes`].
pub const DEFAULT_UDP_WRITE_PUMP_MAX_PENDING_BYTES: usize = kib(256);
/// Largest accepted [`TransparentProxyEngineBuilder::with_udp_write_pump_max_pending_bytes`].
pub const MAX_UDP_WRITE_PUMP_MAX_PENDING_BYTES: usize = mib(64);

/// UDP datagrams an engine dropped, counted per cause since it was built.
///
/// Swift-side drops (staging and the client write pump) are counted by the
/// Apple provider; these cover the Rust side of the bridge.
#[derive(Clone, Copy, Debug, Default)]
pub struct UdpDropCounts {
    /// Client datagrams dropped because the flow's UDP channel was full.
    pub ingress_channel_full: u64,
    /// Client datagrams dropped at the per-flow retained-byte cap.
    pub ingress_flow_bytes: u64,
    /// Client datagrams dropped at the engine-wide retained-byte cap.
    pub ingress_global_bytes: u64,
    /// Client datagrams dropped at [`MAX_UDP_INGRESS_QUEUED_DATAGRAMS`].
    pub ingress_global_items: u64,
    /// Client datagrams delivered after their flow closed ingress.
    pub ingress_closed: u64,
    /// Service datagrams sent after their flow's callbacks were closed.
    pub egress_closed: u64,
    /// Datagrams the [`UdpPassthrough::Relay`] relay dropped.
    pub passthrough_relay: UdpPassthroughDropCounts,
}

/// Default for [`TransparentProxyEngineBuilder::with_tcp_paused_drain_max_wait`].
/// Backstops a stuck downstream writer (a Swift `flow.write`
/// completion handler that never invokes `signalServerDrain`, a logic
/// bug clearing `pausedSignaled` without firing `onDrained`) so the
/// bridge can't wedge waiting for a notification that never arrives.
/// The flow closes with [`BridgeCloseReason::PausedTimeout`] on
/// expiry. Keep this default aligned with Swift's
/// `TcpWritePumpPolicy.defaultStallTimeoutMs`: intercepted and promoted
/// writers must allow the same no-progress window.
pub const DEFAULT_TCP_PAUSED_DRAIN_MAX_WAIT: Duration = Duration::from_mins(6);

/// TCP response / upstream-write sink. Returns a [`TcpDeliverStatus`] so the
/// stream's write side can pause when Swift's pending queue is full and
/// resume after the matching `signal_*_drain`.
// `&[u8]` is borrowed from `AsyncWrite::poll_write`, so Swift must copy it; once
// rama has owned IO buffers end-to-end this could hand ownership over instead.
type BytesStatusSink = Arc<dyn Fn(&[u8]) -> TcpDeliverStatus + Send + Sync + 'static>;
type ClosedSink = Arc<dyn Fn() + Send + Sync + 'static>;
type DemandSink = Arc<dyn Fn() + Send + Sync + 'static>;
type UdpDemandSink = Arc<dyn Fn(u64) + Send + Sync + 'static>;

pub enum SessionFlowAction<S> {
    Intercept(S),
    Blocked,
    Passthrough,
}

/// Outcome of a Swift → Rust byte-delivery FFI call
/// ([`TransparentProxyTcpSession::on_client_bytes`] /
/// [`TransparentProxyTcpSession::on_egress_bytes`]).
///
/// We deliberately use a tri-state rather than a `bool` so Swift can tell
/// transient backpressure (`Paused` — wait for the matching demand callback
/// and then resume) apart from terminal "session is gone" (`Closed` — stop
/// the read pump immediately, no demand callback will ever fire). Collapsing
/// these into a single "false" left Swift's pumps sitting paused during
/// teardown, waiting on a demand callback that could only arrive via the
/// outer `on_server_closed` cleanup path.
///
/// `repr(u8)` is C-ABI-compatible: the FFI thunks return this directly, the
/// matching C header / Swift wrappers see plain `uint8_t` / `UInt8`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpDeliverStatus {
    /// The chunk was queued. Swift may keep reading from the kernel.
    Accepted = 0,
    /// The chunk was rejected because the per-flow channel is full. Swift
    /// must pause reads until the matching `on_*_read_demand` callback fires.
    Paused = 1,
    /// The chunk was rejected because the per-flow channel is closed (session
    /// teardown or write-side failure on the bridge). Swift must terminate
    /// the read pump — no further demand callback will fire.
    Closed = 2,
}

// Pin the ABI shape: the C header declares `RamaTcpDeliverStatus` as
// `enum : uint8_t`, and the Swift bridge imports it as a 1-byte rawValue.
// If anyone ever drops the `#[repr(u8)]` (or changes the discriminant size)
// without updating the C/Swift side in lockstep, this assertion fails at
// compile time instead of corrupting return values at runtime.
const _: () = assert!(std::mem::size_of::<TcpDeliverStatus>() == 1);

impl TcpDeliverStatus {
    /// Decode a raw byte received across the FFI boundary. The FFI
    /// callbacks are declared to return `u8` (not this enum) so an
    /// out-of-range value from a foreign caller can never materialize
    /// an invalid discriminant (which would be UB). Unknown values
    /// fail safe to `Closed` — stop the pump rather than act on a
    /// corrupt status.
    #[must_use]
    pub fn from_ffi_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Accepted,
            1 => Self::Paused,
            2 => Self::Closed,
            other => {
                tracing::error!(
                    raw = other,
                    "TcpDeliverStatus: invalid FFI value; treating as Closed"
                );
                Self::Closed
            }
        }
    }
}

pub struct TransparentProxyEngine<H> {
    /// `None` after `shutdown_blocking` disposed it — the engine is
    /// terminally stopped (always in lockstep with [`Self::shutdown`]
    /// being `None`). Access via [`Self::rt`], which documents why the
    /// unwrap is unreachable for engine entry points.
    rt: Option<TransparentProxyAsyncRuntime>,
    provider_pid: u32,
    provider_generation: u64,
    handler: H,
    network_path: tokio::sync::watch::Sender<TransparentProxyNetworkPath>,
    /// Startup snapshot exported to Swift and used to derive matching bridge
    /// limits for the lifetime of this engine.
    transparent_proxy_config: crate::tproxy::TransparentProxyConfig,
    tcp_flow_buffer_size: usize,
    tcp_channel_capacity: usize,
    udp_channel_capacity: usize,
    udp_write_pump_max_pending_items: usize,
    udp_write_pump_max_pending_bytes: usize,
    udp_ingress_per_flow_max_bytes: usize,
    udp_ingress_budget: Arc<UdpIngressBudget>,
    udp_egress_dropped_closed: Arc<AtomicU64>,
    tcp_idle_timeout: Option<Duration>,
    tcp_paused_drain_max_wait: Option<Duration>,
    udp_max_flow_lifetime: Option<Duration>,
    udp_idle_timeout: Option<Duration>,
    udp_passthrough: UdpPassthrough,
    udp_passthrough_relay: UdpPassthroughRelay,
    decision_deadline: Duration,
    decision_deadline_action: DecisionDeadlineAction,
    decision_concurrency: Arc<DecisionConcurrencyGate>,
    /// `None` ⇒ fall back to `decision_deadline`; see the builder
    /// doc on [`TransparentProxyEngineBuilder::app_message_deadline`].
    app_message_deadline: Option<Duration>,
    /// Backstop on `shutdown_blocking`'s wait for the engine scope to
    /// drain; see [`DEFAULT_STOP_DRAIN_MAX_WAIT`].
    stop_drain_max_wait: Duration,
    /// Engine-wide root [`Scope`]: every flow and hook runs in it, and stop cancels it.
    /// `None` after `shutdown_blocking` has taken it — the engine is terminally stopped.
    shutdown: parking_lot::Mutex<Option<Scope>>,
}

impl<H> TransparentProxyEngine<H>
where
    H: TransparentProxyHandler,
{
    pub fn transparent_proxy_config(&self) -> crate::tproxy::TransparentProxyConfig {
        self.transparent_proxy_config.clone()
    }

    /// Effective per-flow UDP idle timeout exported to Swift so its watchdog
    /// mirrors the Rust service timer. Zero is the cross-FFI disabled sentinel.
    pub fn udp_idle_timeout_ms(&self) -> u64 {
        self.udp_idle_timeout
            .map(|timeout| {
                // Reserve zero for `None`: an explicitly enabled zero or
                // sub-millisecond timeout still means "expire immediately"
                // and therefore needs an enabled Swift watchdog. Round up so
                // every positive fractional millisecond remains non-zero on
                // the wire, then saturate values wider than the FFI integer.
                u64::try_from(timeout.as_nanos().div_ceil(1_000_000))
                    .unwrap_or(u64::MAX)
                    .max(1)
            })
            .unwrap_or(0)
    }

    /// Effective bounded UDP channel item capacity for this engine generation.
    pub fn udp_channel_capacity(&self) -> usize {
        self.udp_channel_capacity
    }

    /// Effective per-flow Swift UDP write-pump datagram cap.
    pub fn udp_write_pump_max_pending_items(&self) -> usize {
        self.udp_write_pump_max_pending_items
    }

    /// Effective per-flow Swift UDP write-pump payload byte cap.
    pub fn udp_write_pump_max_pending_bytes(&self) -> usize {
        self.udp_write_pump_max_pending_bytes
    }

    /// UDP datagrams this engine dropped so far, per cause.
    pub fn udp_drop_counts(&self) -> UdpDropCounts {
        let (ingress, ingress_closed) = self.udp_ingress_budget.drop_counts();
        UdpDropCounts {
            ingress_channel_full: ingress.channel_full,
            ingress_flow_bytes: ingress.flow_bytes,
            ingress_global_bytes: ingress.global_bytes,
            ingress_global_items: ingress.global_items,
            ingress_closed,
            egress_closed: self.udp_egress_dropped_closed.load(Ordering::Relaxed),
            passthrough_relay: self.udp_passthrough_relay.drop_counts(),
        }
    }

    /// Effective retained client-payload byte cap for one UDP flow.
    pub fn udp_ingress_per_flow_max_bytes(&self) -> usize {
        self.udp_ingress_per_flow_max_bytes
    }

    /// Effective retained client-payload byte cap across this engine generation.
    pub fn udp_ingress_global_max_bytes(&self) -> usize {
        self.udp_ingress_budget.max_retained_bytes()
    }

    /// Effective maximum Swift TCP payload view/read size.
    pub fn tcp_payload_view_max_bytes(&self) -> usize {
        self.transparent_proxy_config.tcp_payload_view_max_bytes()
    }

    /// Exact process/core-lifetime payload cap shared by Swift payload owners.
    pub fn writer_memory_max_bytes(&self) -> usize {
        self.transparent_proxy_config.writer_memory_max_bytes()
    }

    /// Exact process/core-lifetime retained-item cap shared by Swift payload owners.
    pub fn writer_memory_max_items(&self) -> usize {
        self.transparent_proxy_config.writer_memory_max_items()
    }

    /// Effective initial global-pressure probe lifetime for this generation.
    pub fn udp_ingress_probe_lease(&self) -> Duration {
        self.udp_ingress_budget.probe_lease()
    }

    /// Fire-and-forget notification that the system is going to
    /// sleep. Drives `TransparentProxyHandler::on_system_sleep` on
    /// the engine's runtime. Returns once the dispatch is queued
    /// — the handler's future runs detached so the Swift sleep
    /// completion isn't gated on it.
    pub fn notify_system_sleep(&self) {
        let Some((scope, rt)) = self.live() else {
            tracing::trace!("notify_system_sleep ignored: engine already stopped");
            return;
        };
        let weak_scope = WeakScope::from(scope);
        let handler = self.handler.clone();
        _ = rt.spawn(async move { handler.on_system_sleep(weak_scope).await });
    }

    /// Publish a trusted platform observation; readers keep only the newest snapshot.
    pub fn notify_network_change(&self, status: u32, preferred_interface: u32, flags: u32) {
        self.network_path.send_modify(|current| {
            let mut next =
                TransparentProxyNetworkPath::from_ffi(status, preferred_interface, flags);
            next.revision = current.revision.wrapping_add(1);
            next.routing_revision = current.routing_revision.wrapping_add(u64::from(
                next.status != current.status
                    || next.preferred_interface != current.preferred_interface,
            ));
            *current = next;
        });
    }

    /// Symmetric counterpart of [`Self::notify_system_sleep`].
    pub fn notify_system_wake(&self) {
        let Some((scope, rt)) = self.live() else {
            tracing::trace!("notify_system_wake ignored: engine already stopped");
            return;
        };
        let weak_scope = WeakScope::from(scope);
        let handler = self.handler.clone();
        _ = rt.spawn(async move { handler.on_system_wake(weak_scope).await });
    }

    pub fn handle_app_message(&self, message: Bytes) -> Option<Bytes> {
        let Some((scope, rt)) = self.live() else {
            tracing::error!(
                message_len = message.len(),
                "handle_app_message called after transparent proxy engine was already stopped"
            );
            return None;
        };

        let weak_scope = WeakScope::from(scope);
        let handler = self.handler.clone();
        // Worst-case time we let a user-supplied app-message handler
        // run. Apple's `NETransparentProxyProvider` dispatches
        // `handleAppMessage` synchronously on its provider queue; a
        // hung handler would otherwise wedge the entire provider's
        // message dispatch indefinitely. `app_message_deadline` is
        // independent of `decision_deadline` so callers can tune
        // them separately; `None` falls back to `decision_deadline`
        // for backward-compat.
        let deadline = self.app_message_deadline.unwrap_or(self.decision_deadline);
        let message_len = message.len();
        match try_block_on_async_task(rt, async move {
            if let Ok(reply) =
                tokio::time::timeout(deadline, handler.handle_app_message(weak_scope, message))
                    .await
            {
                reply
            } else {
                tracing::warn!(
                    message_len,
                    deadline_ms = u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX),
                    "transparent proxy app message handler exceeded deadline; dropping message",
                );
                None
            }
        }) {
            Ok(reply) => reply,
            Err(panic) => {
                tracing::error!(
                    target: "rama_apple_ne::tproxy",
                    message_len,
                    panic_message = %panic_payload_message(panic.as_ref()),
                    "transparent proxy app message handler panicked; dropping message",
                );
                None
            }
        }
    }

    /// Create a TCP session for one intercepted flow.
    ///
    /// # Safety-usable invariant
    ///
    /// The three sinks are invoked only while the returned session is live:
    /// no invocation is in progress once that session's
    /// [`TransparentProxyTcpSession::cancel`] (also run by its `Drop`) has
    /// returned, and none starts afterwards. Unless the result is
    /// [`SessionFlowAction::Intercept`], the sinks are dropped uninvoked
    /// before this returns.
    pub fn new_tcp_session<OnBytes, OnDemand, OnClosed>(
        &self,
        meta: TransparentProxyFlowMeta,
        on_server_bytes: OnBytes,
        on_client_read_demand: OnDemand,
        on_server_closed: OnClosed,
    ) -> SessionFlowAction<TransparentProxyTcpSession>
    where
        OnBytes: Fn(&[u8]) -> TcpDeliverStatus + Send + Sync + 'static,
        OnDemand: Fn() + Send + Sync + 'static,
        OnClosed: Fn() + Send + Sync + 'static,
    {
        let Some((scope, rt)) = self.live() else {
            tracing::error!(
                protocol = ?meta.protocol,
                "flow arrived after transparent proxy engine was already stopped; passing tcp flow through"
            );
            return SessionFlowAction::Passthrough;
        };

        let Some(decision_permit) = self.decision_concurrency.try_acquire() else {
            let action = self.transparent_proxy_config.flow_refusal_action();
            self.decision_concurrency
                .record_overload(meta.flow_id, meta.protocol, action);
            return session_action_from_flow_refusal_action(action);
        };

        let tcp_write_chunk_limit = self.tcp_flow_buffer_size.min(
            self.transparent_proxy_config
                .tcp_write_pump_max_pending_bytes(),
        );
        let tcp_channel_capacity = self.tcp_channel_capacity;
        let tcp_idle_timeout = self.tcp_idle_timeout;
        let tcp_paused_drain_max_wait = self.tcp_paused_drain_max_wait;
        let decision_deadline = self.decision_deadline;
        let decision_deadline_action = self.decision_deadline_action;
        let flow_id = meta.flow_id;
        let protocol = meta.protocol;
        let weak_scope = scope.clone_weak();
        let handler = self.handler.clone();
        let provider_pid = self.provider_pid;
        let provider_generation = self.provider_generation;

        let future = new_tcp_session_flow_action(
            scope,
            weak_scope,
            meta,
            provider_pid,
            provider_generation,
            tcp_write_chunk_limit,
            tcp_channel_capacity,
            tcp_idle_timeout,
            tcp_paused_drain_max_wait,
            decision_deadline,
            decision_deadline_action,
            decision_permit,
            on_server_bytes,
            on_client_read_demand,
            on_server_closed,
            handler,
        );
        #[cfg(feature = "dial9")]
        let future = crate::tproxy::dial9::trace_decision(
            provider_pid,
            provider_generation,
            flow_id,
            protocol.as_u32(),
            future,
        );
        match try_block_on_async_task(rt, future) {
            Ok(action) => action,
            Err(panic) => {
                tracing::error!(
                    target: "rama_apple_ne::tproxy",
                    %protocol,
                    flow_id,
                    panic_message = %panic_payload_message(panic.as_ref()),
                    action = %decision_deadline_action,
                    "transparent proxy tcp flow handler panicked; applying fail-safe decision action",
                );
                session_action_from_decision_action(decision_deadline_action)
            }
        }
    }

    /// Create a UDP session whose read-demand callback carries a probe ID.
    /// Non-zero IDs must be acknowledged with
    /// [`TransparentProxyUdpSession::on_client_read_complete`] after the read
    /// completes and before delivering its datagrams. The demand callback must
    /// schedule the read and return without synchronously re-entering the session.
    ///
    /// # Safety-usable invariant
    ///
    /// As for [`Self::new_tcp_session`], with
    /// [`TransparentProxyUdpSession::on_client_close`] (also run by its `Drop`)
    /// ending the sinks' window.
    pub fn new_udp_session<OnDatagram, OnClosed, OnDemand>(
        &self,
        meta: TransparentProxyFlowMeta,
        on_server_datagram: OnDatagram,
        on_client_read_demand: OnDemand,
        on_server_closed: OnClosed,
    ) -> SessionFlowAction<TransparentProxyUdpSession>
    where
        OnDatagram: Fn(Datagram) + Send + Sync + 'static,
        OnClosed: Fn() + Send + Sync + 'static,
        OnDemand: Fn(u64) + Send + Sync + 'static,
    {
        self.new_udp_session_with_sink(
            meta,
            move |reply| on_server_datagram(reply.into_owned()),
            on_client_read_demand,
            on_server_closed,
        )
    }

    fn new_udp_session_with_sink<OnDatagram, OnClosed, OnDemand>(
        &self,
        meta: TransparentProxyFlowMeta,
        on_server_datagram: OnDatagram,
        on_client_read_demand: OnDemand,
        on_server_closed: OnClosed,
    ) -> SessionFlowAction<TransparentProxyUdpSession>
    where
        OnDatagram: Fn(UdpReply<'_>) + Send + Sync + 'static,
        OnClosed: Fn() + Send + Sync + 'static,
        OnDemand: Fn(u64) + Send + Sync + 'static,
    {
        let refusal_action = self.transparent_proxy_config.udp_flow_refusal_action();
        let Some((scope, rt)) = self.live() else {
            tracing::error!(
                protocol = ?meta.protocol,
                action = %refusal_action,
                "flow arrived after transparent proxy engine was already stopped; applying udp refusal action"
            );
            return session_action_from_flow_refusal_action(refusal_action);
        };

        let Some(decision_permit) = self.decision_concurrency.try_acquire() else {
            self.decision_concurrency
                .record_overload(meta.flow_id, meta.protocol, refusal_action);
            return session_action_from_flow_refusal_action(refusal_action);
        };

        let udp_channel_capacity = self.udp_channel_capacity;
        let udp_ingress_per_flow_max_bytes = self.udp_ingress_per_flow_max_bytes;
        let udp_ingress_budget = self.udp_ingress_budget.clone();
        let udp_egress_dropped_closed = self.udp_egress_dropped_closed.clone();
        let udp_max_flow_lifetime = self.udp_max_flow_lifetime;
        let udp_idle_timeout = self.udp_idle_timeout;
        let passthrough_relay = match self.udp_passthrough {
            UdpPassthrough::Relay => Some(self.udp_passthrough_relay.clone()),
            UdpPassthrough::Decline => None,
        };
        let decision_deadline = self.decision_deadline;
        // The provider could not decide: a deadline or panic is a refusal, so
        // its passthrough follows the UDP refusal action, not `udp_passthrough`.
        let decision_deadline_action = match self.decision_deadline_action {
            DecisionDeadlineAction::Passthrough if refusal_action == FlowRefusalAction::Block => {
                DecisionDeadlineAction::Block
            }
            action => action,
        };
        let flow_id = meta.flow_id;
        let protocol = meta.protocol;
        let weak_scope = scope.clone_weak();
        let handler = self.handler.clone();
        let provider_pid = self.provider_pid;
        let provider_generation = self.provider_generation;

        let future = new_udp_session_flow_action(
            scope,
            weak_scope,
            meta,
            provider_pid,
            provider_generation,
            udp_channel_capacity,
            udp_ingress_per_flow_max_bytes,
            udp_ingress_budget,
            udp_egress_dropped_closed,
            udp_max_flow_lifetime,
            udp_idle_timeout,
            passthrough_relay,
            decision_deadline,
            decision_deadline_action,
            decision_permit,
            on_server_datagram,
            on_client_read_demand,
            on_server_closed,
            handler,
        );
        #[cfg(feature = "dial9")]
        let future = crate::tproxy::dial9::trace_decision(
            provider_pid,
            provider_generation,
            flow_id,
            protocol.as_u32(),
            future,
        );
        match try_block_on_async_task(rt, future) {
            Ok(action) => action,
            Err(panic) => {
                tracing::error!(
                    target: "rama_apple_ne::tproxy",
                    %protocol,
                    flow_id,
                    panic_message = %panic_payload_message(panic.as_ref()),
                    action = %decision_deadline_action,
                    "transparent proxy udp flow handler panicked; applying fail-safe decision action",
                );
                session_action_from_decision_action(decision_deadline_action)
            }
        }
    }

    pub fn stop(mut self, reason: i32) {
        self.shutdown_blocking(reason);
    }

    #[cfg(test)]
    fn udp_ingress_budget_for_test(&self) -> Arc<UdpIngressBudget> {
        self.udp_ingress_budget.clone()
    }

    #[cfg(test)]
    fn udp_ingress_per_flow_max_bytes_for_test(&self) -> usize {
        self.udp_ingress_per_flow_max_bytes
    }

    #[cfg(test)]
    fn decision_concurrency_snapshot_for_test(
        &self,
    ) -> decision_concurrency::DecisionConcurrencySnapshot {
        self.decision_concurrency.snapshot()
    }

    fn engine_scope(&self) -> Option<Scope> {
        self.shutdown.lock().clone()
    }

    /// Engine scope + runtime of a live engine; `None` once stopped.
    ///
    /// The two are taken together in `shutdown_blocking` (scope first),
    /// so observing the scope here implies the runtime is still present —
    /// but callers get one combined liveness check instead of relying
    /// on that ordering.
    fn live(&self) -> Option<(Scope, &TransparentProxyAsyncRuntime)> {
        let scope = self.engine_scope()?;
        let rt = self.rt.as_ref()?;
        Some((scope, rt))
    }
}

// ── TCP session ──────────────────────────────────────────────────────────────

/// Data held between `new_tcp_session` and `activate`.
struct TcpSessionPendingData {
    /// Delivers the completed `BridgeIo` to the waiting service task.
    bridge_tx: oneshot::Sender<BridgeIo<TcpFlow, NwTcpStream>>,
    /// Ingress (client→Rust) bytes; becomes the `TcpFlow` read side at activate.
    client_rx: mpsc::Receiver<Bytes>,
    /// Shared per-flow paused flags + drain wakers.
    signals: Arc<TcpPerFlowSignals>,
    /// Rust→Swift: signal Swift it can resume reading from the intercepted flow.
    /// Fired by the `TcpFlow` read side after it drains a chunk while
    /// `signals.ingress_paused` was set.
    on_client_read_demand: DemandSink,
    /// Rust→Swift: response bytes back to the intercepted client flow.
    /// Returns a [`TcpDeliverStatus`] so the `TcpFlow` write side can pause
    /// when Swift's writer pump is full and wait for `signal_server_drain`.
    on_server_bytes: BytesStatusSink,
    /// Rust→Swift: ingress response stream done.
    on_server_closed: ClosedSink,
    /// Capacity of the bounded ingress and egress mpsc channels (in chunks).
    tcp_channel_capacity: usize,
    /// Maximum borrowed byte slice sent through either Rust→Swift TCP sink.
    tcp_write_chunk_limit: usize,
    /// Optional override for [`DEFAULT_TCP_PAUSED_DRAIN_MAX_WAIT`] applied to
    /// both per-flow stream write sides. `None` means "use the engine default".
    tcp_paused_drain_max_wait: Option<Duration>,
    /// Per-flow byte tallies shared with the streams; read by the service
    /// task to emit the flow's close event.
    byte_counters: Arc<TcpFlowByteCounters>,
    /// Per-direction terminal close reason, recorded by each stream and read
    /// by the service task to label that direction's close event.
    ingress_close_reason: CloseReasonCell,
    egress_close_reason: CloseReasonCell,
    /// First normalized terminal reason across both directions; used by the
    /// single per-flow Dial9 close event.
    flow_close_reason: CloseReasonCell,
    /// Per-flow metadata inserted into `TcpFlow` extensions at activate.
    meta: TransparentProxyFlowMeta,
    /// Flow scope, observed only: the service task holds it, so a session kept without
    /// activation never holds up an engine stop.
    flow_scope: WeakScope,
    /// Runtime handle, used to back the promote handle from `activate`
    /// (which Swift may call from an external, non-Tokio thread).
    rt_handle: OwnedRuntimeHandle,
    /// Handler-supplied egress options (may be `None` for NW defaults).
    egress_connect_options: Option<NwTcpConnectOptions>,
}

/// Proxy control applied to native TCP parameters, independent of the observed path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpProxyPolicy {
    Allowed,
    NoProxyApplied,
    PreferDirectOnly,
    Unknown(u8),
}

impl From<u8> for TcpProxyPolicy {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Allowed,
            1 => Self::NoProxyApplied,
            2 => Self::PreferDirectOnly,
            value => Self::Unknown(value),
        }
    }
}

impl TcpProxyPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::NoProxyApplied => "no_proxy_applied",
            Self::PreferDirectOnly => "prefer_direct_only",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Snapshot of one TCP egress establishment attempt. Missing report fields
/// mean Network.framework supplied no report, not that the path was direct.
#[derive(Debug, PartialEq)]
pub struct TcpEgressReport<'a> {
    pub ready: bool,
    pub allow_proxy: bool,
    pub proxy_policy: TcpProxyPolicy,
    pub connect_duration_ms: u64,
    pub report_duration_ms: Option<u64>,
    pub used_proxy: Option<bool>,
    pub proxy_configured: Option<bool>,
    pub proxy_endpoint: Option<&'a str>,
    pub error: Option<&'a str>,
}

/// Cheap filter check before requesting or converting establishment diagnostics.
/// Keep the field names in sync with `report_egress` for field-aware filters.
pub fn tcp_egress_reporting_enabled() -> bool {
    tracing::event_enabled!(target: "rama_apple_ne::tproxy", tracing::Level::INFO,
        flow_id, remote, pid, bundle_id, signing_id, ready, allow_proxy, proxy_policy,
        connect_duration_ms, report_available, report_duration_ms, used_proxy,
        proxy_configured, proxy_endpoint, error, message)
}

pub struct TransparentProxyTcpSession {
    /// Retained beyond activation so asynchronous diagnostics keep their join key.
    diagnostic_meta: Arc<TransparentProxyFlowMeta>,
    // ingress data path
    //
    // Shared with `promote::PromoteRegistry` so the promote fire
    // closure can drop the sender on a successful Swift cutover —
    // see `PromoteRegistry::fire`. The lock is uncontended on the
    // hot path (`on_client_bytes`) — only the promote path ever
    // contends with `on_client_bytes`, and only at cutover time.
    client_tx: Arc<parking_lot::Mutex<Option<mpsc::Sender<Bytes>>>>,
    saw_client_bytes: bool,
    // Gates the `on_client_eof` fast-cancel so a server-speaks-first flow isn't
    // torn down when the client half-closes without sending.
    saw_server_bytes: bool,

    // egress data path (populated by activate).
    //
    // Same `Arc<Mutex<Option<...>>>` shape as `client_tx` — and
    // for the same reason: the promote fire closure also drops
    // this sender on Ok ACK so a service using bidirectional
    // copy gets EOF on its `egress.read()` too. Without this
    // mirror, only `ingress.read()` would EOF and
    // `copy_bidirectional` (or any "both halves" reader) would
    // wedge forever after cutover.
    egress_tx: Arc<parking_lot::Mutex<Option<mpsc::Sender<Bytes>>>>,
    egress_read_failed: Arc<AtomicBool>,
    /// The egress read ended, possibly before `activate` had a channel for it.
    egress_ended: bool,

    /// Shared paused flags + drain wakers for both directions; used by
    /// `on_*_bytes`, the per-flow streams, and `signal_*_drain`.
    signals: Arc<TcpPerFlowSignals>,

    // promote
    promote_registry: Arc<promote::PromoteRegistry>,

    // lifecycle
    callback_active: Arc<parking_lot::Mutex<bool>>,
    flow_stop_tx: Option<oneshot::Sender<()>>,

    // pre-activate state
    pending: Option<TcpSessionPendingData>,

    // tasks
    service_task: Option<tokio::task::JoinHandle<()>>,
}

impl TransparentProxyTcpSession {
    /// Stable Rust flow identifier, including after activation or cancellation.
    pub fn flow_id(&self) -> u64 {
        self.diagnostic_meta.flow_id
    }

    /// Log a Swift establishment snapshot at the same level/privacy as closure.
    /// This observes metadata only and remains valid after cancellation.
    pub fn report_egress(&self, report: &TcpEgressReport<'_>) {
        let meta = &self.diagnostic_meta;
        tracing::info!(
            target: "rama_apple_ne::tproxy",
            flow_id = meta.flow_id,
            remote = meta.remote_endpoint.as_ref().map(tracing::field::display),
            pid = meta.source_app_pid,
            bundle_id = meta.source_app_bundle_identifier.as_deref(),
            signing_id = meta.source_app_signing_identifier.as_deref(),
            ready = report.ready,
            allow_proxy = report.allow_proxy,
            proxy_policy = report.proxy_policy.as_str(),
            connect_duration_ms = report.connect_duration_ms,
            report_available = report.used_proxy.is_some(),
            report_duration_ms = report.report_duration_ms,
            used_proxy = report.used_proxy,
            proxy_configured = report.proxy_configured,
            proxy_endpoint = report.proxy_endpoint,
            error = report.error,
            "transparent proxy tcp egress establishment",
        );
    }

    /// Called by Swift when client bytes arrive on the intercepted flow.
    ///
    /// See [`TcpDeliverStatus`] for the return contract. Never blocks the
    /// calling thread: this is invoked synchronously from a Swift dispatch
    /// queue, so we use `try_reserve` and surface fullness as a pause signal
    /// instead of awaiting capacity.
    ///
    /// Important: when this returns `Paused` the bytes are NOT taken — we
    /// reserve the channel slot only on the success path, so no allocation
    /// happens on overflow. Swift MUST retain the rejected `Data` and replay
    /// it before issuing the next `flow.readData`, otherwise the byte stream
    /// gets a hole and the downstream TLS layer surfaces "bad record MAC".
    #[must_use = "the caller must honor the returned backpressure / closed signal"]
    pub fn on_client_bytes(&mut self, bytes: &[u8]) -> TcpDeliverStatus {
        if bytes.is_empty() {
            return TcpDeliverStatus::Accepted;
        }
        self.saw_client_bytes = true;
        self.try_enqueue_client(|| Bytes::copy_from_slice(bytes))
    }

    /// Owned-buffer counterpart of [`Self::on_client_bytes`]: Swift
    /// transfers ownership of the read buffer instead of lending it, so
    /// the common (`Accepted`) path enqueues a zero-copy [`Bytes`] backed
    /// by the foreign allocation rather than copying it. See
    /// [`BytesOwnedView`] for the ownership contract — crucially, the
    /// buffer is consumed only on the reserve-success path, so a
    /// `Paused`/`Closed` return leaves ownership with the caller (which
    /// must still retain+replay on `Paused`, free on `Closed`).
    ///
    /// [`BytesOwnedView`]: crate::ffi::BytesOwnedView
    #[must_use = "the caller must honor the returned backpressure / closed signal"]
    pub fn on_client_bytes_owned(&mut self, view: crate::ffi::BytesOwnedView) -> TcpDeliverStatus {
        if view.ptr.is_null() || view.len == 0 {
            // Mirror `on_client_bytes`: empty input is "no bytes observed",
            // so do NOT set `saw_client_bytes` (keeps the `on_client_eof`
            // fast-cancel applicable). We did take ownership of the (empty)
            // buffer, so release it here.
            view.release_now();
            return TcpDeliverStatus::Accepted;
        }
        self.saw_client_bytes = true;
        // `view` is moved into the closure and consumed by `into_bytes`
        // ONLY when a slot is reserved. On `Paused`/`Closed` the closure
        // is dropped uncalled, leaving the foreign buffer owned by Swift.
        self.try_enqueue_client(move || view.into_bytes())
    }

    /// Shared ingress (client→service) enqueue. `make` builds the chunk
    /// and is invoked ONLY when a channel slot was reserved, so no owned
    /// buffer is consumed on the `Paused` / `Closed` paths.
    ///
    /// Lock window is bounded: `try_reserve` + `permit.send` are both
    /// non-blocking. The lock is only contended with the promote path at
    /// cutover time.
    fn try_enqueue_client(&self, make: impl FnOnce() -> Bytes) -> TcpDeliverStatus {
        let guard = self.client_tx.lock();
        let Some(tx) = guard.as_ref() else {
            return TcpDeliverStatus::Closed;
        };
        match tx.try_reserve() {
            Ok(permit) => {
                permit.send(make());
                TcpDeliverStatus::Accepted
            }
            Err(TrySendError::Full(())) => {
                // Serialize the publish-and-recheck handshake with the
                // reader's drain-and-clear handshake. Without the gate, the
                // reader can free the slot and observe `false` just before this
                // store, while this re-check still observes the channel as
                // full; both sides then park with an empty channel.
                let _pause_gate = self.signals.pause_gate(BridgeDirection::Ingress).lock();
                self.signals.ingress_paused.store(true, Ordering::Release);
                match tx.try_reserve() {
                    Ok(permit) => {
                        self.signals.ingress_paused.store(false, Ordering::Release);
                        permit.send(make());
                        TcpDeliverStatus::Accepted
                    }
                    Err(TrySendError::Full(())) => TcpDeliverStatus::Paused,
                    Err(TrySendError::Closed(())) => TcpDeliverStatus::Closed,
                }
            }
            Err(TrySendError::Closed(())) => TcpDeliverStatus::Closed,
        }
    }

    /// Called by Swift when the intercepted flow signals read-EOF.
    ///
    /// Drop the per-flow ingress sender: the stream's read side drains any
    /// buffered chunks then sees `None` (EOF). Dropping the sender (vs a
    /// side-channel flag) keeps the final chunk and the EOF strictly ordered.
    ///
    /// With no bytes either way, fast-cancel only before activation
    /// (preconnect churn). Once activated, EOF is always a TCP half-close: the
    /// service and the egress direction must remain able to finish naturally,
    /// including a response to an empty request. Asymmetric with
    /// [`Self::on_egress_eof`]; see there.
    pub fn on_client_eof(&mut self) {
        if self.pending.is_some() && !self.saw_client_bytes && !self.saw_server_bytes {
            self.cancel();
            return;
        }
        *self.client_tx.lock() = None;
    }

    /// Called by Swift when bytes arrive from the egress `NWConnection`.
    ///
    /// See [`Self::on_client_bytes`] for the return contract — same shape and
    /// the same "Swift MUST replay rejected bytes before its next receive"
    /// requirement.
    #[must_use = "the caller must honor the returned backpressure / closed signal"]
    pub fn on_egress_bytes(&mut self, bytes: &[u8]) -> TcpDeliverStatus {
        if bytes.is_empty() {
            return TcpDeliverStatus::Accepted;
        }
        self.saw_server_bytes = true;
        self.try_enqueue_egress(|| Bytes::copy_from_slice(bytes))
    }

    /// Owned-buffer counterpart of [`Self::on_egress_bytes`]; see
    /// [`Self::on_client_bytes_owned`] and [`BytesOwnedView`] for the
    /// zero-copy ownership contract.
    ///
    /// [`BytesOwnedView`]: crate::ffi::BytesOwnedView
    #[must_use = "the caller must honor the returned backpressure / closed signal"]
    pub fn on_egress_bytes_owned(&mut self, view: crate::ffi::BytesOwnedView) -> TcpDeliverStatus {
        if view.ptr.is_null() || view.len == 0 {
            view.release_now();
            return TcpDeliverStatus::Accepted;
        }
        self.saw_server_bytes = true;
        // Consumed only on the reserve-success path, as for ingress.
        self.try_enqueue_egress(move || view.into_bytes())
    }

    /// Shared egress (upstream→service) enqueue. Same lock discipline as
    /// [`Self::try_enqueue_client`]; the only writer that contends is the
    /// promote fire closure dropping the sender on Ok ACK.
    fn try_enqueue_egress(&self, make: impl FnOnce() -> Bytes) -> TcpDeliverStatus {
        let guard = self.egress_tx.lock();
        let Some(tx) = guard.as_ref() else {
            return TcpDeliverStatus::Closed;
        };
        match tx.try_reserve() {
            Ok(permit) => {
                permit.send(make());
                TcpDeliverStatus::Accepted
            }
            Err(TrySendError::Full(())) => {
                // Symmetric with `try_enqueue_client`: keep the pause
                // publication and channel re-check atomic with respect to the
                // matching reader's drain-and-clear handshake.
                let _pause_gate = self.signals.pause_gate(BridgeDirection::Egress).lock();
                self.signals.egress_paused.store(true, Ordering::Release);
                match tx.try_reserve() {
                    Ok(permit) => {
                        self.signals.egress_paused.store(false, Ordering::Release);
                        permit.send(make());
                        TcpDeliverStatus::Accepted
                    }
                    Err(TrySendError::Full(())) => TcpDeliverStatus::Paused,
                    Err(TrySendError::Closed(())) => TcpDeliverStatus::Closed,
                }
            }
            Err(TrySendError::Closed(())) => TcpDeliverStatus::Closed,
        }
    }

    /// Called by Swift when its `TcpClientWritePump` (response writer) has
    /// drained capacity after `on_server_bytes` returned `Paused`.
    ///
    /// Wakes the ingress bridge so it can resume forwarding response bytes.
    /// Idempotent — the underlying `Notify` collapses redundant signals into
    /// a single permit.
    pub fn signal_server_drain(&self) {
        self.signals.note_drain(BridgeDirection::Ingress);
    }

    /// Symmetric counterpart of [`Self::signal_server_drain`] for the egress
    /// request direction. Called by Swift when its `NwTcpConnectionWritePump`
    /// has drained capacity after `on_write_to_egress` returned `Paused`.
    pub fn signal_egress_drain(&self) {
        self.signals.note_drain(BridgeDirection::Egress);
    }

    /// Called by Swift when the egress `NWConnection` closes cleanly.
    ///
    /// Same channel-close pattern as [`Self::on_client_eof`], but no
    /// "no-traffic → cancel" fast path: a server closing before sending
    /// any response bytes is a normal protocol outcome (HTTP CONNECT
    /// tunnel close, idle disconnect, request-only verbs), and the
    /// service may still want to flush request bytes or run epilogue
    /// logic. Dropping `egress_tx` lets the service's `egress.read()`
    /// EOF naturally; the service decides what to do from there.
    pub fn on_egress_eof(&mut self) {
        self.egress_ended = true;
        *self.egress_tx.lock() = None;
    }

    /// Called when the egress read fails. Buffered chunks drain before the
    /// service observes the terminal read error.
    pub fn on_egress_error(&mut self) {
        self.egress_read_failed.store(true, Ordering::Release);
        self.egress_ended = true;
        *self.egress_tx.lock() = None;
    }

    /// First abnormal stream terminal as a POSIX error code, or zero while no
    /// stream error is recorded. Published before stream-close callbacks and
    /// retained until session release, including after a preceding clean EOF.
    pub fn terminal_error_code(&self) -> i32 {
        self.signals.terminal_error_code()
    }

    /// Whether the service aborted the egress stream: its peer is to see a reset, not the
    /// queued tail and a FIN. Unlike [`Self::terminal_error_code`] no earlier reason masks it.
    /// Published before the egress close callback and retained until session release.
    pub fn egress_aborted(&self) -> bool {
        self.signals.egress_aborted()
    }

    /// Return the handler-supplied egress connect options, if any.
    pub fn egress_connect_options(&self) -> Option<&NwTcpConnectOptions> {
        self.pending
            .as_ref()
            .and_then(|p| p.egress_connect_options.as_ref())
    }

    /// Activate the session after the egress `NWConnection` is ready and the
    /// intercepted flow has been successfully opened.
    ///
    /// * `on_write_to_egress` — Rust→Swift: service bytes destined for the remote server.
    ///   Returns a [`TcpDeliverStatus`] so the egress bridge can pause when
    ///   Swift's `NwTcpConnectionWritePump` is full.
    /// * `on_egress_read_demand` — Rust→Swift: signal Swift it can resume reading
    ///   from the egress `NWConnection` after `on_egress_bytes` returned `Paused`.
    /// * `on_close_egress` — Rust→Swift: egress stream is done writing.
    ///
    /// # Safety-usable invariant
    ///
    /// The three sinks are invoked only until [`Self::cancel`] (also run by
    /// `Drop`) returns: no invocation is in progress after that and none
    /// starts later.
    pub fn activate<OnEgressWrite, OnEgressDemand, OnEgressClose>(
        &mut self,
        on_write_to_egress: OnEgressWrite,
        on_egress_read_demand: OnEgressDemand,
        on_close_egress: OnEgressClose,
    ) where
        OnEgressWrite: Fn(&[u8]) -> TcpDeliverStatus + Send + Sync + 'static,
        OnEgressDemand: Fn() + Send + Sync + 'static,
        OnEgressClose: Fn() + Send + Sync + 'static,
    {
        let Some(pending) = self.pending.take() else {
            tracing::warn!(
                "TransparentProxyTcpSession::activate called on already-active or cancelled session"
            );
            return;
        };

        let TcpSessionPendingData {
            bridge_tx,
            client_rx,
            signals,
            on_client_read_demand,
            on_server_bytes,
            on_server_closed,
            tcp_channel_capacity,
            tcp_write_chunk_limit,
            tcp_paused_drain_max_wait,
            byte_counters,
            ingress_close_reason,
            egress_close_reason,
            flow_close_reason,
            meta,
            flow_scope,
            rt_handle,
            egress_connect_options: _,
        } = pending;

        let paused_drain_wait =
            tcp_paused_drain_max_wait.unwrap_or(DEFAULT_TCP_PAUSED_DRAIN_MAX_WAIT);
        let remote_endpoint = meta.remote_endpoint.clone();
        let meta_arc = Arc::new(meta);

        // ── ingress stream ──
        // read = client→service channel; write = service→client sink.
        let ingress_inner = FfiBridgeStream::new(
            client_rx,
            on_server_bytes,
            on_client_read_demand,
            on_server_closed,
            signals.clone(),
            byte_counters.clone(),
            ingress_close_reason,
            flow_close_reason.clone(),
            BridgeDirection::Ingress,
            paused_drain_wait,
            tcp_write_chunk_limit,
        );
        let Some(flow_scope) = flow_scope.into_scope() else {
            tracing::debug!(
                "TransparentProxyTcpSession::activate called after its flow ended; ignoring"
            );
            return;
        };
        let ingress_stream = TcpFlow::new(ingress_inner, Some(flow_scope.clone_weak()));
        // the flow runs in its scope, as inputs of the TCP and QUIC servers do
        attach_scope(ingress_stream.extensions(), &flow_scope);
        ingress_stream.extensions().insert_arc(meta_arc);
        if let Some(remote) = remote_endpoint {
            ingress_stream.extensions().insert(ConnectorTarget(remote));
        }
        // Service-initiated hand-off back to Swift; see [`PromoteHandle`].
        // The handle is backed by the session's `PromoteRegistry` so
        // `into_passthrough` fires the FFI-registered Swift callback,
        // awaits Swift's `confirm_promoted` ACK, and on success drops both
        // ingress + egress senders so the stream read sides EOF the service
        // after draining in-flight bytes.
        ingress_stream
            .extensions()
            .insert(self.promote_registry.clone().into_handle(rt_handle));

        // ── egress stream ──
        // read = upstream→service channel; write = service→upstream sink.
        let (egress_client_tx, egress_client_rx) = mpsc::channel::<Bytes>(tcp_channel_capacity);
        // An end that came first must still reach the service's reads.
        if !self.egress_ended {
            *self.egress_tx.lock() = Some(egress_client_tx);
        }

        // guard egress callbacks against the post-cancel teardown race
        let egress_bytes_sink: BytesStatusSink = Arc::new(on_write_to_egress);
        let egress_closed_sink: ClosedSink = Arc::new(on_close_egress);
        let egress_demand_sink: DemandSink = Arc::new(on_egress_read_demand);
        let guarded_egress_bytes =
            guarded_bytes_status_sink(self.callback_active.clone(), egress_bytes_sink);
        let guarded_egress_closed =
            guarded_closed_sink(self.callback_active.clone(), egress_closed_sink);
        let guarded_egress_demand =
            guarded_demand_sink(self.callback_active.clone(), egress_demand_sink);

        let egress_inner = FfiBridgeStream::new(
            egress_client_rx,
            guarded_egress_bytes,
            guarded_egress_demand,
            guarded_egress_closed,
            signals,
            byte_counters,
            egress_close_reason,
            flow_close_reason,
            BridgeDirection::Egress,
            paused_drain_wait,
            tcp_write_chunk_limit,
        )
        .with_read_error_flag(self.egress_read_failed.clone());
        let egress_stream = NwTcpStream::new(egress_inner);

        // deliver BridgeIo to the waiting service task
        if bridge_tx
            .send(Bridge::io(ingress_stream, egress_stream))
            .is_err()
        {
            // Same situation as the UDP path: service task ended before
            // activate (engine scope cancelled, panic). The BridgeIo we
            // built is dropped on send failure, which closes the per-flow
            // ingress / egress channels — subsequent `on_client_bytes` etc.
            // will report `Closed`.
            tracing::debug!(
                target: "rama_apple_ne::tproxy",
                "tcp activate: bridge_tx.send dropped — service task ended before activate",
            );
        }
    }

    /// Register the Swift callback fired when the per-flow service
    /// calls [`PromoteHandle::into_passthrough`].
    ///
    /// Idempotent: a later call replaces the previous registration.
    /// If no callback is registered when `into_passthrough` fires,
    /// the future resolves with [`PromoteError::NoCallbackRegistered`]
    /// and `PromoteLayer` falls through to the in-Rust data path.
    ///
    /// After Swift completes the cutover it MUST call
    /// [`Self::confirm_promoted`] on this session to resolve the
    /// pending future.
    pub fn register_promote_request_callback<F>(&self, on_request: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        // Rust-typed registration: the registry stores the
        // closure as `Arc<dyn Fn>`, so re-registration drops
        // the previous closure (and any sentinel it captured)
        // promptly — no leak. Mutually exclusive with the
        // FFI-shape slot; registering one clears the other.
        self.promote_registry.register_rust(on_request);
    }

    /// Engine-internal: register a raw FFI-shape promote callback.
    /// Used by `rama_transparent_proxy_tcp_session_register_promote_callbacks`.
    ///
    /// # Safety
    ///
    /// The caller must ensure that calling `on_promote_request(context)` is sound
    /// any number of times, from any thread, from this call until the first of: a
    /// later promote-callback registration on this session returns, or
    /// [`Self::cancel`] (also run on drop) returns. The engine makes no call outside
    /// that window.
    #[doc(hidden)]
    pub unsafe fn register_promote_request_callback_raw(
        &self,
        context: *mut std::ffi::c_void,
        on_promote_request: unsafe extern "C" fn(*mut std::ffi::c_void),
    ) {
        // SAFETY: `register_raw` requires exactly this fn's `# Safety` contract,
        // which the caller upholds for `(context, on_promote_request)`.
        unsafe {
            self.promote_registry
                .register_raw(promote::PromoteRequestCallback {
                    context: context as usize,
                    on_promote_request,
                })
        };
    }

    /// Swift→Rust ACK for a pending `PromoteHandle::into_passthrough`.
    ///
    /// Resolves the future on the awaiting service task:
    /// - `Ok(())` → the in-Rust ingress sender is dropped so the
    ///   service sees EOF after draining in-flight bytes, then
    ///   `into_passthrough` returns `Ok(())`.
    /// - `Err(PromoteError::SwiftCutoverFailed { reason })` → the
    ///   layer logs the failure and the in-Rust data path keeps
    ///   running unchanged.
    ///
    /// Calling without a pending promote (e.g. duplicate confirm,
    /// or confirm before any service called `into_passthrough`) is
    /// a no-op.
    pub fn confirm_promoted(&self, result: Result<(), PromoteError>) {
        self.promote_registry.confirm(result);
    }

    /// Cancel the session and suppress all further callbacks.
    ///
    /// # Safety-usable invariant
    ///
    /// When this returns, no sink handed to the engine for this session (by
    /// `new_tcp_session` or [`Self::activate`]) is running, and none will run
    /// again: it flips the callback gate under the lock every sink dispatch
    /// holds. `Drop` calls this.
    pub fn cancel(&mut self) {
        // Order matters. See the callback-gate invariant at the
        // "Guarded callback sinks" section.
        //
        //   1. callback_active = false — any in-flight stream dispatch
        //      blocks here on the same sync mutex; further dispatches
        //      short-circuit.
        //   2. flow_stop_tx — fires `flow_scope.cancelled()` so the
        //      forwarder's biased select picks the shutdown arm and the
        //      flow-level idle watcher exits.
        //   3. drain wakers — wake any stream write side parked on a
        //      `Paused` so it re-polls, observes (1) via the gated sink
        //      (now `Closed`), and unwinds.
        //   4. drop senders — natural EOF for the stream read sides.
        //   5. detach (NOT abort) the service task: its biased
        //      `idle_scope.cancelled()` arm (from (2)) breaks the serve
        //      loop and runs the close epilogue; aborting would lose it.
        *self.callback_active.lock() = false;
        // The receiver lives inside the flow scope's signal, which is
        // dropped once that scope is cancelled — by this `send(())` or
        // with the engine scope. Send-then-Err therefore means "engine-level
        // shutdown raced ahead of this cancel"; trace-log so a
        // future "cancel did nothing" mystery has a breadcrumb.
        if let Some(tx) = self.flow_stop_tx.take()
            && tx.send(()).is_err()
        {
            tracing::debug!(
                target: "rama_apple_ne::tproxy",
                "tcp cancel: flow_stop_tx receiver already gone (engine shutdown raced ahead)",
            );
        }
        self.signals.ingress_drain.wake();
        self.signals.egress_drain.wake();
        *self.client_tx.lock() = None;
        *self.egress_tx.lock() = None;
        self.pending = None;
        // Abort any in-flight promote so callers of
        // `PromoteHandle::into_passthrough` resolve with
        // `EngineShuttingDown` instead of hanging on the ACK
        // forever.
        self.promote_registry.abort_pending();
        // Detach, don't abort — see step (5).
        _ = self.service_task.take();
    }
}

impl Drop for TransparentProxyTcpSession {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper threading TPROXY engine state to the per-flow handler; bundling into a struct adds noise without simplifying call sites"
)]
async fn new_tcp_session_flow_action<OnBytes, OnDemand, OnClosed, H>(
    parent: Scope,
    weak_scope: WeakScope,
    meta: TransparentProxyFlowMeta,
    _provider_pid: u32,
    _provider_generation: u64,
    tcp_write_chunk_limit: usize,
    tcp_channel_capacity: usize,
    tcp_idle_timeout: Option<Duration>,
    tcp_paused_drain_max_wait: Option<Duration>,
    decision_deadline: Duration,
    decision_deadline_action: DecisionDeadlineAction,
    decision_permit: DecisionPermit,
    on_server_bytes: OnBytes,
    on_client_read_demand: OnDemand,
    on_server_closed: OnClosed,
    handler: H,
) -> SessionFlowAction<TransparentProxyTcpSession>
where
    OnBytes: Fn(&[u8]) -> TcpDeliverStatus + Send + Sync + 'static,
    OnDemand: Fn() + Send + Sync + 'static,
    OnClosed: Fn() + Send + Sync + 'static,
    H: TransparentProxyHandler,
{
    let egress_connect_options = handler.egress_tcp_connect_options(&meta);
    let flow_id = meta.flow_id;
    let flow_protocol = meta.protocol;
    #[cfg(feature = "dial9")]
    let flow_source_pid = meta.source_app_pid;
    let decision =
        tokio::time::timeout(decision_deadline, handler.match_tcp_flow(weak_scope, meta)).await;
    drop(decision_permit);
    let Ok(flow_action) = decision else {
        emit_decision_deadline_event(
            flow_id,
            flow_protocol,
            decision_deadline,
            decision_deadline_action,
        );
        #[cfg(feature = "dial9")]
        crate::tproxy::dial9::record_handler_deadline(
            _provider_pid,
            _provider_generation,
            flow_id,
            u64::try_from(decision_deadline.as_millis()).unwrap_or(u64::MAX),
        );
        return match decision_deadline_action {
            DecisionDeadlineAction::Block => SessionFlowAction::Blocked,
            DecisionDeadlineAction::Passthrough => SessionFlowAction::Passthrough,
        };
    };

    let (service, mut meta) = match flow_action {
        FlowAction::Intercept { service, meta } => (service, meta),
        FlowAction::Blocked => return SessionFlowAction::Blocked,
        FlowAction::Passthrough => return SessionFlowAction::Passthrough,
    };
    meta.intercept_decision = Some(crate::tproxy::types::TransparentProxyFlowAction::Intercept);

    #[cfg(feature = "dial9")]
    crate::tproxy::dial9::record_flow_opened(
        _provider_pid,
        _provider_generation,
        flow_id,
        flow_protocol.as_u32(),
        flow_source_pid,
    );

    let (flow_stop_tx, flow_stop_rx) = oneshot::channel::<()>();
    // Cancelled by the flow's own stop or with the engine. The service task holds this child,
    // which holds the engine scope, so engine stop waits for the task's close epilogue.
    let flow_scope = parent.child().with_signal(async move {
        _ = flow_stop_rx.await;
    });

    let (client_tx, client_rx) = mpsc::channel::<Bytes>(tcp_channel_capacity);
    let (bridge_tx, bridge_rx) = oneshot::channel::<BridgeIo<TcpFlow, NwTcpStream>>();
    let signals = Arc::new(TcpPerFlowSignals::new());
    let byte_counters = Arc::new(TcpFlowByteCounters::default());
    let ingress_close_reason: CloseReasonCell = Arc::new(parking_lot::Mutex::new(None));
    let egress_close_reason: CloseReasonCell = Arc::new(parking_lot::Mutex::new(None));
    let flow_close_reason: CloseReasonCell = Arc::new(parking_lot::Mutex::new(None));

    let callback_active = Arc::new(parking_lot::Mutex::new(true));
    let on_server_bytes_guarded =
        guarded_bytes_status_sink(callback_active.clone(), Arc::new(on_server_bytes));
    let on_server_closed_guarded =
        guarded_closed_sink(callback_active.clone(), Arc::new(on_server_closed));
    let on_client_read_demand_guarded =
        guarded_demand_sink(callback_active.clone(), Arc::new(on_client_read_demand));

    let client_tx_shared = Arc::new(parking_lot::Mutex::new(Some(client_tx)));
    let egress_tx_shared: Arc<parking_lot::Mutex<Option<mpsc::Sender<Bytes>>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let egress_read_failed = Arc::new(AtomicBool::new(false));
    let promote_registry = promote::PromoteRegistry::new(
        client_tx_shared.clone(),
        egress_tx_shared.clone(),
        callback_active.clone(),
    );

    let promoted_for_close = promote_registry.promoted.clone();

    // Capture the current runtime handle so `activate` (which Swift may
    // call from an external, non-Tokio thread) can back the promote handle.
    let rt_handle = OwnedRuntimeHandle::current();

    tracing::debug!(protocol = ?meta.protocol, "new tcp session (pending egress connection)");

    // Service task waits for BridgeIo, then serves it under a flow-level
    // idle backstop + cancellation watch.
    //
    // Spawned on the held flow scope, which goes through `rama_core::rt::spawn`: with the
    // `dial9` feature on, this long-lived per-flow task gets wake-event tracking.
    let diagnostic_meta = Arc::new(meta.clone());
    let meta_for_close = diagnostic_meta.clone();
    let counters_for_close = byte_counters.clone();
    let ingress_reason_cell = ingress_close_reason.clone();
    let egress_reason_cell = egress_close_reason.clone();
    let flow_reason_cell = flow_close_reason.clone();
    let idle_scope = flow_scope.clone();
    // Published before `serve` drops, so the close callbacks see how it ended.
    let signals_for_close = signals.clone();

    // Leak probe: a live gauge of per-flow bridge tasks. The task owns the
    // bridge (and thus the egress `NwTcpStream` → NWConnection); if a task
    // fails to terminate (e.g. a promoted/passthrough close edge), the
    // NWConnection it holds leaks. `tcpFlowCount` (the Swift registry) can't
    // surface this because the flow is removed from the registry on close
    // while the task lingers. RAII so the decrement fires on EVERY exit path;
    // debug-level so there is no production noise and the cost is one relaxed
    // atomic per flow. Count `task started` vs `task ended` over a burst, or
    // watch `live_tcp_flow_tasks` not return to baseline, to catch the leak.
    static LIVE_TCP_FLOW_TASKS: AtomicUsize = AtomicUsize::new(0);
    struct TcpFlowTaskGuard;
    impl TcpFlowTaskGuard {
        fn new() -> Self {
            let n = LIVE_TCP_FLOW_TASKS.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::debug!(
                target: "rama_apple_ne::tproxy",
                live_tcp_flow_tasks = n,
                "tcp flow bridge task started",
            );
            Self
        }
    }
    impl Drop for TcpFlowTaskGuard {
        fn drop(&mut self) {
            let n = LIVE_TCP_FLOW_TASKS
                .fetch_sub(1, Ordering::Relaxed)
                .saturating_sub(1);
            tracing::debug!(
                target: "rama_apple_ne::tproxy",
                live_tcp_flow_tasks = n,
                "tcp flow bridge task ended",
            );
        }
    }

    // Boxed: the future embeds the whole per-flow service stack, and this
    // spawn runs on Swift dispatch threads with 512 KiB stacks — moving it
    // by value through the spawn chain overflows them in debug builds.
    // It ends on its own and runs the close epilogue, so the hard phase does not drop it.
    let service_task = flow_scope.spawn_task_to_completion(Box::pin(async move {
        let _task_guard = TcpFlowTaskGuard::new();
        let mut bridge_rx = bridge_rx;
        let bridge = tokio::select! {
            biased;
            // Shutdown must win a tie with activation so the pre-activation
            // close epilogue runs deterministically.
            () = idle_scope.cancelled() => Err(BridgeCloseReason::Shutdown),
            bridge = &mut bridge_rx => bridge.map_err(|_recv_error| BridgeCloseReason::Shutdown),
        };
        let Ok(bridge) = bridge else {
            // A bridge handed over meanwhile is dropped with the receiver: its close
            // callbacks must see a cancellation, not an orderly end.
            signals_for_close.record_terminal_error(BridgeCloseReason::Shutdown);
            drop(bridge_rx);
            // Cancelled before `activate`, or the session was dropped. Emit a
            // synthetic close so every `record_flow_opened` has a matching
            // close in the logs / Dial9 trace. Mirrors the UDP path.
            let age_ms = u64::try_from(meta_for_close.age().as_millis()).unwrap_or(u64::MAX);
            tracing::info!(
                target: "rama_apple_ne::tproxy",
                flow_id = meta_for_close.flow_id,
                protocol = %meta_for_close.protocol,
                reason = %BridgeCloseReason::Shutdown,
                age_ms,
                bytes_received = 0_u64,
                bytes_sent = 0_u64,
                pid = meta_for_close.source_app_pid,
                bundle_id = meta_for_close.source_app_bundle_identifier.as_deref(),
                signing_id = meta_for_close.source_app_signing_identifier.as_deref(),
                decision = meta_for_close.intercept_decision.map(tracing::field::display),
                "transparent proxy tcp flow closed before activate",
            );
            #[cfg(feature = "dial9")]
            crate::tproxy::dial9::record_flow_closed(
                _provider_pid,
                _provider_generation,
                &meta_for_close,
                BridgeCloseReason::Shutdown,
                age_ms,
                0,
                0,
            );
            return;
        };

        // Run the service, applying the idle timeout and watching the flow
        // scope here (the streams don't). On idle/shutdown we drop `serve`,
        // whose streams' `Drop` fires the gated close callbacks.
        // Include cancellation's destruction of the pinned service future in
        // the panic boundary. Its destructors run before the byte/reason
        // snapshots below and must not bypass the common close epilogue.
        let reason = std::panic::AssertUnwindSafe(async {
            // Match the UDP boundary below: a user service can panic while
            // constructing its future or while that future is polled. Keep
            // both failure modes inside this task so the directional close
            // events and dial9 `record_flow_closed` epilogue always run.
            let signals = signals_for_close.clone();
            let mut serve = std::pin::pin!(async move {
                let future = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    service.serve(bridge)
                })) {
                    Ok(future) => future,
                    Err(panic) => return Err(panic),
                };
                // Kept alive past the panic, as it still owns the bridge streams.
                let mut served =
                    std::pin::pin!(std::panic::AssertUnwindSafe(future).catch_unwind());
                let result = served.as_mut().await;
                if result.is_err() {
                    signals.record_terminal_error(BridgeCloseReason::ServicePanic);
                }
                result
            });
            let mut idle = tcp_idle_timeout.map(IdleGuard::new);
            // Bytes moved since the idle window opened: no progress until then.
            let start = counters_for_close.total();
            let moved = || counters_for_close.total().wrapping_sub(start);
            tokio::select! {
                biased;
                () = idle_scope.cancelled() => {
                    signals_for_close.record_terminal_error(BridgeCloseReason::Shutdown);
                    BridgeCloseReason::Shutdown
                }
                () = maybe(idle.as_mut().map(|idle| idle.stalled_by(moved))) => {
                    signals_for_close.record_terminal_error(BridgeCloseReason::IdleTimeout);
                    BridgeCloseReason::IdleTimeout
                }
                result = serve.as_mut() => match result {
                    Ok(service_result) => {
                        // Infallible: a failure reaches the flow through its `AbortIo`.
                        let Ok(()) = service_result;
                        BridgeCloseReason::PeerEofLeft
                    }
                    Err(panic) => {
                        tracing::error!(
                            target: "rama_apple_ne::tproxy",
                            flow_id = meta_for_close.flow_id,
                            panic_message = %panic_payload_message(panic.as_ref()),
                            "transparent proxy tcp service panicked; closing flow",
                        );
                        BridgeCloseReason::ServicePanic
                    }
                },
            }
        })
        .catch_unwind()
        .await
        .unwrap_or_else(|panic| {
            tracing::error!(
                target: "rama_apple_ne::tproxy",
                flow_id = meta_for_close.flow_id,
                panic_message = %panic_payload_message(panic.as_ref()),
                "transparent proxy tcp service destruction panicked; closing flow",
            );
            BridgeCloseReason::ServicePanic
        });

        let (ingress_received, ingress_sent) =
            counters_for_close.snapshot(BridgeDirection::Ingress);
        let (egress_received, egress_sent) = counters_for_close.snapshot(BridgeDirection::Egress);
        let (ingress_reason, egress_reason, dial9_reason) = resolve_tcp_close_reasons(
            reason,
            *flow_reason_cell.lock(),
            *ingress_reason_cell.lock(),
            *egress_reason_cell.lock(),
        );
        #[cfg(not(feature = "dial9"))]
        let _ = dial9_reason;
        let promoted = promoted_for_close.load(Ordering::Acquire);
        emit_tcp_bridge_close_event(
            BridgeDirection::Ingress,
            ingress_reason,
            &meta_for_close,
            promoted,
            ingress_received,
            ingress_sent,
        );
        emit_tcp_bridge_close_event(
            BridgeDirection::Egress,
            egress_reason,
            &meta_for_close,
            promoted,
            egress_received,
            egress_sent,
        );
        // Dial9 records one row per flow. Its reason is the first normalized
        // terminal bridge reason, while byte counts retain INGRESS orientation
        // (received = client→service, sent = service→client).
        #[cfg(feature = "dial9")]
        {
            let age_ms = u64::try_from(meta_for_close.age().as_millis()).unwrap_or(u64::MAX);
            crate::tproxy::dial9::record_flow_closed(
                _provider_pid,
                _provider_generation,
                &meta_for_close,
                dial9_reason,
                age_ms,
                ingress_received,
                ingress_sent,
            );
        }
    }));

    let pending = TcpSessionPendingData {
        bridge_tx,
        client_rx,
        signals: signals.clone(),
        on_client_read_demand: on_client_read_demand_guarded,
        on_server_bytes: on_server_bytes_guarded,
        on_server_closed: on_server_closed_guarded,
        tcp_channel_capacity,
        tcp_write_chunk_limit,
        tcp_paused_drain_max_wait,
        byte_counters,
        ingress_close_reason,
        egress_close_reason,
        flow_close_reason,
        meta,
        flow_scope: flow_scope.clone_weak(),
        rt_handle,
        egress_connect_options,
    };

    SessionFlowAction::Intercept(TransparentProxyTcpSession {
        diagnostic_meta,
        client_tx: client_tx_shared,
        saw_client_bytes: false,
        saw_server_bytes: false,
        egress_tx: egress_tx_shared,
        egress_read_failed,
        egress_ended: false,
        signals,
        promote_registry,
        callback_active,
        flow_stop_tx: Some(flow_stop_tx),
        pending: Some(pending),
        service_task: Some(service_task),
    })
}

// ── UDP session ──────────────────────────────────────────────────────────────

/// Per-flow UDP byte totals in the absolute client-facing orientation used by
/// Dial9: `bytes_in` is client→service and `bytes_out` service→client.
#[cfg(feature = "dial9")]
#[derive(Debug, Default)]
struct UdpFlowByteCounters {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

#[cfg(feature = "dial9")]
impl UdpFlowByteCounters {
    #[inline]
    fn record_in(&self, len: usize) {
        self.bytes_in.fetch_add(len as u64, Ordering::Relaxed);
    }

    #[inline]
    fn record_out(&self, len: usize) {
        self.bytes_out.fetch_add(len as u64, Ordering::Relaxed);
    }

    #[inline]
    fn snapshot(&self) -> (u64, u64) {
        (
            self.bytes_in.load(Ordering::Relaxed),
            self.bytes_out.load(Ordering::Relaxed),
        )
    }
}

/// Data held between `new_udp_session` and `activate`.
struct UdpSessionPendingData {
    /// The service task owns the receiver even before activation, so an early
    /// terminal edge can drain queued payloads before recording close.
    activate_tx: oneshot::Sender<()>,
}

pub struct TransparentProxyUdpSession {
    client_tx: Option<mpsc::Sender<Datagram>>,
    ingress_control: Arc<UdpIngressFlowControl>,
    #[cfg(feature = "dial9")]
    byte_counters: Arc<UdpFlowByteCounters>,
    /// Deterministically suspend a test submission after admission, before
    /// copying. Production never invokes a callback under the submission gate.
    #[cfg(test)]
    before_ingress_copy: Option<Arc<dyn Fn() + Send + Sync>>,

    flow_stop_tx: Option<oneshot::Sender<()>>,
    pending: Option<UdpSessionPendingData>,
    service_task: Option<tokio::task::JoinHandle<()>>,

    /// Soundness flag: callbacks dispatch only while this flag is
    /// `true`, with the lock held across the dispatch. `on_client_close`
    /// flips it to `false` so the Swift callback boxes (released right
    /// after `_session_free` returns) can never be reached by an
    /// in-flight Rust task. See the callback-gate invariant at the
    /// `guarded_*_sink` helpers.
    callback_active: Arc<parking_lot::Mutex<bool>>,

    /// Optional liveness signal for the engine-side UDP idle watcher.
    /// Fired on every observed ingress (`on_client_datagram`) and
    /// egress (the service's `Datagram` sink) datagram. `None` when
    /// no UDP idle timeout is configured.
    idle_notify: Option<Arc<tokio::sync::Notify>>,
}

/// Wait until a UDP flow has seen no activity for `timeout`; activity wins a deadline tie.
async fn wait_for_udp_idle(timeout: Duration, notify: &tokio::sync::Notify) {
    let mut idle = IdleGuard::new(timeout);
    loop {
        tokio::select! {
            biased;
            () = notify.notified() => idle.reset(),
            () = idle.tick() => return,
        }
    }
}

impl TransparentProxyUdpSession {
    /// Acknowledge completion of the Apple `readDatagrams` operation issued
    /// for `probe_id`. The exact owner keeps its charged admission credit until
    /// its next payload consumes it or the bounded delivery grace expires. ID
    /// zero denotes an ordinary service demand; stale/non-matching IDs are
    /// harmless no-ops.
    pub fn on_client_read_complete(&self, probe_id: u64) {
        self.ingress_control.acknowledge_probe(probe_id);
    }

    /// Deliver one client→service datagram. `peer` is the destination
    /// the originating app addressed it to; preserving it through the
    /// bridge is what makes multi-peer UDP (DNS, NTP, mDNS, gaming)
    /// faithfully proxied. `None` is the safety-valve for paths that
    /// lack endpoint attribution.
    ///
    /// Admission is lossy under channel or byte pressure. A global probe lease
    /// covers one datagram; the rest of a read batch uses ordinary capacity and
    /// cannot bypass queued waiters. Rejections emit sampled pressure telemetry.
    pub fn on_client_datagram(&mut self, bytes: &[u8], peer: Option<SocketAddr>) {
        // Fire BEFORE the channel send: even if the channel is closed
        // (session torn down) the activity itself happened, and the
        // service task's idle watcher gets one consistent signal. The
        // watcher's `notified()` resolves at most once per
        // notify-then-notified pair, so back-to-back datagrams between
        // iterations coalesce into a single wake — no thundering herd.
        if let Some(notify) = self.idle_notify.as_ref() {
            notify.notify_one();
        }
        // Zero-length datagrams are valid per RFC 768; some protocols
        // (DTLS heartbeats, NAT-binding probes, keep-alives) rely on
        // them. Forward them through the bridge unchanged — the
        // service decides whether to filter, not the framework.
        let Some(tx) = self.client_tx.as_ref() else {
            self.ingress_control.record_closed_drop();
            return;
        };
        let Some(submission) = self.ingress_control.begin_submission() else {
            self.ingress_control.record_closed_drop();
            return;
        };
        if self.ingress_control.drop_while_paused() {
            return;
        }

        // Reserve the bounded channel slot before allocating/copying. The
        // byte reservations below are likewise acquired before the copy, so
        // every overload path is allocation-free.
        let permit = match tx.try_reserve() {
            Ok(permit) => permit,
            Err(TrySendError::Full(())) => {
                drop(submission);
                self.ingress_control
                    .reject_count_full(|| tx.try_reserve().is_ok());
                return;
            }
            Err(TrySendError::Closed(())) => {
                drop(submission);
                self.ingress_control.record_closed_drop();
                self.ingress_control.close();
                return;
            }
        };
        #[cfg(test)]
        if let Some(before_copy) = self.before_ingress_copy.as_ref() {
            before_copy();
        }
        let payload = match self.ingress_control.try_copy_payload_without_demand(bytes) {
            Ok(payload) => payload,
            Err(reason) => {
                drop(permit);
                drop(submission);
                self.ingress_control
                    .reject_byte_pressure(reason, bytes.len());
                return;
            }
        };
        #[cfg(feature = "dial9")]
        {
            // Count before publishing to the channel: its send/receive edge
            // then orders this increment before a service that echoes and
            // immediately completes emits the close record.
            self.byte_counters.record_in(bytes.len());
        }
        permit.send(Datagram { payload, peer });
        #[cfg(test)]
        self.ingress_control.record_accepted(bytes.len());
        drop(submission);
    }

    /// Close the session from the client side and suppress all further
    /// callbacks.
    ///
    /// # Safety-usable invariant
    ///
    /// When this returns, no sink handed to `new_udp_session` for this session
    /// is running, and none will run again: it flips the callback gate under
    /// the lock every sink dispatch holds. `Drop` calls this.
    pub fn on_client_close(&mut self) {
        // Stop ingress demand first. `close` serializes with an in-flight
        // demand dispatch, removes any global-pressure waiter, and guarantees
        // that no later retained-payload release can request another read.
        self.ingress_control.close();
        // Then apply the shared callback-box lifetime gate used by every
        // Swift-bound UDP callback before the FFI session frees those boxes.
        *self.callback_active.lock() = false;
        // Signal cooperative shutdown so the service task's
        // `flow_scope.cancelled()` arm fires; the task then runs its
        // close epilogue (`emit_udp_session_close_event`, dial9
        // `record_flow_closed`, `closed_sink()`) before returning.
        // Dropping `flow_stop_tx` triggers `flow_shutdown`'s inner
        // future to complete via the `flow_stop_rx` arm.
        if let Some(tx) = self.flow_stop_tx.take()
            && tx.send(()).is_err()
        {
            tracing::debug!(
                target: "rama_apple_ne::tproxy",
                "udp on_client_close: flow_stop_tx receiver already gone (engine shutdown raced ahead)",
            );
        }
        // Drop senders so the flow's `recv()` sees EOF. The service
        // owns egress entirely; whatever sockets / state it holds
        // are torn down inside the service future as it unwinds.
        self.client_tx = None;
        // Drop pending so the task waiting for activation runs its close
        // epilogue and drains the receiver it already owns.
        self.pending = None;
        // Detach the service task without aborting. Aborting here
        // would skip the close epilogue: the future would be dropped
        // mid-`select!` and never reach
        // `emit_udp_session_close_event` / `record_flow_closed` /
        // `closed_sink`. The `flow_scope.cancelled()` arm in the
        // service task is the cooperative mechanism that lets the
        // task exit promptly while still emitting the close events.
        // The runtime keeps polling the detached task until its
        // select returns (bounded by `udp_max_flow_lifetime` if
        // configured); a service that genuinely wedges on something
        // other than bridge IO is bounded by `engine.stop()`'s
        // shutdown path.
        _ = self.service_task.take();
    }

    #[cfg(test)]
    fn udp_ingress_retained_bytes_for_test(&self) -> usize {
        self.ingress_control.retained_bytes()
    }

    /// Activate the session.
    ///
    /// Releases the waiting service task to use its prepared [`UdpFlow`].
    /// The engine does not open an egress socket — the service does,
    /// using whatever transport / socket-pooling strategy fits the
    /// handler. The flow's extensions carry the per-flow
    /// [`TransparentProxyFlowMeta`] so the service can apply any
    /// platform-specific decoration before binding.
    pub fn activate(&mut self) {
        let Some(pending) = self.pending.take() else {
            tracing::warn!(
                "TransparentProxyUdpSession::activate called on already-active or cancelled session"
            );
            return;
        };

        if pending.activate_tx.send(()).is_err() {
            tracing::debug!(
                target: "rama_apple_ne::tproxy",
                "udp activate: service task ended before activation",
            );
        } else {
            tracing::debug!("udp session activated");
        }
    }
}

impl Drop for TransparentProxyUdpSession {
    fn drop(&mut self) {
        self.on_client_close();
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper threading TPROXY engine state to the per-UDP-flow handler; bundling into a struct adds noise without simplifying call sites"
)]
async fn new_udp_session_flow_action<OnDatagram, OnClosed, OnDemand, H>(
    parent: Scope,
    scope: WeakScope,
    meta: TransparentProxyFlowMeta,
    _provider_pid: u32,
    _provider_generation: u64,
    udp_channel_capacity: usize,
    udp_ingress_per_flow_max_bytes: usize,
    udp_ingress_budget: Arc<UdpIngressBudget>,
    udp_egress_dropped_closed: Arc<AtomicU64>,
    udp_max_flow_lifetime: Option<Duration>,
    udp_idle_timeout: Option<Duration>,
    passthrough_relay: Option<UdpPassthroughRelay>,
    decision_deadline: Duration,
    decision_deadline_action: DecisionDeadlineAction,
    decision_permit: DecisionPermit,
    on_server_datagram: OnDatagram,
    on_client_read_demand: OnDemand,
    on_server_closed: OnClosed,
    handler: H,
) -> SessionFlowAction<TransparentProxyUdpSession>
where
    OnDatagram: Fn(UdpReply<'_>) + Send + Sync + 'static,
    OnClosed: Fn() + Send + Sync + 'static,
    OnDemand: Fn(u64) + Send + Sync + 'static,
    H: TransparentProxyHandler,
{
    let flow_id = meta.flow_id;
    let flow_protocol = meta.protocol;
    // One absolute deadline begins at session creation. In particular, time
    // spent in policy matching and waiting for Swift activation is part of the
    // max lifetime rather than an unbounded prefix before the timer starts.
    let udp_lifetime_deadline = udp_max_flow_lifetime
        .and_then(|lifetime| tokio::time::Instant::now().checked_add(lifetime));
    #[cfg(feature = "dial9")]
    let flow_source_pid = meta.source_app_pid;
    // A passthrough verdict carries no meta, so the relay keeps its own copy.
    let passthrough_relay = passthrough_relay.map(|relay| (relay, meta.clone()));
    let decision =
        tokio::time::timeout(decision_deadline, handler.match_udp_flow(scope, meta)).await;
    drop(decision_permit);
    let Ok(flow_action) = decision else {
        emit_decision_deadline_event(
            flow_id,
            flow_protocol,
            decision_deadline,
            decision_deadline_action,
        );
        #[cfg(feature = "dial9")]
        crate::tproxy::dial9::record_handler_deadline(
            _provider_pid,
            _provider_generation,
            flow_id,
            u64::try_from(decision_deadline.as_millis()).unwrap_or(u64::MAX),
        );
        return match decision_deadline_action {
            DecisionDeadlineAction::Block => SessionFlowAction::Blocked,
            DecisionDeadlineAction::Passthrough => SessionFlowAction::Passthrough,
        };
    };
    let (service, mut meta) = match flow_action {
        FlowAction::Intercept { service, meta } => (Either::A(service), meta),
        FlowAction::Blocked => return SessionFlowAction::Blocked,
        FlowAction::Passthrough => {
            let Some((relay, meta)) = passthrough_relay else {
                return SessionFlowAction::Passthrough;
            };
            tracing::debug!(flow_id, "udp passthrough relayed by the engine");
            (Either::B(relay), meta)
        }
    };
    meta.intercept_decision = Some(crate::tproxy::types::TransparentProxyFlowAction::Intercept);

    #[cfg(feature = "dial9")]
    crate::tproxy::dial9::record_flow_opened(
        _provider_pid,
        _provider_generation,
        flow_id,
        flow_protocol.as_u32(),
        flow_source_pid,
    );

    let (flow_stop_tx, flow_stop_rx) = oneshot::channel::<()>();
    // As on the TCP path: a child cancelled by the flow's stop or with the engine.
    let flow_scope = parent.child().with_signal(async move {
        _ = flow_stop_rx.await;
    });

    let (client_tx, client_rx) = mpsc::channel::<Datagram>(udp_channel_capacity);
    let (activate_tx, activate_rx) = oneshot::channel::<()>();

    // One mutex covers every Swift-bound callback for this session
    // (datagram, closed, demand). `on_client_close` flips it to false
    // (and serialises against any in-flight callback under the lock)
    // before signalling shutdown and dropping the senders, ensuring
    // the FFI box releases that happen right after `_session_free`
    // are race-free.
    let callback_active = Arc::new(parking_lot::Mutex::new(true));

    // Liveness signal for the engine-side idle watcher. Allocated
    // only when an idle timeout is configured; the wrapped sink
    // notifies on every service-emitted egress datagram, and
    // `on_client_datagram` mirrors the wake for the ingress
    // direction. The watcher races `serve_fut` in the service
    // task — see the `IdleTimeout` arm below.
    let idle_notify: Option<Arc<tokio::sync::Notify>> =
        udp_idle_timeout.map(|_| Arc::new(tokio::sync::Notify::new()));

    #[cfg(feature = "dial9")]
    let byte_counters = Arc::new(UdpFlowByteCounters::default());
    #[cfg(feature = "dial9")]
    let egress_byte_counters = byte_counters.clone();
    let idle_notify_for_egress = idle_notify.clone();
    let datagram_sink = guarded_datagram_sink(
        callback_active.clone(),
        move |reply| {
            #[cfg(feature = "dial9")]
            egress_byte_counters.record_out(reply.parts().0.len());
            if let Some(notify) = idle_notify_for_egress.as_ref() {
                notify.notify_one();
            }
            on_server_datagram(reply);
        },
        udp_egress_dropped_closed,
    );
    let closed_sink: ClosedSink =
        guarded_closed_sink(callback_active.clone(), Arc::new(on_server_closed));
    let user_demand_sink: UdpDemandSink = Arc::new(on_client_read_demand);
    let client_read_demand_sink =
        guarded_udp_demand_sink(callback_active.clone(), user_demand_sink);
    let ingress_control = UdpIngressFlowControl::new_with_flow_id(
        udp_ingress_per_flow_max_bytes,
        udp_ingress_budget,
        client_read_demand_sink,
        meta.flow_id,
    );

    tracing::debug!(protocol = ?meta.protocol, "new udp session (pending egress connection)");

    // Build the meta as an Arc once and share it: the service task
    // needs it for the close-event emission paths and the ingress flow's
    // extension. Cloning the Arc
    // is one refcount bump; cloning the owned value would copy the
    // whole struct.
    let meta_arc = std::sync::Arc::new(meta);

    // Own the receiver in the service task from creation. Activation only
    // releases the service to poll it; early shutdown/lifetime expiry can
    // therefore close admission and drain preactivation payloads itself.
    let demand_control = ingress_control.clone();
    let received_control = ingress_control.clone();
    let closed_control = ingress_control.clone();
    let drops_control = ingress_control.clone();
    let flow = UdpFlow::new_with_io_demand(
        client_rx,
        datagram_sink,
        Some(Arc::new(move || demand_control.request_read())),
        Some(Arc::new(move || {
            received_control.on_channel_capacity_released()
        })),
        Some(Arc::new(move || closed_control.close())),
        Some(flow_scope.clone_weak()),
    );
    // the flow runs in its scope, as inputs of the TCP and QUIC servers do
    attach_scope(flow.extensions(), &flow_scope);
    flow.extensions().insert_arc(meta_arc.clone());
    if let Some(remote) = meta_arc.remote_endpoint.clone() {
        flow.extensions().insert(ConnectorTarget(remote));
    }

    // Service task waits for activation; calls closed_sink when done.
    //
    // Spawned on the held flow scope, as on the TCP path, for dial9 wake-event tracking.
    let meta_for_close = meta_arc;
    let flow_scope_for_task = flow_scope.clone();
    let idle_notify_for_task = idle_notify.clone();
    #[cfg(feature = "dial9")]
    let byte_counters_for_close = byte_counters.clone();
    // Boxed for the same small-FFI-stack reason as the TCP service task.
    let service_task = flow_scope.into_spawn_task_to_completion(Box::pin(async move {
        let lifetime_fut = async {
            if let Some(deadline) = udp_lifetime_deadline {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let mut lifetime_fut = std::pin::pin!(lifetime_fut);

        // Activation is part of the same lifetime race. `biased` makes an
        // already-expired deadline win over an activation that becomes ready
        // in the same poll; cooperative shutdown still has highest priority.
        let activation = tokio::select! {
            biased;
            () = flow_scope_for_task.cancelled() => Err(BridgeCloseReason::Shutdown),
            () = &mut lifetime_fut => {
                tracing::warn!(
                    target: "rama_apple_ne::tproxy",
                    flow_id = meta_for_close.flow_id,
                    lifetime_ms = udp_max_flow_lifetime
                        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                        .unwrap_or(0),
                    "transparent proxy udp flow exceeded max lifetime before activation; closing",
                );
                Err(BridgeCloseReason::MaxLifetime)
            }
            activation = activate_rx => activation.map_err(|_closed| BridgeCloseReason::Shutdown),
        };
        match activation {
            Ok(()) => {}
            Err(close_reason) => {
                let close_reason = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    drop((flow, service));
                    close_reason
                }))
                .unwrap_or_else(|panic| {
                    tracing::error!(
                        target: "rama_apple_ne::tproxy",
                        flow_id = meta_for_close.flow_id,
                        panic_message = %panic_payload_message(panic.as_ref()),
                        "transparent proxy udp preactivation destruction panicked; closing flow",
                    );
                    BridgeCloseReason::ServicePanic
                });
                #[cfg(feature = "dial9")]
                {
                    let (bytes_in, bytes_out) = byte_counters_for_close.snapshot();
                    emit_udp_session_close_event(
                        close_reason,
                        &meta_for_close,
                        drops_control.drop_counts(),
                        bytes_in,
                        bytes_out,
                    );
                    let age_ms =
                        u64::try_from(meta_for_close.age().as_millis()).unwrap_or(u64::MAX);
                    crate::tproxy::dial9::record_flow_closed(
                        _provider_pid,
                        _provider_generation,
                        &meta_for_close,
                        close_reason,
                        age_ms,
                        bytes_in,
                        bytes_out,
                    );
                }
                #[cfg(not(feature = "dial9"))]
                emit_udp_session_close_event(
                    close_reason,
                    &meta_for_close,
                    drops_control.drop_counts(),
                );
                closed_sink();
                return;
            }
        }
        // Drive `service.serve(flow)` to completion, but observe up to
        // three additional terminators:
        //
        //   * `flow_scope.cancelled()` — fires when Swift calls
        //     `on_client_close` (which sends through `flow_stop_tx`) or
        //     when the engine itself is shutting down. Without this
        //     arm `on_client_close` would have to `task.abort()` the
        //     service task to reclaim it, which would skip the
        //     `closed_sink` / dial9 / structured-tracing close
        //     epilogue below — every clean Swift teardown would
        //     silently drop the close record.
        //   * `udp_idle_timeout` — when configured, the per-flow idle
        //     reaper. Resets on every datagram (ingress or egress);
        //     trips when both sides have gone quiet. Off by default
        //     because expiry ends the app's socket for good.
        //   * `udp_max_flow_lifetime` — when configured, the same hard cap
        //     created with the session (and already raced while waiting for
        //     activation). Survives traffic; backstops a
        //     misbehaving idle reaper or a service-side wedge that
        //     keeps the idle signal alive without making real progress.
        //     See builder doc for semantics.
        // Finish dropping the service and its UdpFlow before accounting and
        // notifying close. A service destructor may send one final datagram;
        // it must precede the close callback and be included in the byte total.
        // Dropping the receiver also closes ingress demand and frees queued
        // payload owners before foreign code observes the terminal edge.
        // Catch the whole scoped execution as well: cancellation drops the
        // pending service future while this async block is being polled. Its
        // destructor (including a final datagram callback) may panic too.
        let close_reason = std::panic::AssertUnwindSafe(async {
            // A user service can panic either while constructing its future or
            // while that future is polled. Keep both inside the task so the common
            // close epilogue and Swift `on_server_closed` notification still run.
            let mut serve_fut = std::pin::pin!(async move {
                let future = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    service.serve(flow)
                })) {
                    Ok(future) => future,
                    Err(panic) => return Err(panic),
                };
                std::panic::AssertUnwindSafe(future).catch_unwind().await
            });
            let idle_fut = async {
                let (Some(timeout), Some(notify)) =
                    (udp_idle_timeout, idle_notify_for_task.as_ref())
                else {
                    std::future::pending::<()>().await;
                    return;
                };
                wait_for_udp_idle(timeout, notify).await;
            };
            tokio::select! {
                () = flow_scope_for_task.cancelled() => BridgeCloseReason::Shutdown,
                res = &mut serve_fut => {
                    match res {
                        Ok(service_result) => {
                            let Ok(()) = service_result;
                            BridgeCloseReason::PeerEofLeft
                        }
                        Err(panic) => {
                            tracing::error!(
                                target: "rama_apple_ne::tproxy",
                                flow_id = meta_for_close.flow_id,
                                panic_message = %panic_payload_message(panic.as_ref()),
                                "transparent proxy udp service panicked; closing flow",
                            );
                            BridgeCloseReason::ServicePanic
                        }
                    }
                }
                () = idle_fut => {
                    tracing::debug!(
                        target: "rama_apple_ne::tproxy",
                        flow_id = meta_for_close.flow_id,
                        idle_ms = udp_idle_timeout
                            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                            .unwrap_or(0),
                        "transparent proxy udp flow idle; closing",
                    );
                    BridgeCloseReason::IdleTimeout
                }
                () = &mut lifetime_fut => {
                    tracing::warn!(
                        target: "rama_apple_ne::tproxy",
                        flow_id = meta_for_close.flow_id,
                        lifetime_ms = udp_max_flow_lifetime
                            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                            .unwrap_or(0),
                        "transparent proxy udp flow exceeded max lifetime; closing",
                    );
                    BridgeCloseReason::MaxLifetime
                }
            }
        })
        .catch_unwind()
        .await
        .unwrap_or_else(|panic| {
            tracing::error!(
                target: "rama_apple_ne::tproxy",
                flow_id = meta_for_close.flow_id,
                panic_message = %panic_payload_message(panic.as_ref()),
                "transparent proxy udp service destruction panicked; closing flow",
            );
            BridgeCloseReason::ServicePanic
        });
        #[cfg(feature = "dial9")]
        {
            let (bytes_in, bytes_out) = byte_counters_for_close.snapshot();
            emit_udp_session_close_event(
                close_reason,
                &meta_for_close,
                drops_control.drop_counts(),
                bytes_in,
                bytes_out,
            );
            let age_ms = u64::try_from(meta_for_close.age().as_millis()).unwrap_or(u64::MAX);
            crate::tproxy::dial9::record_flow_closed(
                _provider_pid,
                _provider_generation,
                &meta_for_close,
                close_reason,
                age_ms,
                bytes_in,
                bytes_out,
            );
        }
        #[cfg(not(feature = "dial9"))]
        emit_udp_session_close_event(close_reason, &meta_for_close, drops_control.drop_counts());
        closed_sink();
    }));

    let pending = UdpSessionPendingData { activate_tx };

    SessionFlowAction::Intercept(TransparentProxyUdpSession {
        client_tx: Some(client_tx),
        ingress_control,
        #[cfg(feature = "dial9")]
        byte_counters,
        #[cfg(test)]
        before_ingress_copy: None,
        flow_stop_tx: Some(flow_stop_tx),
        pending: Some(pending),
        service_task: Some(service_task),
        callback_active,
        idle_notify,
    })
}

// ── Shared helpers ────────────────────────────────────────────────────────────

/// Drive `future` to completion on the engine's runtime, regardless
/// of whether the calling thread already has a Tokio runtime context.
///
/// FFI entry points are typically invoked from a Swift dispatch queue
/// (no current Tokio runtime — the bottom `_ => block_on_borrowed` arm
/// runs). This helper also covers the rarer cases where a caller is
/// already inside *some* runtime (e.g. an integration test, or a
/// nested FFI invocation): `block_in_place` for multi-thread, an OS
/// thread scope for current-thread.
///
/// # Cross-runtime deadlock footgun
///
/// **Do not** call FFI engine methods from inside a Tokio task on a
/// runtime that owns *shared async state* with the engine — e.g. a
/// channel whose other half is held by an engine task. The
/// block-in-place / thread-scope path parks the caller's worker until
/// the inner runtime makes progress; if the inner runtime is itself
/// awaiting wakeups that the parked outer runtime would have produced,
/// you get a future-cycle deadlock that no timeout will save you from.
///
/// In practice: don't share runtime objects between the engine and the
/// caller. The example crate uses its own runtime, kept entirely
/// separate from the engine's. FFI consumers from Swift / a C bridge
/// don't have an outer Tokio runtime to begin with, so the typical
/// case is the bottom `_ => block_on_borrowed` arm and is safe.
fn try_block_on_async_task<F>(
    rt: &TransparentProxyAsyncRuntime,
    future: F,
) -> Result<F::Output, Box<dyn Any + Send + 'static>>
where
    F: Future<Output: Send> + Send,
{
    // Poll FFI decisions inline so they can complete even when every runtime
    // worker is blocked; background work still uses the dial9-aware handle.
    // Callers decide how to handle a panic: flow decisions and app
    // messages convert it to a fail-safe local outcome. (Shutdown no
    // longer blocks on the runtime at all — see `shutdown_blocking` —
    // so a drain-task panic surfaces there as a disconnected channel.)
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match tokio::runtime::Handle::try_current() {
            Ok(handle)
                if matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                ) =>
            {
                tokio::task::block_in_place(|| rt.block_on_borrowed(future))
            }
            Ok(handle)
                if matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::CurrentThread
                ) =>
            {
                std::thread::scope(|scope| {
                    let join = scope.spawn(|| rt.block_on_borrowed(future));
                    match join.join() {
                        Ok(output) => output,
                        Err(panic) => std::panic::resume_unwind(panic),
                    }
                })
            }
            _ => rt.block_on_borrowed(future),
        }
    }))
}

fn panic_payload_message(panic: &(dyn Any + Send + 'static)) -> String {
    if let Some(s) = panic.downcast_ref::<&'static str>() {
        (*s).to_owned()
    } else if let Some(s) = panic.downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic payload>".to_owned()
    }
}

fn session_action_from_decision_action<S>(action: DecisionDeadlineAction) -> SessionFlowAction<S> {
    match action {
        DecisionDeadlineAction::Block => SessionFlowAction::Blocked,
        DecisionDeadlineAction::Passthrough => SessionFlowAction::Passthrough,
    }
}

fn session_action_from_flow_refusal_action<S>(action: FlowRefusalAction) -> SessionFlowAction<S> {
    match action {
        FlowRefusalAction::Block => SessionFlowAction::Blocked,
        FlowRefusalAction::Passthrough => SessionFlowAction::Passthrough,
    }
}

impl<H> Drop for TransparentProxyEngine<H> {
    fn drop(&mut self) {
        self.shutdown_blocking(0);
    }
}

/// Slack added to `stop_drain_max_wait` to form the OUTER hard cap on
/// `shutdown_blocking`. The inner `timeout(max_wait, join())` runs on
/// the runtime being stopped, so a starved runtime may never fire it. The outer bound is an OS-level
/// `recv_timeout` owned by the stopping thread — deliberately NOT a
/// tokio timer, which lives on the very runtime being suspected of
/// being wedged and then can never fire (all-workers-blocked means no
/// one advances the timer wheel; an external `block_on` does not drive
/// it either). Sized so the inner limit always wins in every
/// non-pathological case — the outer firing means the engine is
/// genuinely wedged.
const STOP_HARD_CAP_SLACK: Duration = Duration::from_secs(2);

/// Grace granted to the runtime's worker-thread join after a CLEAN
/// drain, before `shutdown_blocking` stops waiting and deliberately
/// leaks any straggler thread. A clean drain means every engine scope
/// holder is gone, so workers park and join in microseconds; this only bites
/// a task blocked in a syscall/FFI call that never held the scope. On
/// the wedged path the join is skipped entirely ([`Duration::ZERO`]).
const RUNTIME_DISPOSE_GRACE: Duration = Duration::from_secs(1);

/// Clamp a timer duration until `duration + headroom` fits in the platform's
/// monotonic [`tokio::time::Instant`] range.
///
/// `Duration` itself is much wider than `Instant` on Apple platforms. Tokio's
/// duration-based timer constructors add the duration to `Instant::now()` and
/// panic on overflow, so a valid public builder value such as
/// [`Duration::MAX`] must be reduced before it reaches those constructors.
/// Halving is only used for values outside the clock range; the resulting cap
/// remains far beyond a process lifetime while leaving ample setup headroom.
fn clamp_timer_duration(duration: Duration, headroom: Duration) -> Duration {
    let now = tokio::time::Instant::now();
    let mut candidate = duration;
    while now
        .checked_add(candidate.saturating_add(headroom))
        .is_none()
    {
        candidate /= 2;
    }
    candidate
}

impl<H> TransparentProxyEngine<H> {
    fn shutdown_blocking(&mut self, reason: i32) {
        let Some(root) = self.shutdown.lock().take() else {
            return;
        };

        tracing::info!(reason, "transparent proxy engine stopping");
        // Unlink deferred releases even if a wedged runtime never polls its
        // coordinator's shutdown branch. Late retained payload drops stay inert.
        self.udp_ingress_budget.close_flow_releases();
        root.cancel(Cause::Reason("transparent proxy engine stop"));

        // Two-layer bound so teardown always returns:
        //   - INNER `timeout(max_wait, join())`: the graceful
        //     "wait for the engine scope to drain, but not forever" cap. A
        //     correct stop resolves after flow close epilogues and lifecycle
        //     hooks finish; this only bites one wedged on un-timed I/O (see
        //     [`DEFAULT_STOP_DRAIN_MAX_WAIT`]).
        //   - OUTER `recv_timeout(max_wait + slack)`: a hard cap owned
        //     by THIS thread, so `stop` returns even when the runtime
        //     cannot poll the drain (or anything else) at all. The
        //     inner wins in every non-pathological case.
        let max_wait = clamp_timer_duration(
            self.stop_drain_max_wait,
            // Leave enough representable headroom for both the outer slack
            // and the small delay between this check and construction of the
            // inner Tokio timer.
            STOP_HARD_CAP_SLACK.saturating_add(Duration::from_secs(1)),
        );
        let hard_cap = max_wait.saturating_add(STOP_HARD_CAP_SLACK);

        let Some(rt) = self.rt.take() else {
            // Unreachable: `rt` is only taken here, and the pair-take
            // above already serialises re-entry.
            return;
        };

        let (drained_tx, drained_rx) = std::sync::mpsc::sync_channel(1);
        _ = rt.spawn(async move {
            let outcome = match tokio::time::timeout(max_wait, root.join()).await {
                Ok(Ok(elapsed)) => Ok(elapsed),
                Ok(Err(_)) | Err(_) => Err(()),
            };
            _ = drained_tx.send(outcome);
        });

        // The recv wait and the runtime disposal below are blocking
        // operations, and tokio faults blocking teardown performed on one
        // of its own contexts — run the whole tail through
        // `run_blocking_section` so `stop` stays callable from anywhere
        // (Swift/FFI threads, plain Rust threads, or a caller's runtime).
        run_blocking_section(move || {
            let wedged = match drained_rx.recv_timeout(hard_cap) {
                Ok(Ok(elapsed)) => {
                    tracing::info!(?elapsed, reason, "transparent proxy engine stopped");
                    false
                }
                Ok(Err(_)) => {
                    tracing::warn!(
                        reason,
                        ?max_wait,
                        "transparent proxy engine stop timed out waiting for its scope to \
                         drain; proceeding (a flow task or handler hook likely holds it \
                         with un-timed I/O)"
                    );
                    false
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    tracing::error!(
                        reason,
                        ?hard_cap,
                        "transparent proxy engine stop hit its hard cap before the \
                         graceful drain returned; abandoning drain (engine runtime \
                         likely wedged)"
                    );
                    true
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    tracing::error!(
                        reason,
                        "transparent proxy engine drain task ended without reporting \
                         (dropped or panicked); abandoning drain"
                    );
                    true
                }
            };

            // Dispose of the runtime with a bound of its own: a plain drop
            // joins worker threads without limit, and one worker blocked in
            // FFI would park this (provider) thread forever — leaving the
            // half-stopped engine, its mach listeners included, as an
            // unreachable in-process zombie.
            rt.shutdown_bounded(if wedged {
                Duration::ZERO
            } else {
                RUNTIME_DISPOSE_GRACE
            });
        });
    }
}

/// Run a blocking closure from any calling context.
///
/// Mirrors the context care in [`try_block_on_async_task`]: on a
/// multi-thread tokio worker the closure runs inside
/// [`tokio::task::block_in_place`] (so the worker's queue is handed off
/// first); on a current-thread runtime — where `block_in_place` is not
/// available — it runs on a short-lived scoped thread; off-runtime it
/// runs inline. Used by `shutdown_blocking`, whose recv wait and runtime
/// disposal would otherwise fault when invoked from a tokio context.
fn run_blocking_section<T, F>(f: F) -> T
where
    F: FnOnce() -> T + Send,
    T: Send,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle)
            if matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) =>
        {
            tokio::task::block_in_place(f)
        }
        Ok(_) => std::thread::scope(|scope| match scope.spawn(f).join() {
            Ok(output) => output,
            Err(panic) => std::panic::resume_unwind(panic),
        }),
        Err(_) => f(),
    }
}

// ── Guarded callback sinks ────────────────────────────────────────────────
//
// Callback-gate invariant: every `guarded_*` wrapper holds the session's
// `callback_active` mutex (bound to a named guard, not `_`) from the flag check
// until the user callback returns. Cancel clears the flag under the same mutex,
// so it waits for an in-flight dispatch, and every later dispatch sees `false`
// and skips the callback. Once cancel returns, no callback reaches the foreign
// `context`. An atomic flag cannot give this: the check and the dispatch must be
// one critical section.

/// Bytes sink under the callback-gate invariant; reports `Closed` once cancelled.
fn guarded_bytes_status_sink(
    callback_active: Arc<parking_lot::Mutex<bool>>,
    user_bytes_sink: BytesStatusSink,
) -> BytesStatusSink {
    Arc::new(move |bytes: &[u8]| -> TcpDeliverStatus {
        let active = callback_active.lock();
        if !*active {
            return TcpDeliverStatus::Closed;
        }
        user_bytes_sink(bytes)
    })
}

/// Close sink under the callback-gate invariant.
fn guarded_closed_sink(
    callback_active: Arc<parking_lot::Mutex<bool>>,
    user_closed_sink: ClosedSink,
) -> ClosedSink {
    Arc::new(move || {
        let active = callback_active.lock();
        if !*active {
            return;
        }
        user_closed_sink();
    })
}

/// Read-demand sink under the callback-gate invariant.
fn guarded_demand_sink(
    callback_active: Arc<parking_lot::Mutex<bool>>,
    user_demand_sink: DemandSink,
) -> DemandSink {
    Arc::new(move || {
        let active = callback_active.lock();
        if !*active {
            return;
        }
        user_demand_sink();
    })
}

/// UDP read-demand sink under the callback-gate invariant.
fn guarded_udp_demand_sink(
    callback_active: Arc<parking_lot::Mutex<bool>>,
    user_demand_sink: UdpDemandSink,
) -> UdpDemandSink {
    Arc::new(move |probe_id| {
        let active = callback_active.lock();
        if !*active {
            return;
        }
        user_demand_sink(probe_id);
    })
}

/// Datagram sink under the callback-gate invariant. Lossy writes never wait to enter.
fn guarded_datagram_sink(
    callback_active: Arc<parking_lot::Mutex<bool>>,
    user_datagram_sink: impl Fn(UdpReply<'_>) + Send + Sync + 'static,
    dropped_closed: Arc<AtomicU64>,
) -> UdpReplySink {
    Arc::new(move |reply| {
        let Some(active) = callback_active.try_lock() else {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into());
        };
        if !*active {
            dropped_closed.fetch_add(1, Ordering::Relaxed);
            return Err(rama_udp::DatagramError::Closed);
        }
        user_datagram_sink(reply);
        Ok(())
    })
}

/// Direction tag selecting per-direction signals/counters and used in
/// close-log emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BridgeDirection {
    /// Client ↔ service direction.
    Ingress,
    /// Service ↔ NWConnection (upstream) direction.
    Egress,
}

impl std::fmt::Display for BridgeDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        })
    }
}

/// Per-flow backpressure state, packed into one `Arc` shared by the session's
/// FFI surface and its two per-flow streams.
///
/// `*_paused` is set by `on_*_bytes` when the ingress channel is full and
/// cleared (edge-triggered, firing the read-demand callback) by the matching
/// stream's `poll_read` on drain. `*_pause_gate` orders the producer's
/// publish-and-recheck sequence against the reader's drain-and-clear sequence,
/// so neither side can observe the other operation half-complete and lose the
/// demand edge. `*_drain` is registered by `poll_write` while parked on
/// `Paused` and woken by `signal_*_drain`, which also bumps `*_drain_gen` so the
/// write side can distinguish a fresh pause episode from a continuously-parked
/// one (see `FfiBridgeStream::poll_write`).
pub(crate) struct TcpPerFlowSignals {
    terminal_error: AtomicI32,
    egress_aborted: AtomicBool,
    ingress_paused: AtomicBool,
    ingress_pause_gate: parking_lot::Mutex<()>,
    ingress_drain: AtomicWaker,
    ingress_drain_gen: AtomicU64,
    egress_paused: AtomicBool,
    egress_pause_gate: parking_lot::Mutex<()>,
    egress_drain: AtomicWaker,
    egress_drain_gen: AtomicU64,
}

impl TcpPerFlowSignals {
    pub(crate) fn new() -> Self {
        Self {
            terminal_error: AtomicI32::new(0),
            egress_aborted: AtomicBool::new(false),
            ingress_paused: AtomicBool::new(false),
            ingress_pause_gate: parking_lot::Mutex::new(()),
            ingress_drain: AtomicWaker::new(),
            ingress_drain_gen: AtomicU64::new(0),
            egress_paused: AtomicBool::new(false),
            egress_pause_gate: parking_lot::Mutex::new(()),
            egress_drain: AtomicWaker::new(),
            egress_drain_gen: AtomicU64::new(0),
        }
    }

    pub(crate) fn terminal_error_code(&self) -> i32 {
        self.terminal_error.load(Ordering::Acquire)
    }

    pub(crate) fn egress_aborted(&self) -> bool {
        self.egress_aborted.load(Ordering::Acquire)
    }

    fn record_egress_abort(&self) {
        self.egress_aborted.store(true, Ordering::Release);
    }

    /// Unlike diagnostic first-reason cells, a clean half-close must not mask a
    /// later write failure. Keep the first abnormal reason across both halves.
    fn record_terminal_error(&self, reason: BridgeCloseReason) {
        let code = match reason {
            BridgeCloseReason::PeerEofLeft | BridgeCloseReason::PeerEofRight => return,
            BridgeCloseReason::PausedTimeout
            | BridgeCloseReason::IdleTimeout
            | BridgeCloseReason::HandlerDeadline
            | BridgeCloseReason::FirstByteTimeout
            | BridgeCloseReason::MaxLifetime => libc::ETIMEDOUT,
            BridgeCloseReason::ReadErrorLeft
            | BridgeCloseReason::ReadErrorRight
            // Swift still drains the client tail it holds; the relay may drop what Rust buffers.
            | BridgeCloseReason::WriteErrorRight
            | BridgeCloseReason::Aborted => libc::ECONNRESET,
            BridgeCloseReason::WriteErrorLeft => libc::EPIPE,
            BridgeCloseReason::Shutdown => libc::ECANCELED,
            // Service panics and future abnormal reasons fail closed.
            _ => libc::EIO,
        };
        let _previous =
            self.terminal_error
                .compare_exchange(0, code, Ordering::Release, Ordering::Relaxed);
    }

    fn paused(&self, dir: BridgeDirection) -> &AtomicBool {
        match dir {
            BridgeDirection::Ingress => &self.ingress_paused,
            BridgeDirection::Egress => &self.egress_paused,
        }
    }

    fn pause_gate(&self, dir: BridgeDirection) -> &parking_lot::Mutex<()> {
        match dir {
            BridgeDirection::Ingress => &self.ingress_pause_gate,
            BridgeDirection::Egress => &self.egress_pause_gate,
        }
    }

    fn drain(&self, dir: BridgeDirection) -> &AtomicWaker {
        match dir {
            BridgeDirection::Ingress => &self.ingress_drain,
            BridgeDirection::Egress => &self.egress_drain,
        }
    }

    fn drain_gen_cell(&self, dir: BridgeDirection) -> &AtomicU64 {
        match dir {
            BridgeDirection::Ingress => &self.ingress_drain_gen,
            BridgeDirection::Egress => &self.egress_drain_gen,
        }
    }

    /// Monotonic drain count for `dir`; the write side snapshots it to tell a
    /// fresh pause episode from a continuously-parked one (see `poll_write`).
    pub(crate) fn drain_generation(&self, dir: BridgeDirection) -> u64 {
        self.drain_gen_cell(dir).load(Ordering::Acquire)
    }

    /// Bump the drain generation then wake the parked write side. The `Release`
    /// bump happens-before the wake, so the woken `poll_write` sees the new gen.
    pub(crate) fn note_drain(&self, dir: BridgeDirection) {
        self.drain_gen_cell(dir).fetch_add(1, Ordering::Release);
        self.drain(dir).wake();
    }
}

#[cfg(feature = "dial9")]
fn emit_udp_session_close_event(
    reason: BridgeCloseReason,
    meta: &TransparentProxyFlowMeta,
    drops: UdpIngressDropCounts,
    bytes_in: u64,
    bytes_out: u64,
) {
    let age_ms = u64::try_from(meta.age().as_millis()).unwrap_or(u64::MAX);
    let local = meta.local_endpoint.as_ref().map(tracing::field::display);
    let remote = meta.remote_endpoint.as_ref().map(tracing::field::display);
    let decision = meta.intercept_decision.map(tracing::field::display);
    let remote_hostname = meta.remote_hostname.as_deref();
    let local_interface_name = meta.local_interface_name.as_deref();

    tracing::info!(
        target: "rama_apple_ne::tproxy",
        flow_id = meta.flow_id,
        protocol = %meta.protocol,
        reason = %reason,
        age_ms,
        bytes_in,
        bytes_out,
        ingress_drops = drops.total(),
        ingress_drops_channel_full = drops.channel_full,
        ingress_drops_flow_bytes = drops.flow_bytes,
        ingress_drops_global_bytes = drops.global_bytes,
        ingress_drops_global_items = drops.global_items,
        pid = meta.source_app_pid,
        bundle_id = meta.source_app_bundle_identifier.as_deref(),
        signing_id = meta.source_app_signing_identifier.as_deref(),
        local,
        remote,
        decision,
        remote_hostname,
        local_interface_name,
        local_interface_type = ?meta.local_interface_type,
        local_interface_index = meta.local_interface_index,
        is_bound = meta.is_bound,
        "transparent proxy udp flow closed",
    );
}

#[cfg(not(feature = "dial9"))]
fn emit_udp_session_close_event(
    reason: BridgeCloseReason,
    meta: &TransparentProxyFlowMeta,
    drops: UdpIngressDropCounts,
) {
    let age_ms = u64::try_from(meta.age().as_millis()).unwrap_or(u64::MAX);
    let local = meta.local_endpoint.as_ref().map(tracing::field::display);
    let remote = meta.remote_endpoint.as_ref().map(tracing::field::display);
    let decision = meta.intercept_decision.map(tracing::field::display);
    let remote_hostname = meta.remote_hostname.as_deref();
    let local_interface_name = meta.local_interface_name.as_deref();

    tracing::info!(
        target: "rama_apple_ne::tproxy",
        flow_id = meta.flow_id,
        protocol = %meta.protocol,
        reason = %reason,
        age_ms,
        ingress_drops = drops.total(),
        ingress_drops_channel_full = drops.channel_full,
        ingress_drops_flow_bytes = drops.flow_bytes,
        ingress_drops_global_bytes = drops.global_bytes,
        ingress_drops_global_items = drops.global_items,
        pid = meta.source_app_pid,
        bundle_id = meta.source_app_bundle_identifier.as_deref(),
        signing_id = meta.source_app_signing_identifier.as_deref(),
        local,
        remote,
        decision,
        remote_hostname,
        local_interface_name,
        local_interface_type = ?meta.local_interface_type,
        local_interface_index = meta.local_interface_index,
        is_bound = meta.is_bound,
        "transparent proxy udp flow closed",
    );
}

fn emit_decision_deadline_event(
    flow_id: u64,
    protocol: crate::tproxy::TransparentProxyFlowProtocol,
    deadline: Duration,
    action: DecisionDeadlineAction,
) {
    let deadline_ms = u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX);
    tracing::warn!(
        target: "rama_apple_ne::tproxy",
        flow_id,
        protocol = %protocol,
        deadline_ms,
        action = %action,
        reason = %BridgeCloseReason::HandlerDeadline,
        "transparent proxy flow handler exceeded decision deadline",
    );
}

/// Resolve the per-direction close reasons and the single Dial9 flow reason.
///
/// `flow_reason` is the service task's outcome: `Shutdown`, `IdleTimeout`, and
/// `ServicePanic` are flow-wide and apply to every result. Otherwise each
/// direction reports the reason its own stream recorded, while Dial9 uses the
/// first normalized terminal reason observed across both streams. Missing
/// reasons default to a clean `PeerEofLeft`.
fn resolve_tcp_close_reasons(
    flow_reason: BridgeCloseReason,
    first_terminal: Option<BridgeCloseReason>,
    ingress: Option<BridgeCloseReason>,
    egress: Option<BridgeCloseReason>,
) -> (BridgeCloseReason, BridgeCloseReason, BridgeCloseReason) {
    match flow_reason {
        BridgeCloseReason::Shutdown
        | BridgeCloseReason::IdleTimeout
        | BridgeCloseReason::ServicePanic => (flow_reason, flow_reason, flow_reason),
        _ => (
            ingress.unwrap_or(BridgeCloseReason::PeerEofLeft),
            egress.unwrap_or(BridgeCloseReason::PeerEofLeft),
            first_terminal.unwrap_or(BridgeCloseReason::PeerEofLeft),
        ),
    }
}

#[cfg(test)]
mod close_reason_resolution {
    use super::resolve_tcp_close_reasons;
    use rama_net::proxy::BridgeCloseReason::*;

    #[test]
    fn flow_level_reasons_apply_to_both_directions() {
        assert_eq!(
            resolve_tcp_close_reasons(Shutdown, Some(ReadErrorRight), Some(PeerEofRight), None,),
            (Shutdown, Shutdown, Shutdown)
        );
        assert_eq!(
            resolve_tcp_close_reasons(IdleTimeout, Some(ReadErrorRight), None, Some(PausedTimeout),),
            (IdleTimeout, IdleTimeout, IdleTimeout)
        );
        assert_eq!(
            resolve_tcp_close_reasons(
                ServicePanic,
                Some(ReadErrorRight),
                Some(PeerEofRight),
                Some(PausedTimeout),
            ),
            (ServicePanic, ServicePanic, ServicePanic)
        );
    }

    #[test]
    fn serve_completed_uses_per_direction_recorded_reason() {
        // A write-side failure on one direction must NOT be logged as a
        // clean EOF — this is the bug the per-direction cells fix.
        assert_eq!(
            resolve_tcp_close_reasons(
                PeerEofLeft,
                Some(ReadErrorRight),
                Some(PausedTimeout),
                Some(PeerEofRight),
            ),
            (PausedTimeout, PeerEofRight, ReadErrorRight)
        );
    }

    #[test]
    fn serve_completed_defaults_unrecorded_direction_to_clean_eof() {
        assert_eq!(
            resolve_tcp_close_reasons(PeerEofLeft, None, None, None),
            (PeerEofLeft, PeerEofLeft, PeerEofLeft)
        );
    }
}

fn emit_tcp_bridge_close_event(
    direction: BridgeDirection,
    reason: BridgeCloseReason,
    meta: &TransparentProxyFlowMeta,
    promoted: bool,
    bytes_received: u64,
    bytes_sent: u64,
) {
    // `bytes_received` / `bytes_sent` are RELATIVE to the side this
    // bridge half is on (Ingress: client-side; Egress: server-side):
    //   * Ingress: received = client→service,  sent = service→client
    //   * Egress:  received = server→service,  sent = service→server
    // Operators reading the log MUST also read `direction` to
    // interpret the counts. The previous `bytes_in` / `bytes_out`
    // names suggested an absolute orientation that is not what the
    // bridge actually measures.
    let age_ms = u64::try_from(meta.age().as_millis()).unwrap_or(u64::MAX);
    let local = meta.local_endpoint.as_ref().map(tracing::field::display);
    let remote = meta.remote_endpoint.as_ref().map(tracing::field::display);
    let decision = meta.intercept_decision.map(tracing::field::display);
    let remote_hostname = meta.remote_hostname.as_deref();
    let local_interface_name = meta.local_interface_name.as_deref();

    tracing::info!(
        target: "rama_apple_ne::tproxy",
        flow_id = meta.flow_id,
        protocol = %meta.protocol,
        direction = %direction,
        reason = %reason,
        age_ms,
        mode = if promoted { "promoted" } else { "via_rust" },
        counters_scope = if promoted { "until_handoff" } else { "bridge_lifetime" },
        bytes_received = (!promoted).then_some(bytes_received),
        bytes_sent = (!promoted).then_some(bytes_sent),
        bytes_received_until_handoff = promoted.then_some(bytes_received),
        bytes_sent_until_handoff = promoted.then_some(bytes_sent),
        pid = meta.source_app_pid,
        bundle_id = meta.source_app_bundle_identifier.as_deref(),
        signing_id = meta.source_app_signing_identifier.as_deref(),
        local,
        remote,
        decision,
        remote_hostname,
        local_interface_name,
        local_interface_type = ?meta.local_interface_type,
        local_interface_index = meta.local_interface_index,
        is_bound = meta.is_bound,
        message = if promoted {
            "transparent proxy tcp bridge handed off"
        } else {
            "transparent proxy tcp flow closed"
        },
    );
}

#[cfg(test)]
mod tests;
