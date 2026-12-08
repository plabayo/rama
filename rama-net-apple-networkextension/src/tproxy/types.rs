use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rama_core::extensions::Extension;
use rama_net::{
    address::{
        Host, HostWithPort, SocketAddress,
        ip::{IpScopes, ipnet::IpNet, scope_cidrs},
    },
    client::ConnectorTarget,
};
use rama_udp::DatagramInterfaceZoneConflict;
use rama_utils::{
    macros::generate_set_and_with,
    octets::{kib, mib},
    str::{NonEmptyStr, arcstr::ArcStr},
};

use crate::process::AuditToken;

/// Qualify an endpoint using the selected interface.
pub fn endpoint_on_interface(
    address: SocketAddress,
    interface: Option<NonZeroU32>,
) -> Result<SocketAddress, DatagramInterfaceZoneConflict> {
    let interface = interface.map_or(0, NonZeroU32::get);
    if address.has_interface_conflict(interface)
        || (interface == 0 && address.needs_interface_zone())
    {
        return Err(DatagramInterfaceZoneConflict);
    }
    Ok(address.with_interface_zone(interface))
}

#[inline]
fn zoned_socket_address(
    endpoint: Option<&HostWithPort>,
    scope_id: Option<NonZeroU32>,
) -> Option<SocketAddress> {
    let address = observed_socket_address(endpoint?)?;
    Some(match scope_id {
        Some(scope_id) => address.with_ipv6_scope_id(scope_id.get()),
        None => address,
    })
}

fn observed_socket_address(endpoint: &HostWithPort) -> Option<SocketAddress> {
    match &endpoint.host {
        Host::Address(ip) => Some(SocketAddress::new(*ip, endpoint.port)),
        Host::Name(_) => None,
        _ => Some(SocketAddress::new(
            endpoint.host.try_as_ip().ok()?,
            endpoint.port,
        )),
    }
}

/// Smallest accepted TCP write-pump cap. `0` would make Swift pause
/// after every queued chunk and is almost always a configuration bug.
const MIN_TCP_WRITE_PUMP_MAX_PENDING_BYTES: usize = 1;

/// Largest accepted TCP write-pump cap, per pump. Two TCP pumps can
/// exist per flow, so this caps worst-case write-side buffering at
/// 16 MiB per flow while still leaving room for bursty protocols.
const MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES: usize = mib(8);

/// Core/process-lifetime Swift retained-payload envelope. The packed C11
/// atomic reserves 40 bits for bytes and 23 bits for retained items; keep Rust
/// configuration inside that exact wire representation.
pub const DEFAULT_WRITER_MEMORY_MAX_BYTES: usize = mib(64);
pub const DEFAULT_WRITER_MEMORY_MAX_ITEMS: usize = 65_536;
pub const WRITER_MEMORY_UDP_SERVICE_RESERVE_BYTES: usize = kib(64);
pub const MAX_WRITER_MEMORY_MAX_BYTES: usize = ((1_u64 << 40) - 1) as usize;
pub const MAX_WRITER_MEMORY_MAX_ITEMS: usize = (1_usize << 23) - 1;
const MIN_WRITER_MEMORY_MAX_BYTES: usize =
    MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES + WRITER_MEMORY_UDP_SERVICE_RESERVE_BYTES + kib(64);
const MIN_WRITER_MEMORY_MAX_ITEMS: usize = 256;

/// Default combined TCP+UDP live-flow soft cap that triggers the Swift-side
/// idle flow pressure reaper.
pub const DEFAULT_FLOW_PRESSURE_SOFT_CAP: u32 = 450;
/// Default combined TCP+UDP live-flow hard cap. This is a final admission
/// backstop below the observed kernel nexus exhaustion edge (~600 flows).
pub const DEFAULT_LIVE_FLOW_HARD_CAP: u32 = 500;
/// Default target live-flow count after a pressure reap.
pub const DEFAULT_FLOW_PRESSURE_LOW_WATER: u32 = 350;
/// Default minimum idle age before a TCP or UDP flow is eligible for pressure reaping.
pub const DEFAULT_FLOW_PRESSURE_IDLE_FLOOR_MS: u32 = 120_000;
/// Default hard cap on pre-ready TCP egress `NWConnection.start` calls.
pub const DEFAULT_TCP_START_IN_FLIGHT_HARD_CAP: u32 = 128;
/// Default soft cap used with the TCP start-latency breaker.
pub const DEFAULT_TCP_START_IN_FLIGHT_SOFT_CAP: u32 = 64;
/// Default p95 start-to-ready latency that opens the TCP start breaker.
pub const DEFAULT_TCP_START_LATENCY_BREAKER_P95_MS: u32 = 1_500;
/// Default p95 start-to-ready latency that closes the TCP start breaker.
pub const DEFAULT_TCP_START_LATENCY_BREAKER_CLOSE_P95_MS: u32 = 500;
/// Default connect-timeout clamp under pre-ready TCP start pressure.
pub const DEFAULT_TCP_PRESSURE_CONNECT_TIMEOUT_MS: u32 = 5_000;
/// Default connect-timeout clamp while the TCP start breaker is open.
pub const DEFAULT_TCP_BREAKER_CONNECT_TIMEOUT_MS: u32 = 3_000;

/// Monotonic per-process counter used to generate [`TransparentProxyFlowMeta`]
/// `flow_id` values. Starts at 1; 0 is reserved as "unset / unknown."
///
/// In the (theoretical) event of overflow we wrap and skip 0 so the "unset"
/// reservation still holds — at ~2^64 flows we'd have bigger problems, but
/// the wrap path is defined rather than relying on Rust's overflow semantics.
static FLOW_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_flow_id() -> u64 {
    loop {
        let id = FLOW_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
        // Wrapped through u64::MAX back to 0 — skip the reserved
        // value. At a billion flows/second this branch is reachable
        // after ~292 years of continuous churn; it exists so the
        // wrap is *defined* rather than relying on Rust's overflow
        // semantics, not because it's a realistic operational
        // concern.
    }
}

/// NWParameters service class — maps to `NWParameters.serviceClass`.
///
/// Variants mirror the cases in `NWParameters.ServiceClass` from Apple's Network framework
/// (available on macOS 10.14+, iOS 12+).
///
/// | Variant         | Swift case             | Notes                                  |
/// |-----------------|------------------------|----------------------------------------|
/// | Default         | *(not set)*            | Use the system default (best-effort)   |
/// | Background      | `.background`          | Best effort, low priority              |
/// | InteractiveVideo| `.interactiveVideo`    | Video calls                            |
/// | InteractiveVoice| `.interactiveVoice`    | VoIP calls                             |
/// | ResponsiveData  | `.responsiveData`      | Interactive network traffic            |
/// | Signaling       | `.signaling`           | Control / signalling traffic           |
// All four `Nw*` enums below are `#[repr(u8)]` with **explicit
// discriminants**. The discriminants are the FFI wire format: they
// appear in `RamaNwEgressParameters` (C struct) as the `service_class`
// / `multipath_service_type` / `required_interface_type` /
// `attribution` fields, in the Rust → C mapping at
// `ffi/tproxy.rs::{service_class_to_u8, multipath_to_u8,
// interface_type_to_u8, attribution_to_u8}`, and in the Swift bridge
// at `RamaTransparentProxyProvider.swift::{nwServiceClass,
// nwMultipathServiceType, nwInterfaceType}`.
//
// **Editing checklist** when adding or reordering a variant:
//   1. Bump the new variant's discriminant past the last one — never
//      reuse or shuffle existing values.
//   2. Update `ffi/tproxy.rs::*_to_u8` to match (compile fails today
//      because the matches are exhaustive — a missing arm errors out).
//   3. Update the Swift `Nw*` switch in
//      `RamaTransparentProxyProvider.swift` so it round-trips the new
//      code.
//   4. Update the C header doc comment on `RamaNwEgressParameters`.
//
// The `repr(u8)` + explicit discriminants make (1) compile-checked
// (`enum NwX { A = 0, B = 0 }` errors), and the Rust-side `*_to_u8`
// matches keep (2) compile-checked. Swift / C still need manual care,
// hence the checklist.

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum NwServiceClass {
    /// Do not override; use the system default (`bestEffort`).
    #[default]
    Default = 0,
    Background = 1,
    InteractiveVideo = 2,
    InteractiveVoice = 3,
    ResponsiveData = 4,
    /// Maps to `NWParameters.ServiceClass.signaling` (formerly `responsiveAV`).
    Signaling = 5,
}

/// NWParameters multipath service type — maps to `NWParameters.multipathServiceType`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum NwMultipathServiceType {
    #[default]
    Disabled = 0,
    Handover = 1,
    Interactive = 2,
    Aggregate = 3,
}

/// NWParameters interface type — maps to `NWParameters.requiredInterfaceType`
/// and `NWParameters.prohibitedInterfaceTypes`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum NwInterfaceType {
    Cellular = 0,
    Loopback = 1,
    Other = 2,
    Wifi = 3,
    Wired = 4,
}

/// NWParameters attribution — maps to `NWParameters.attribution`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum NwAttribution {
    #[default]
    Developer = 0,
    User = 1,
}

/// Non-protocol Network.framework settings for Swift-owned TCP egress.
///
/// UDP egress is service-owned Rust I/O; these settings do not configure it.
/// Only parameters meaningful for a `NETransparentProxyProvider` egress connection are included.
#[derive(Clone, Debug)]
pub struct NwEgressParameters {
    /// Maps to `NWParameters.serviceClass`.
    pub service_class: Option<NwServiceClass>,
    /// Maps to `NWParameters.multipathServiceType`.
    pub multipath_service_type: Option<NwMultipathServiceType>,
    /// Maps to `NWParameters.prohibitedInterfaceTypes`.
    pub prohibited_interface_types: Vec<NwInterfaceType>,
    /// Maps to `NWParameters.requiredInterfaceType`.
    pub required_interface_type: Option<NwInterfaceType>,
    /// Maps to `NWParameters.attribution` — attribute outbound traffic to the
    /// originating app rather than the extension process.
    pub attribution: Option<NwAttribution>,
    /// When `true`, Swift calls `NEAppProxyFlow.setMetadata(_:)` on the egress
    /// `NWParameters` before constructing the `NWConnection`, propagating the
    /// intercepted flow's `NEFlowMetaData` (source app identifier / audit
    /// token) onto the egress connection.
    ///
    /// This is good-citizen behavior for stacked-proxy deployments: a
    /// downstream `NEAppProxyProvider` that intercepts our egress sees the
    /// **original** app rather than this extension's process.
    ///
    /// Defaults to `true`. Note that this propagates *identity*, it does not
    /// mark the flow as already-proxied — it cannot prevent infinite loops
    /// between two providers that both claim the same destinations. Disable
    /// it if you need downstream observers to see this extension as the
    /// source.
    pub preserve_original_meta_data: bool,
    /// Permit Network.framework to use an upstream system/PAC proxy.
    /// Defaults to `false`: apply the public direct preference. Swift builds
    /// opting into `PrivateNetworkProxyControl` also apply the private no-proxy
    /// control when available. Otherwise proxy fallback remains possible.
    /// `true` clears both controls; it does not force a proxy.
    ///
    /// The existing establishment event records `allow_proxy`, `proxy_policy`
    /// (`allowed`, `no_proxy_applied`, or `prefer_direct_only`) and the actual
    /// `used_proxy` result when available. The private control is unsupported
    /// by Apple and needs validation on each deployed OS version. Neither
    /// control bypasses other NE providers or VPNs. See [`crate::tproxy`].
    pub allow_proxy: bool,
}

impl Default for NwEgressParameters {
    fn default() -> Self {
        Self {
            service_class: None,
            multipath_service_type: None,
            prohibited_interface_types: Vec::new(),
            required_interface_type: None,
            attribution: None,
            preserve_original_meta_data: true,
            allow_proxy: false,
        }
    }
}

/// Options for the egress `NWConnection` on TCP flows.
///
/// TCP-specific: wraps [`NwEgressParameters`] and adds a connection timeout
/// that maps to `NWProtocolTCP.Options.connectionTimeout`.
#[derive(Clone, Debug)]
pub struct NwTcpConnectOptions {
    /// Shared `NWParameters`-level settings.
    pub parameters: NwEgressParameters,
    /// Maps to `NWProtocolTCP.Options.connectionTimeout`.
    pub connect_timeout: Option<Duration>,
    /// Grace after a promoted flow reaches terminal before Swift
    /// force-cancels its egress `NWConnection`. A successful local FIN alone
    /// does not start this window because the response half may legally remain
    /// quiet. Both intercepted and promoted flows use at least the Swift writer
    /// stall allowance (currently six minutes); shorter values cannot truncate
    /// a pending writer tail. Longer values extend the terminal fallback, not
    /// the independent writer watchdog.
    pub linger_close_timeout: Option<Duration>,
    /// Grace window for abnormal egress-read termination: a read error,
    /// a vanished Swift session, or Rust dropping its egress consumer.
    /// It bounds how long the `NWConnection` may remain registered when
    /// the normal close path cannot run. A clean server→client EOF does
    /// not arm this short fallback because the client→server half may
    /// legally remain quiet and resume later. `None` falls back to the
    /// Swift-side default (currently 2 seconds).
    pub egress_eof_grace: Option<Duration>,
    /// Enable TCP keepalive on the egress `NWConnection`. **Defaults to
    /// `true`** ([`Self::default`]): the transport-layer self-heal for a
    /// silently-dead egress — after sleep / VPN reset / NAT rebind a
    /// connection can sit `.ready` over a black-holed path (NW fires
    /// neither `.waiting` nor `.failed`, viability stays `true`) and wedge
    /// until the 60 s watchdog; keepalive probes fail it (`.failed`) and the
    /// existing reaper handles it. Set `false` to opt out.
    pub tcp_keepalive_enabled: bool,
    /// Idle before the first probe (`keepaliveIdle`); `None` ⇒ Swift default.
    pub tcp_keepalive_idle: Option<Duration>,
    /// Interval between probes (`keepaliveInterval`); `None` ⇒ Swift default.
    pub tcp_keepalive_interval: Option<Duration>,
    /// Probe count before declaring the connection dead (`keepaliveCount`);
    /// `None` ⇒ Swift default. Time-to-detect ≈ `idle + interval * count`.
    pub tcp_keepalive_count: Option<u32>,
    /// Maps to `NWProtocolTCP.Options.noDelay` (TCP_NODELAY). **Defaults to
    /// `true`** ([`Self::default`]): on a claimed flow the app never gets a
    /// real TCP socket — its own TCP_NODELAY is a no-op and the egress
    /// connection is the only place Nagle exists — so this field is the
    /// sole Nagle decision in the path. The costs are asymmetric: Nagle on
    /// stalls latency-sensitive writers by a delayed-ACK interval per burst,
    /// while noDelay merely costs a few small packets for apps that wanted
    /// coalescing. Every TCP-terminating relay defaults to noDelay for this
    /// reason. Set `false` to opt back into Nagle.
    pub tcp_no_delay: bool,
    /// Maps to `NWProtocolTCP.Options.noPush` (TCP_NOPUSH, the BSD
    /// TCP_CORK analog); `None` ⇒ Network.framework default.
    pub tcp_no_push: Option<bool>,
    /// Maps to `NWProtocolTCP.Options.noOptions`. Disables TCP option
    /// negotiation (window scaling, SACK, timestamps) — a last-resort
    /// middlebox workaround, not a tuning knob. `None` ⇒
    /// Network.framework default.
    pub tcp_no_options: Option<bool>,
    /// Maps to `NWProtocolTCP.Options.retransmitFinDrop` — drop the
    /// connection when a retransmitted FIN goes unanswered instead of
    /// waiting out the full retransmission schedule; `None` ⇒
    /// Network.framework default.
    pub tcp_retransmit_fin_drop: Option<bool>,
    /// Maps to `NWProtocolTCP.Options.disableAckStretching` (suppress
    /// Darwin's delayed-ACK stretching, the quick-ack analog); `None` ⇒
    /// Network.framework default.
    pub tcp_disable_ack_stretching: Option<bool>,
    /// Maps to `NWProtocolTCP.Options.enableFastOpen` (TFO). Only sound
    /// when replaying the first write is safe — a transparent relay
    /// usually cannot guarantee that for foreign traffic. `None` ⇒
    /// Network.framework default.
    pub tcp_enable_fast_open: Option<bool>,
    /// Maps to `NWProtocolTCP.Options.disableECN`; `None` ⇒
    /// Network.framework default.
    pub tcp_disable_ecn: Option<bool>,
    /// Maps to `NWProtocolTCP.Options.maximumSegmentSize` (bytes);
    /// `None` ⇒ path default.
    pub tcp_maximum_segment_size: Option<u32>,
    /// Maps to `NWProtocolTCP.Options.connectionDropTime` — cap on how
    /// long unacknowledged retransmissions may go on before the
    /// connection is dropped (Darwin's TCP_USER_TIMEOUT analog); `None`
    /// ⇒ Network.framework default.
    pub tcp_connection_drop_time: Option<Duration>,
    /// Maps to `NWProtocolTCP.Options.persistTimeout` — cap on how long
    /// the connection stays in zero-window persist before being
    /// dropped; `None` ⇒ Network.framework default.
    pub tcp_persist_timeout: Option<Duration>,
}

impl Default for NwTcpConnectOptions {
    fn default() -> Self {
        Self {
            parameters: NwEgressParameters::default(),
            connect_timeout: None,
            linger_close_timeout: None,
            egress_eof_grace: None,
            // Keepalive on by default; timings `None` ⇒ Swift defaults.
            tcp_keepalive_enabled: true,
            tcp_keepalive_idle: None,
            tcp_keepalive_interval: None,
            tcp_keepalive_count: None,
            // The relay is the only Nagle decision-maker in the path; see
            // the field doc. Remaining tuning unset ⇒ framework defaults.
            tcp_no_delay: true,
            tcp_no_push: None,
            tcp_no_options: None,
            tcp_retransmit_fin_drop: None,
            tcp_disable_ack_stretching: None,
            tcp_enable_fast_open: None,
            tcp_disable_ecn: None,
            tcp_maximum_segment_size: None,
            tcp_connection_drop_time: None,
            tcp_persist_timeout: None,
        }
    }
}

/// Process settings handed once to `rama_transparent_proxy_initialize`,
/// decoded from the FFI struct into owned values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransparentProxyInitConfig {
    /// Writable storage directory for Rust-managed state, if provided.
    pub storage_dir: Option<PathBuf>,
    /// Shared app-group directory, if configured.
    pub app_group_dir: Option<PathBuf>,
    /// Bundle identifier of the process hosting the engine, if known.
    pub bundle_identifier: Option<Box<str>>,
}

/// Protocol filter used by transparent-proxy network rules.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransparentProxyRuleProtocol {
    /// Match both TCP and UDP.
    Any = 0,
    /// Match TCP only.
    Tcp = 1,
    /// Match UDP only.
    Udp = 2,
}

impl TransparentProxyRuleProtocol {
    #[inline(always)]
    pub fn as_u32(self) -> u32 {
        self as u32
    }
}

impl From<u32> for TransparentProxyRuleProtocol {
    fn from(value: u32) -> Self {
        match value {
            0 => Self::Any,
            1 => Self::Tcp,
            2 => Self::Udp,
            _ => {
                tracing::debug!(
                    "invalid raw u32 value transmuted as TransparentProxyRuleProtocol: {value} (defaulting it to Any)"
                );
                Self::Any
            }
        }
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransparentProxyFlowProtocol {
    Tcp = 1,
    Udp = 2,
}

impl TransparentProxyFlowProtocol {
    #[inline(always)]
    pub fn as_u32(self) -> u32 {
        self as u32
    }
}

impl std::fmt::Display for TransparentProxyFlowProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

impl TransparentProxyFlowProtocol {
    /// Strict conversion: returns the unrecognised value as `Err`,
    /// letting the caller decide how to handle it (e.g. passthrough,
    /// blocked, surface to telemetry).
    pub fn from_raw_strict(value: u32) -> Result<Self, u32> {
        match value {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            _ => Err(value),
        }
    }
}

/// Flow policy action returned by transparent-proxy policy logic.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransparentProxyFlowAction {
    /// Intercept the flow and route it through the Rust transparent-proxy engine.
    Intercept = 1,
    /// Leave the flow alone and let the system handle it normally.
    Passthrough = 2,
    /// Explicitly reject the flow.
    Blocked = 3,
}

impl TransparentProxyFlowAction {
    #[inline(always)]
    pub fn as_u32(self) -> u32 {
        self as u32
    }
}

impl std::fmt::Display for TransparentProxyFlowAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Intercept => "intercept",
            Self::Passthrough => "passthrough",
            Self::Blocked => "blocked",
        })
    }
}

impl TransparentProxyFlowAction {
    /// Strict conversion mirroring [`TransparentProxyFlowProtocol::from_raw_strict`].
    pub fn from_raw_strict(value: u32) -> Result<Self, u32> {
        match value {
            1 => Ok(Self::Intercept),
            2 => Ok(Self::Passthrough),
            3 => Ok(Self::Blocked),
            _ => Err(value),
        }
    }
}

impl From<u32> for TransparentProxyFlowAction {
    /// Defensive lenient conversion: unknown action codes log a
    /// `debug` and default to `Passthrough` (fail-open). Prefer
    /// [`Self::from_raw_strict`] in new code so the unknown case is a
    /// real error the caller can route.
    fn from(value: u32) -> Self {
        Self::from_raw_strict(value).unwrap_or_else(|invalid| {
            tracing::debug!(
                invalid_raw_action = invalid,
                "invalid raw u32 value transmuted as TransparentProxyFlowAction; defaulting to Passthrough"
            );
            Self::Passthrough
        })
    }
}

impl From<bool> for TransparentProxyFlowAction {
    fn from(value: bool) -> Self {
        if value {
            Self::Intercept
        } else {
            Self::Passthrough
        }
    }
}

/// One network interception rule for transparent proxy settings.
///
/// `exclude = true` rules map to Apple's `excludedNetworkRules`
/// (bypassed by the kernel, never reach the provider). They take
/// precedence over included rules at the framework level.
///
/// Port 53 is not allowed in TP NE Rules, regardless if included or not.
/// For more info and all limitations please read the docs:
///
/// - <https://developer.apple.com/documentation/networkextension/netransparentproxynetworksettings/excludednetworkrules>
/// - <https://developer.apple.com/documentation/networkextension/netransparentproxynetworksettings/includednetworkrules>
#[derive(Clone, Debug)]
pub struct TransparentProxyNetworkRule {
    remote_network: Option<Host>,
    remote_prefix: Option<u8>,
    remote_port: Option<u16>,
    local_network: Option<Host>,
    local_prefix: Option<u8>,
    protocol: TransparentProxyRuleProtocol,
    exclude: bool,
}

impl TransparentProxyNetworkRule {
    /// Create an "all traffic" rule (included by default).
    #[must_use]
    pub fn any() -> Self {
        Self {
            remote_network: None,
            remote_prefix: None,
            remote_port: None,
            local_network: None,
            local_prefix: None,
            protocol: TransparentProxyRuleProtocol::Any,
            exclude: false,
        }
    }

    /// Optional remote network as domain or IP address.
    #[must_use]
    pub fn remote_network(&self) -> Option<&Host> {
        self.remote_network.as_ref()
    }

    /// Prefix length for `remote_network`, if set.
    #[must_use]
    pub const fn remote_prefix(&self) -> Option<u8> {
        self.remote_prefix
    }

    /// Remote port to match, if set.
    #[must_use]
    pub const fn remote_port(&self) -> Option<u16> {
        self.remote_port
    }

    /// Optional local network as domain or IP address.
    #[must_use]
    pub fn local_network(&self) -> Option<&Host> {
        self.local_network.as_ref()
    }

    /// Prefix length for `local_network`, if set.
    #[must_use]
    pub const fn local_prefix(&self) -> Option<u8> {
        self.local_prefix
    }

    /// Rule protocol filter.
    #[must_use]
    pub const fn protocol(&self) -> TransparentProxyRuleProtocol {
        self.protocol
    }

    /// `true` if matching flows are bypassed by the kernel.
    #[must_use]
    pub const fn exclude(&self) -> bool {
        self.exclude
    }

    generate_set_and_with! {
        /// Set remote network.
        pub fn remote_network(mut self, network: impl Into<Host>) -> Self {
            self.remote_network = Some(network.into());
            self
        }
    }

    generate_set_and_with! {
        /// Set local network.
        pub fn local_network(mut self, network: impl Into<Host>) -> Self {
            self.local_network = Some(network.into());
            self
        }
    }

    generate_set_and_with! {
        /// Set remote network prefix.
        pub fn remote_network_prefix(mut self, prefix: u8) -> Self {
            self.remote_prefix = Some(prefix);
            self
        }
    }

    generate_set_and_with! {
        /// Set remote port.
        pub fn remote_port(mut self, port: u16) -> Self {
            self.remote_port = Some(port);
            self
        }
    }

    generate_set_and_with! {
        /// Set local network prefix.
        pub fn local_network_prefix(mut self, prefix: u8) -> Self {
            self.local_prefix = Some(prefix);
            self
        }
    }

    generate_set_and_with! {
        /// Set protocol filter.
        pub fn protocol(mut self, protocol: TransparentProxyRuleProtocol) -> Self {
            self.protocol = protocol;
            self
        }
    }

    generate_set_and_with! {
        /// Set the exclusion flag.
        pub fn exclude(mut self, exclude: bool) -> Self {
            self.exclude = exclude;
            self
        }
    }

    /// Shorthand for `.with_exclude(true)`.
    #[must_use]
    pub fn excluded(mut self) -> Self {
        self.exclude = true;
        self
    }

    /// Set the remote network from a CIDR (IPv4 or IPv6), filling both the
    /// network address and prefix length from a single [`IpNet`]. Host bits are
    /// dropped — the rule matches the whole network.
    #[must_use]
    pub fn remote_net(mut self, net: impl Into<IpNet>) -> Self {
        let net = net.into();
        self.remote_network = Some(Host::from(net.network()));
        self.remote_prefix = Some(net.prefix_len());
        self
    }

    /// Build an "all traffic" rule restricted to the given remote CIDR.
    #[must_use]
    pub fn for_remote_net(net: impl Into<IpNet>) -> Self {
        Self::any().remote_net(net)
    }

    /// One excluded rule per CIDR in the given [`IpScopes`] mask.
    ///
    /// Excluded rules are bypassed by the kernel and never reach the provider,
    /// so the matching ranges take the default network path with zero per-flow
    /// cost. Prefer this tier for static, destination-shaped exclusions;
    /// per-flow / per-app decisions decline in the handler instead (a
    /// documented direct hand-off for transparent providers — see the
    /// crate-level `tproxy` docs). Note these rules match the flow's REMOTE
    /// endpoint only: traffic *from* a tunnel-local source (e.g. a SASE client
    /// re-originating on its utun) to a public destination is not excludable
    /// here.
    #[must_use]
    pub fn excluded_for_ip_scopes(scopes: IpScopes) -> Vec<Self> {
        scope_cidrs(scopes)
            .into_iter()
            .map(|net| Self::for_remote_net(net).excluded())
            .collect()
    }
}

/// How the provider treats a flow it declines to intercept for its OWN reasons
/// — decision-concurrency saturation, the pre-ready TCP start hard cap /
/// latency breaker tripping, or a missing / invalid session — as distinct from
/// a [`crate::tproxy::FlowAction::Blocked`] your handler returns. The chosen
/// action is always logged at the decision site.
///
/// TCP and UDP each have their own setting with an opposite default, because
/// the two protocols carry opposite hazards:
///
/// - TCP ([`TransparentProxyConfig::flow_refusal_action`]) defaults to
///   [`Passthrough`](Self::Passthrough) (fail open).
/// - UDP ([`TransparentProxyConfig::udp_flow_refusal_action`]) defaults to
///   [`Block`](Self::Block), because declining a UDP flow can panic the kernel.
///
/// For TCP these refusals are capacity decisions, not policy: at
/// decision-concurrency saturation the handler verdict is not yet known; at
/// later admission sites the handler has already chosen interception. In both
/// cases the direct route still exists. Declining hands the flow to that route
/// per the transparent-provider contract (see the crate-level `tproxy` docs) —
/// the same path every policy-passthrough flow already takes. Blocking instead
/// turns a transient overload into hard connect errors for every app on the
/// machine, and a client retry storm (the usual reaction to those errors) then
/// feeds the very overload that caused them. Set TCP to [`Block`](Self::Block)
/// only where an uninspected flow is worse than no flow AND you accept a
/// machine-wide outage under load as the cost.
///
/// What either action does to the app's UDP socket is described in
/// [UDP flows: what refusing or closing does to the app](crate::tproxy#udp-flows-what-refusing-or-closing-does-to-the-app).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowRefusalAction {
    /// Refuse the flow (fail closed): the provider claims the flow and closes
    /// it with an error. For UDP see
    /// [what refusing does to the app](crate::tproxy#udp-flows-what-refusing-or-closing-does-to-the-app).
    Block,
    /// Hand the flow to the kernel untouched (fail open). For UDP this declines
    /// the flow, which can panic the kernel; see
    /// [what refusing does to the app](crate::tproxy#udp-flows-what-refusing-or-closing-does-to-the-app).
    Passthrough,
}

impl std::fmt::Display for FlowRefusalAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Block => "block",
            Self::Passthrough => "passthrough",
        })
    }
}

/// Engine-level transparent proxy configuration.
///
/// This configuration is long-lived and shared by all flows handled by one
/// [`crate::tproxy::TransparentProxyEngine`].
#[derive(Clone, Debug)]
pub struct TransparentProxyConfig {
    tunnel_remote_address: ArcStr,
    rules: Vec<TransparentProxyNetworkRule>,
    /// Per-flow TCP write-pump queue cap in bytes. The Swift pump enqueues
    /// bytes up to this limit; once exceeded it signals `.paused` to the Rust
    /// bridge so the ingress side stops writing until the queue drains below
    /// the cap. Rust also limits every borrowed Swift sink callback to no more
    /// than this value (and normally to the engine's smaller 16 KiB bridge
    /// chunk default), so one large service write cannot bypass the bound.
    /// Defaults to 256 KiB (262,144 bytes). Queued and serialized in-flight
    /// callbacks share this budget; the in-flight chunk remains charged until
    /// Network.framework releases it.
    ///
    /// Lowering this value reduces peak per-flow memory at the cost of
    /// slightly more frequent pause/resume cycles; raising it helps absorb
    /// bursty producers (e.g. h2 window-sized bursts) without pausing.
    ///
    /// The Swift pump treats the effective getter as authoritative — there is
    /// no "0 means unset" path. It stays at least 64 KiB below the aggregate
    /// payload cap so one TCP waiter cannot black-hole UDP/QUIC/H3 replies.
    tcp_write_pump_max_pending_bytes: usize,
    /// Maximum TCP payload view/read size; independent of the total writer budget.
    tcp_payload_view_max_bytes: usize,
    /// Exact core/process-lifetime envelope shared by every Swift TCP/UDP
    /// writer and retained TCP replay/cutover buffer. Engine replacement
    /// reconfigures the same object, so retiring generations cannot stack caps.
    writer_memory_max_bytes: usize,
    writer_memory_max_items: usize,
    /// Combined TCP+UDP live-flow soft cap that triggers Swift's idle flow
    /// pressure reaper. `0` disables this established-flow pressure reaper.
    /// When both flow caps are enabled, the Apple provider bounds the effective
    /// soft cap by the live-flow hard cap at its logged FFI boundary.
    flow_pressure_soft_cap: u32,
    /// Requested combined live-flow count after a pressure reap. The Apple
    /// provider normalizes this below `soft_cap` at its logged FFI boundary.
    flow_pressure_low_water: u32,
    /// Minimum idle age before a TCP or UDP flow is eligible for pressure reaping.
    flow_pressure_idle_floor_ms: u32,
    /// Combined TCP+UDP live-flow admission ceiling. `0` disables the ceiling.
    live_flow_hard_cap: u32,
    /// Hard cap on pre-ready TCP egress `NWConnection.start` calls. `0`
    /// disables hard start admission refusal.
    tcp_start_in_flight_hard_cap: u32,
    /// Soft cap used with the latency breaker. `0` disables latency-breaker
    /// admission refusal.
    tcp_start_in_flight_soft_cap: u32,
    /// p95 start-to-ready latency threshold that opens the breaker.
    tcp_start_latency_breaker_p95_ms: u32,
    /// p95 start-to-ready latency threshold that closes the breaker.
    tcp_start_latency_breaker_close_p95_ms: u32,
    /// Connect-timeout clamp once pre-ready start pressure reaches the soft cap.
    tcp_pressure_connect_timeout_ms: u32,
    /// Connect-timeout clamp while the start-latency breaker is open.
    tcp_breaker_connect_timeout_ms: u32,
    /// How to treat a TCP flow the provider declines to intercept for its own
    /// reasons (decision-concurrency saturation, start hard cap / latency
    /// breaker, or a missing session).
    /// Default [`FlowRefusalAction::Passthrough`].
    flow_refusal_action: FlowRefusalAction,
    /// How to treat a UDP flow the provider declines for its own reasons.
    /// Default [`FlowRefusalAction::Block`].
    udp_flow_refusal_action: FlowRefusalAction,
}

impl TransparentProxyConfig {
    /// Create an empty configuration.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tunnel_remote_address: ArcStr::from("127.0.0.1"),
            rules: vec![TransparentProxyNetworkRule::any()],
            // Matches `RamaTransparentProxyProvider.writePumpMaxPendingBytes`
            // on the Swift side — kept in lockstep so the Swift fallback
            // isn't dead code and the documented per-flow cap is what's
            // actually applied at runtime.
            tcp_write_pump_max_pending_bytes: kib(256),
            tcp_payload_view_max_bytes: kib(64),
            writer_memory_max_bytes: DEFAULT_WRITER_MEMORY_MAX_BYTES,
            writer_memory_max_items: DEFAULT_WRITER_MEMORY_MAX_ITEMS,
            flow_pressure_soft_cap: DEFAULT_FLOW_PRESSURE_SOFT_CAP,
            flow_pressure_low_water: DEFAULT_FLOW_PRESSURE_LOW_WATER,
            flow_pressure_idle_floor_ms: DEFAULT_FLOW_PRESSURE_IDLE_FLOOR_MS,
            live_flow_hard_cap: DEFAULT_LIVE_FLOW_HARD_CAP,
            tcp_start_in_flight_hard_cap: DEFAULT_TCP_START_IN_FLIGHT_HARD_CAP,
            tcp_start_in_flight_soft_cap: DEFAULT_TCP_START_IN_FLIGHT_SOFT_CAP,
            tcp_start_latency_breaker_p95_ms: DEFAULT_TCP_START_LATENCY_BREAKER_P95_MS,
            tcp_start_latency_breaker_close_p95_ms: DEFAULT_TCP_START_LATENCY_BREAKER_CLOSE_P95_MS,
            tcp_pressure_connect_timeout_ms: DEFAULT_TCP_PRESSURE_CONNECT_TIMEOUT_MS,
            tcp_breaker_connect_timeout_ms: DEFAULT_TCP_BREAKER_CONNECT_TIMEOUT_MS,
            flow_refusal_action: FlowRefusalAction::Passthrough,
            udp_flow_refusal_action: FlowRefusalAction::Block,
        }
    }

    /// Placeholder tunnel remote address for `NETransparentProxyNetworkSettings`.
    ///
    /// Apple requires this field when constructing tunnel settings, even for
    /// transparent proxy providers where this is not used as a real upstream.
    #[must_use]
    pub fn tunnel_remote_address(&self) -> &str {
        &self.tunnel_remote_address
    }

    /// Network interception rules for `NETransparentProxyNetworkSettings`.
    #[must_use]
    pub fn rules(&self) -> &[TransparentProxyNetworkRule] {
        &self.rules
    }

    /// Per-flow TCP write-pump back-pressure cap in bytes.
    ///
    /// Authoritative on Swift: the value returned here is the value the
    /// pump uses. The default is 256 KiB. See the field doc on
    /// [`TransparentProxyConfig`] for the full contract.
    #[must_use]
    pub fn tcp_write_pump_max_pending_bytes(&self) -> usize {
        self.tcp_write_pump_max_pending_bytes.min(
            self.writer_memory_max_bytes
                .saturating_sub(WRITER_MEMORY_UDP_SERVICE_RESERVE_BYTES)
                .max(MIN_TCP_WRITE_PUMP_MAX_PENDING_BYTES),
        )
    }

    /// Maximum TCP payload view/read size, defaulting to 64 KiB.
    ///
    /// This is a chunk limit, not a TCP window or an allocation reservation.
    /// The effective value cannot exceed the writer cap or the headroom beside
    /// one writer retry and the minimum UDP reserve. Getters apply the bounds
    /// independently of builder order. Larger source allocations remain charged
    /// in full until their last view is released.
    #[must_use]
    pub fn tcp_payload_view_max_bytes(&self) -> usize {
        self.tcp_payload_view_max_bytes
            .min(self.tcp_write_pump_max_pending_bytes())
            .min(
                self.writer_memory_max_bytes
                    .saturating_sub(self.tcp_write_pump_max_pending_bytes())
                    .saturating_sub(WRITER_MEMORY_UDP_SERVICE_RESERVE_BYTES)
                    .max(1),
            )
    }

    /// Core/process-lifetime Swift retained-payload budget.
    #[must_use]
    pub fn writer_memory_max_bytes(&self) -> usize {
        self.writer_memory_max_bytes
    }

    /// Core/process-lifetime Swift retained-item budget.
    #[must_use]
    pub fn writer_memory_max_items(&self) -> usize {
        self.writer_memory_max_items
    }

    /// Combined TCP+UDP live-flow soft cap that triggers Swift's idle flow
    /// pressure reaper. `0` disables this established-flow pressure reaper.
    /// When both flow caps are enabled, Swift uses the smaller of this value
    /// and [`Self::live_flow_hard_cap`].
    #[must_use]
    pub fn flow_pressure_soft_cap(&self) -> u32 {
        self.flow_pressure_soft_cap
    }

    /// Combined TCP+UDP live-flow admission ceiling. `0` disables it.
    #[must_use]
    pub fn live_flow_hard_cap(&self) -> u32 {
        self.live_flow_hard_cap
    }

    /// Requested target combined live-flow count after a pressure reap.
    ///
    /// The Apple provider validates this against the soft cap when the config
    /// crosses the FFI boundary, where an invalid value can also be logged.
    #[must_use]
    pub fn flow_pressure_low_water(&self) -> u32 {
        self.flow_pressure_low_water
    }

    /// Minimum idle age before a TCP or UDP flow is eligible for pressure reaping.
    #[must_use]
    pub fn flow_pressure_idle_floor_ms(&self) -> u32 {
        self.flow_pressure_idle_floor_ms
    }

    /// Hard cap on pre-ready TCP egress `NWConnection.start` calls. `0`
    /// disables hard start admission refusal.
    #[must_use]
    pub fn tcp_start_in_flight_hard_cap(&self) -> u32 {
        self.tcp_start_in_flight_hard_cap
    }

    /// Soft cap used with the latency breaker. `0` disables latency-breaker
    /// admission refusal.
    #[must_use]
    pub fn tcp_start_in_flight_soft_cap(&self) -> u32 {
        self.tcp_start_in_flight_soft_cap
    }

    /// p95 start-to-ready latency threshold that opens the breaker.
    #[must_use]
    pub fn tcp_start_latency_breaker_p95_ms(&self) -> u32 {
        self.tcp_start_latency_breaker_p95_ms
    }

    /// p95 start-to-ready latency threshold that closes the breaker.
    #[must_use]
    pub fn tcp_start_latency_breaker_close_p95_ms(&self) -> u32 {
        self.tcp_start_latency_breaker_close_p95_ms
    }

    /// Connect-timeout clamp once pre-ready start pressure reaches the soft cap.
    #[must_use]
    pub fn tcp_pressure_connect_timeout_ms(&self) -> u32 {
        self.tcp_pressure_connect_timeout_ms
    }

    /// Connect-timeout clamp while the start-latency breaker is open.
    #[must_use]
    pub fn tcp_breaker_connect_timeout_ms(&self) -> u32 {
        self.tcp_breaker_connect_timeout_ms
    }

    /// How the provider treats a TCP flow it declines for its own reasons; see
    /// [`FlowRefusalAction`].
    #[must_use]
    pub fn flow_refusal_action(&self) -> FlowRefusalAction {
        self.flow_refusal_action
    }

    generate_set_and_with! {
        /// Set how the provider treats a TCP flow it declines to intercept for
        /// its own reasons — decision-concurrency saturation, start hard cap /
        /// latency breaker, or a missing session. Default
        /// [`FlowRefusalAction::Passthrough`] (fail open); see the type docs
        /// before choosing [`FlowRefusalAction::Block`]. UDP flows use
        /// [`Self::udp_flow_refusal_action`] instead.
        pub fn flow_refusal_action(mut self, action: FlowRefusalAction) -> Self {
            self.flow_refusal_action = action;
            self
        }
    }

    /// How the provider treats a UDP flow it declines for its own reasons.
    /// Default [`FlowRefusalAction::Block`], independent of
    /// [`Self::flow_refusal_action`].
    #[must_use]
    pub fn udp_flow_refusal_action(&self) -> FlowRefusalAction {
        self.udp_flow_refusal_action
    }

    generate_set_and_with! {
        /// Set how the provider treats a UDP flow it declines for its own
        /// reasons. Default [`FlowRefusalAction::Block`], independent of
        /// [`Self::flow_refusal_action`].
        ///
        /// Besides the refusals listed on [`FlowRefusalAction`], this
        /// also decides the engine being stopped, a decision deadline or
        /// handler panic resolved to passthrough, and an unreadable flow
        /// description. A passthrough returned by your handler follows
        /// [`TransparentProxyEngineBuilder::with_udp_passthrough`](crate::tproxy::TransparentProxyEngineBuilder::with_udp_passthrough)
        /// instead.
        ///
        /// [`FlowRefusalAction::Passthrough`] declines the flow: the kernel
        /// replays its buffered datagrams, which can panic the kernel on some
        /// hardware and macOS versions. [`FlowRefusalAction::Block`] claims the flow and
        /// closes it with an error, which ends the app's socket; see
        /// [UDP flows: what refusing or closing does to the app](crate::tproxy#udp-flows-what-refusing-or-closing-does-to-the-app).
        pub fn udp_flow_refusal_action(mut self, action: FlowRefusalAction) -> Self {
            self.udp_flow_refusal_action = action;
            self
        }
    }

    generate_set_and_with! {
        /// Set tunnel remote address placeholder.
        pub fn tunnel_remote_address(mut self, tunnel_remote_address: ArcStr) -> Self {
            self.tunnel_remote_address = tunnel_remote_address;
            self
        }
    }

    generate_set_and_with! {
        /// Set interception rules.
        pub fn rules(mut self, rules: Vec<TransparentProxyNetworkRule>) -> Self {
            self.rules = rules;
            self
        }
    }

    generate_set_and_with! {
        /// Append excluded rules for every CIDR in `scopes`, so those ranges are
        /// never diverted to the provider (true passthrough). See
        /// [`TransparentProxyNetworkRule::excluded_for_ip_scopes`].
        #[must_use]
        pub fn exclude_ip_scopes(mut self, scopes: IpScopes) -> Self {
            self.rules
                .extend(TransparentProxyNetworkRule::excluded_for_ip_scopes(scopes));
            self
        }
    }

    generate_set_and_with! {
        /// Set the per-flow TCP write-pump back-pressure cap.
        ///
        /// Values below the minimum (`1`) or above the maximum (`8 MiB`) are
        /// clamped. The fluent
        /// builder stays infallible, but degenerate values never cross the
        /// FFI boundary into Swift.
        pub fn tcp_write_pump_max_pending_bytes(mut self, bytes: usize) -> Self {
            self.tcp_write_pump_max_pending_bytes = bytes.clamp(
                MIN_TCP_WRITE_PUMP_MAX_PENDING_BYTES,
                MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES,
            );
            self
        }
    }

    generate_set_and_with! {
        /// Set the maximum TCP payload view/read size. Zero is clamped to one.
        /// See [`Self::tcp_payload_view_max_bytes`] for effective safety bounds.
        /// This does not increase the aggregate payload budget or writer cap.
        pub fn tcp_payload_view_max_bytes(mut self, bytes: usize) -> Self {
            self.tcp_payload_view_max_bytes = bytes.max(1);
            self
        }
    }

    generate_set_and_with! {
        /// Set the core/process-lifetime payload cap shared by Swift transport
        /// pumps and direct-forwarder buffers.
        /// Values are clamped to `[8 MiB + 128 KiB, 2^40 - 1]`. The minimum
        /// holds one maximum-sized TCP writer retry, one 64 KiB TCP read view,
        /// and one maximum UDP datagram simultaneously. Apple client reads
        /// with larger backing allocations can still exhaust a small budget.
        pub fn writer_memory_max_bytes(mut self, bytes: usize) -> Self {
            self.writer_memory_max_bytes = bytes.clamp(
                MIN_WRITER_MEMORY_MAX_BYTES,
                MAX_WRITER_MEMORY_MAX_BYTES,
            );
            self
        }
    }

    generate_set_and_with! {
        /// Set the core/process-lifetime retained-item cap shared by Swift
        /// transport pumps and direct-forwarder buffers.
        pub fn writer_memory_max_items(mut self, items: usize) -> Self {
            self.writer_memory_max_items = items.clamp(
                MIN_WRITER_MEMORY_MAX_ITEMS,
                MAX_WRITER_MEMORY_MAX_ITEMS,
            );
            self
        }
    }

    generate_set_and_with! {
        /// Set the combined TCP+UDP live-flow soft cap that triggers Swift's
        /// idle flow pressure reaper. `0` disables this established-flow reaper.
        /// If the live-flow hard cap is also enabled, Swift bounds the effective
        /// soft cap by that admission ceiling.
        ///
        /// The reaper evicts idle TCP flows first, then idle UDP flows, each
        /// longest idle first. With this and the hard cap both disabled and no
        /// UDP idle timeout, a quiet UDP flow lives until the app closes it.
        pub fn flow_pressure_soft_cap(mut self, value: u32) -> Self {
            self.flow_pressure_soft_cap = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the requested combined live-flow count after a pressure reap.
        pub fn flow_pressure_low_water(mut self, value: u32) -> Self {
            self.flow_pressure_low_water = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the combined TCP+UDP live-flow admission ceiling. `0` disables
        /// it. Values near the undocumented kernel edge require on-device
        /// calibration; the default keeps a conservative margin.
        pub fn live_flow_hard_cap(mut self, value: u32) -> Self {
            self.live_flow_hard_cap = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the minimum idle age before a TCP or UDP flow is eligible for
        /// pressure reaping, in milliseconds.
        pub fn flow_pressure_idle_floor_ms(mut self, value: u32) -> Self {
            self.flow_pressure_idle_floor_ms = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the hard cap on pre-ready TCP egress `NWConnection.start` calls.
        /// `0` disables hard start admission refusal.
        pub fn tcp_start_in_flight_hard_cap(mut self, value: u32) -> Self {
            self.tcp_start_in_flight_hard_cap = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the soft cap used with the TCP start-latency breaker. `0`
        /// disables latency-breaker admission refusal.
        pub fn tcp_start_in_flight_soft_cap(mut self, value: u32) -> Self {
            self.tcp_start_in_flight_soft_cap = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the p95 start-to-ready latency threshold that opens the breaker.
        pub fn tcp_start_latency_breaker_p95_ms(mut self, value: u32) -> Self {
            self.tcp_start_latency_breaker_p95_ms = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the p95 start-to-ready latency threshold that closes the breaker.
        pub fn tcp_start_latency_breaker_close_p95_ms(mut self, value: u32) -> Self {
            self.tcp_start_latency_breaker_close_p95_ms = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the connect-timeout clamp used once pre-ready start pressure
        /// reaches the soft cap.
        pub fn tcp_pressure_connect_timeout_ms(mut self, value: u32) -> Self {
            self.tcp_pressure_connect_timeout_ms = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the connect-timeout clamp while the start-latency breaker is open.
        pub fn tcp_breaker_connect_timeout_ms(mut self, value: u32) -> Self {
            self.tcp_breaker_connect_timeout_ms = value;
            self
        }
    }
}

impl Default for TransparentProxyConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-flow transparent proxy metadata.
///
/// This metadata is specific to one intercepted flow and is injected into the
/// flow input extensions for user services.
///
/// `flow_id` and `opened_at` are populated automatically by [`Self::new`] using
/// a monotonic per-process counter and the current instant. `intercept_decision`
/// is set by the engine after the flow handler returns its decision; user code
/// observing the meta as a service input may see `None` until the engine has
/// recorded the decision.
#[derive(Clone, Debug, Extension)]
pub struct TransparentProxyFlowMeta {
    /// Transport protocol for this flow.
    pub protocol: TransparentProxyFlowProtocol,
    /// Monotonic per-process flow id. Useful for correlating engine-emitted
    /// trace events (open / decision / close) for the same flow.
    pub flow_id: u64,
    /// When the meta was constructed; used as the opened-at timestamp for
    /// computing flow age in close events.
    pub opened_at: Instant,
    /// Decision recorded by the engine after the flow handler returned.
    /// `None` until the handler has been invoked.
    pub intercept_decision: Option<TransparentProxyFlowAction>,
    /// Remote endpoint for this flow, if known.
    pub remote_endpoint: Option<HostWithPort>,
    /// Local endpoint for this flow, if known.
    pub local_endpoint: Option<HostWithPort>,
    /// IPv6 zone the system reported with the remote endpoint, if any.
    pub remote_scope_id: Option<NonZeroU32>,
    /// IPv6 zone the system reported with the local endpoint, if any.
    pub local_scope_id: Option<NonZeroU32>,
    /// Signing identifier of the source app, if available.
    pub source_app_signing_identifier: Option<NonEmptyStr>,
    /// Bundle identifier of the source app, if available.
    pub source_app_bundle_identifier: Option<NonEmptyStr>,
    /// Raw audit token of the source app, if available.
    pub source_app_audit_token: Option<AuditToken>,
    /// Process identifier resolved from the source-app audit token, if available.
    pub source_app_pid: Option<i32>,
    /// Remote hostname the originating app connected to (DNS name, not the
    /// resolved IP), if the OS exposed it for this flow.
    pub remote_hostname: Option<Box<str>>,
    /// Name of the network interface this flow egresses on (e.g. `en0`,
    /// `utun4`), if known. The primary signal for detecting VPN/tunnel egress.
    pub local_interface_name: Option<Box<str>>,
    /// Type of the egress interface (wifi / wired / cellular / loopback /
    /// other), if known.
    pub local_interface_type: Option<NwInterfaceType>,
    /// Index of the egress interface, if known.
    pub local_interface_index: Option<u32>,
    /// Whether the originating app bound this flow to a specific interface, if
    /// known.
    pub is_bound: Option<bool>,
}

impl TransparentProxyFlowMeta {
    /// Create flow metadata from strongly typed fields.
    ///
    /// `flow_id` is generated from a monotonic per-process counter; `opened_at`
    /// is set to [`Instant::now`]. `intercept_decision` starts as `None` and is
    /// populated by the engine once a flow decision is reached.
    #[must_use]
    pub fn new(protocol: TransparentProxyFlowProtocol) -> Self {
        Self {
            protocol,
            flow_id: next_flow_id(),
            opened_at: Instant::now(),
            intercept_decision: None,
            remote_scope_id: None,
            local_scope_id: None,
            remote_endpoint: None,
            local_endpoint: None,
            source_app_signing_identifier: None,
            source_app_bundle_identifier: None,
            source_app_audit_token: None,
            source_app_pid: None,
            remote_hostname: None,
            local_interface_name: None,
            local_interface_type: None,
            local_interface_index: None,
            is_bound: None,
        }
    }

    /// Return the remote IP endpoint as reported, with its zone.
    pub fn remote_socket_address(&self) -> Option<SocketAddress> {
        zoned_socket_address(self.remote_endpoint.as_ref(), self.remote_scope_id)
    }

    /// The remote endpoint as a dial target: its socket address with zone, or its name.
    #[must_use]
    pub fn remote_target(&self) -> Option<ConnectorTarget> {
        match self.remote_socket_address() {
            Some(address) => Some(ConnectorTarget::Socket(address)),
            None => self.remote_endpoint.clone().map(ConnectorTarget::Authority),
        }
    }

    /// Return the local IP endpoint as reported, with its zone.
    pub fn local_socket_address(&self) -> Option<SocketAddress> {
        zoned_socket_address(self.local_endpoint.as_ref(), self.local_scope_id)
    }

    generate_set_and_with! {
        /// Set the IPv6 zone reported with the remote endpoint.
        pub fn remote_scope_id(mut self, value: Option<NonZeroU32>) -> Self {
            self.remote_scope_id = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the IPv6 zone reported with the local endpoint.
        pub fn local_scope_id(mut self, value: Option<NonZeroU32>) -> Self {
            self.local_scope_id = value;
            self
        }
    }

    /// Age since the meta was constructed (i.e. since the flow was first seen).
    #[must_use]
    pub fn age(&self) -> Duration {
        self.opened_at.elapsed()
    }

    /// Index of the interface the originating app explicitly bound
    /// this flow to, `None` when unbound or unknown.
    ///
    /// Services that dial their own egress (e.g. a UDP relay) should
    /// bind it to this interface by setting
    /// [`SocketOptions::interface_index`](rama_net::socket::SocketOptions::interface_index),
    /// as the kernel would without the proxy in the path. TCP egress
    /// dialed by the Swift provider already does so.
    ///
    /// For unbound flows `local_interface_index` is only the kernel's
    /// current pick; pinning to it would break normal failover.
    #[must_use]
    pub fn bound_interface_index(&self) -> Option<NonZeroU32> {
        if self.is_bound != Some(true) {
            return None;
        }
        self.local_interface_index.and_then(NonZeroU32::new)
    }

    generate_set_and_with! {
        /// Set remote endpoint.
        pub fn remote_endpoint(mut self, endpoint: Option<HostWithPort>) -> Self {
            self.remote_endpoint = endpoint;
            self
        }
    }

    generate_set_and_with! {
        /// Set local endpoint.
        pub fn local_endpoint(mut self, endpoint: Option<HostWithPort>) -> Self {
            self.local_endpoint = endpoint;
            self
        }
    }

    generate_set_and_with! {
        /// Set source app signing identifier.
        pub fn source_app_signing_identifier(mut self, value: Option<NonEmptyStr>) -> Self {
            self.source_app_signing_identifier = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set source app bundle identifier.
        pub fn source_app_bundle_identifier(mut self, value: Option<NonEmptyStr>) -> Self {
            self.source_app_bundle_identifier = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set source app audit token.
        pub fn source_app_audit_token(mut self, value: Option<AuditToken>) -> Self {
            self.source_app_audit_token = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set source app pid.
        pub fn source_app_pid(mut self, value: Option<i32>) -> Self {
            self.source_app_pid = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the remote hostname the originating app connected to.
        pub fn remote_hostname(mut self, value: Option<Box<str>>) -> Self {
            self.remote_hostname = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the egress interface name.
        pub fn local_interface_name(mut self, value: Option<Box<str>>) -> Self {
            self.local_interface_name = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the egress interface type.
        pub fn local_interface_type(mut self, value: Option<NwInterfaceType>) -> Self {
            self.local_interface_type = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the egress interface index.
        pub fn local_interface_index(mut self, value: Option<u32>) -> Self {
            self.local_interface_index = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set whether the originating app bound this flow to a specific interface.
        pub fn is_bound(mut self, value: Option<bool>) -> Self {
            self.is_bound = value;
            self
        }
    }

    generate_set_and_with! {
        /// Set the decision recorded by the engine after the flow handler returned.
        pub fn intercept_decision(mut self, value: Option<TransparentProxyFlowAction>) -> Self {
            self.intercept_decision = value;
            self
        }
    }
}

#[cfg(test)]
mod transparent_proxy_config_tests {
    use super::*;

    #[test]
    fn raw_u32_decoders_round_trip_and_reject_unknown_codes() {
        for p in [
            TransparentProxyRuleProtocol::Any,
            TransparentProxyRuleProtocol::Tcp,
            TransparentProxyRuleProtocol::Udp,
        ] {
            assert_eq!(TransparentProxyRuleProtocol::from(p.as_u32()), p);
        }
        assert_eq!(
            TransparentProxyRuleProtocol::from(3),
            TransparentProxyRuleProtocol::Any
        );
        for p in [
            TransparentProxyFlowProtocol::Tcp,
            TransparentProxyFlowProtocol::Udp,
        ] {
            assert_eq!(
                TransparentProxyFlowProtocol::from_raw_strict(p.as_u32()),
                Ok(p)
            );
        }
        for raw in [0, 3, u32::MAX] {
            assert_eq!(TransparentProxyFlowProtocol::from_raw_strict(raw), Err(raw));
        }
        for a in [
            TransparentProxyFlowAction::Intercept,
            TransparentProxyFlowAction::Passthrough,
            TransparentProxyFlowAction::Blocked,
        ] {
            assert_eq!(
                TransparentProxyFlowAction::from_raw_strict(a.as_u32()),
                Ok(a)
            );
        }
        for raw in [0, 4, u32::MAX] {
            assert_eq!(TransparentProxyFlowAction::from_raw_strict(raw), Err(raw));
        }
    }

    #[test]
    fn tcp_payload_view_default_and_bounds() {
        assert_eq!(
            TransparentProxyConfig::new().tcp_payload_view_max_bytes(),
            kib(64)
        );
        for size in [kib(64), kib(128), kib(256)] {
            let config = TransparentProxyConfig::new().with_tcp_payload_view_max_bytes(size);
            assert_eq!(config.tcp_payload_view_max_bytes(), size);
            assert_eq!(
                config.writer_memory_max_bytes(),
                DEFAULT_WRITER_MEMORY_MAX_BYTES
            );
        }
        assert_eq!(
            TransparentProxyConfig::new()
                .with_tcp_payload_view_max_bytes(0)
                .tcp_payload_view_max_bytes(),
            1
        );
        assert_eq!(
            TransparentProxyConfig::new()
                .with_tcp_payload_view_max_bytes(usize::MAX)
                .tcp_payload_view_max_bytes(),
            kib(256)
        );
        assert_eq!(
            TransparentProxyConfig::new()
                .with_tcp_payload_view_max_bytes(kib(256))
                .with_tcp_write_pump_max_pending_bytes(17)
                .tcp_payload_view_max_bytes(),
            17
        );
    }

    #[test]
    fn tcp_payload_view_preserves_reserves_independent_of_builder_order() {
        let first = TransparentProxyConfig::new()
            .with_tcp_payload_view_max_bytes(kib(256))
            .with_tcp_write_pump_max_pending_bytes(MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES)
            .with_writer_memory_max_bytes(MIN_WRITER_MEMORY_MAX_BYTES);
        let last = TransparentProxyConfig::new()
            .with_writer_memory_max_bytes(MIN_WRITER_MEMORY_MAX_BYTES)
            .with_tcp_write_pump_max_pending_bytes(MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES)
            .with_tcp_payload_view_max_bytes(kib(256));
        for config in [first, last] {
            assert_eq!(config.tcp_payload_view_max_bytes(), kib(64));
            assert!(
                config.tcp_payload_view_max_bytes()
                    + config.tcp_write_pump_max_pending_bytes()
                    + WRITER_MEMORY_UDP_SERVICE_RESERVE_BYTES
                    <= config.writer_memory_max_bytes()
            );
        }
    }

    /// Pin the wire-side contract that Swift consumes: the default
    /// returned to Swift must match the documented Swift-side default
    /// (256 KiB / two pumps per flow ⇒ 512 KiB worst-case write-side
    /// per flow), so the Swift fallback isn't dead code.
    #[test]
    fn default_tcp_write_pump_max_pending_bytes_is_256_kib() {
        let cfg = TransparentProxyConfig::new();
        assert_eq!(
            cfg.tcp_write_pump_max_pending_bytes(),
            kib(256),
            "Swift Provider defaults `writePumpMaxPendingBytes` to 256 KiB \
             and overrides it from this value; if the two drift, the \
             intended per-flow cap silently turns into something else."
        );
    }

    /// The setter must round-trip valid values; there is no "0 means unset"
    /// sentinel any more.
    #[test]
    fn tcp_write_pump_max_pending_bytes_round_trips() {
        let cfg = TransparentProxyConfig::new().with_tcp_write_pump_max_pending_bytes(17);
        assert_eq!(cfg.tcp_write_pump_max_pending_bytes(), 17);
    }

    #[test]
    fn tcp_write_pump_max_pending_bytes_clamps_zero_and_huge_values() {
        let zero = TransparentProxyConfig::new().with_tcp_write_pump_max_pending_bytes(0);
        assert_eq!(
            zero.tcp_write_pump_max_pending_bytes(),
            MIN_TCP_WRITE_PUMP_MAX_PENDING_BYTES,
            "zero would make the Swift write pump pause after every queued chunk"
        );

        let huge = TransparentProxyConfig::new().with_tcp_write_pump_max_pending_bytes(usize::MAX);
        assert_eq!(
            huge.tcp_write_pump_max_pending_bytes(),
            MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES,
            "unbounded per-flow buffering must not cross the FFI boundary"
        );
    }

    #[test]
    fn writer_memory_defaults_and_bounds_are_stable() {
        let defaults = TransparentProxyConfig::new();
        assert_eq!(
            defaults.writer_memory_max_bytes(),
            DEFAULT_WRITER_MEMORY_MAX_BYTES
        );
        assert_eq!(
            defaults.writer_memory_max_items(),
            DEFAULT_WRITER_MEMORY_MAX_ITEMS
        );

        let minimum = TransparentProxyConfig::new()
            .with_writer_memory_max_bytes(0)
            .with_writer_memory_max_items(0);
        assert_eq!(
            minimum.writer_memory_max_bytes(),
            MIN_WRITER_MEMORY_MAX_BYTES
        );
        assert_eq!(
            minimum.writer_memory_max_items(),
            MIN_WRITER_MEMORY_MAX_ITEMS
        );

        let maximum = TransparentProxyConfig::new()
            .with_writer_memory_max_bytes(usize::MAX)
            .with_writer_memory_max_items(usize::MAX);
        assert_eq!(
            maximum.writer_memory_max_bytes(),
            MAX_WRITER_MEMORY_MAX_BYTES
        );
        assert_eq!(
            maximum.writer_memory_max_items(),
            MAX_WRITER_MEMORY_MAX_ITEMS
        );

        let tcp_then_writer = TransparentProxyConfig::new()
            .with_tcp_write_pump_max_pending_bytes(MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES)
            .with_writer_memory_max_bytes(MIN_WRITER_MEMORY_MAX_BYTES);
        let writer_then_tcp = TransparentProxyConfig::new()
            .with_writer_memory_max_bytes(MIN_WRITER_MEMORY_MAX_BYTES)
            .with_tcp_write_pump_max_pending_bytes(MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES);
        assert_eq!(
            tcp_then_writer.tcp_write_pump_max_pending_bytes(),
            MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES
        );
        assert_eq!(
            writer_then_tcp.tcp_write_pump_max_pending_bytes(),
            MAX_TCP_WRITE_PUMP_MAX_PENDING_BYTES
        );
        assert_eq!(
            tcp_then_writer.writer_memory_max_bytes(),
            MIN_WRITER_MEMORY_MAX_BYTES
        );
        assert!(
            tcp_then_writer.writer_memory_max_bytes()
                >= tcp_then_writer.tcp_write_pump_max_pending_bytes()
                    + WRITER_MEMORY_UDP_SERVICE_RESERVE_BYTES
                    + kib(64),
            "the smallest aggregate must leave a TCP read view beside the maximum retry and UDP"
        );
    }

    #[test]
    fn overload_defaults_match_swift_fallbacks() {
        let cfg = TransparentProxyConfig::new();
        assert_eq!(cfg.flow_pressure_soft_cap(), DEFAULT_FLOW_PRESSURE_SOFT_CAP);
        assert_eq!(cfg.live_flow_hard_cap(), DEFAULT_LIVE_FLOW_HARD_CAP);
        assert_eq!(
            cfg.flow_pressure_low_water(),
            DEFAULT_FLOW_PRESSURE_LOW_WATER
        );
        assert_eq!(
            cfg.flow_pressure_idle_floor_ms(),
            DEFAULT_FLOW_PRESSURE_IDLE_FLOOR_MS
        );
        assert_eq!(
            cfg.tcp_start_in_flight_hard_cap(),
            DEFAULT_TCP_START_IN_FLIGHT_HARD_CAP
        );
        assert_eq!(
            cfg.tcp_start_in_flight_soft_cap(),
            DEFAULT_TCP_START_IN_FLIGHT_SOFT_CAP
        );
        assert_eq!(
            cfg.tcp_start_latency_breaker_p95_ms(),
            DEFAULT_TCP_START_LATENCY_BREAKER_P95_MS
        );
        assert_eq!(
            cfg.tcp_start_latency_breaker_close_p95_ms(),
            DEFAULT_TCP_START_LATENCY_BREAKER_CLOSE_P95_MS
        );
        assert_eq!(
            cfg.tcp_pressure_connect_timeout_ms(),
            DEFAULT_TCP_PRESSURE_CONNECT_TIMEOUT_MS
        );
        assert_eq!(
            cfg.tcp_breaker_connect_timeout_ms(),
            DEFAULT_TCP_BREAKER_CONNECT_TIMEOUT_MS
        );
    }

    #[test]
    fn overload_knobs_round_trip() {
        let cfg = TransparentProxyConfig::new()
            .with_flow_pressure_soft_cap(2)
            .with_flow_pressure_low_water(1)
            .with_flow_pressure_idle_floor_ms(3)
            .with_live_flow_hard_cap(10)
            .with_tcp_start_in_flight_hard_cap(4)
            .with_tcp_start_in_flight_soft_cap(5)
            .with_tcp_start_latency_breaker_p95_ms(6)
            .with_tcp_start_latency_breaker_close_p95_ms(7)
            .with_tcp_pressure_connect_timeout_ms(8)
            .with_tcp_breaker_connect_timeout_ms(9);

        assert_eq!(cfg.flow_pressure_soft_cap(), 2);
        assert_eq!(cfg.flow_pressure_low_water(), 1);
        assert_eq!(cfg.flow_pressure_idle_floor_ms(), 3);
        assert_eq!(cfg.live_flow_hard_cap(), 10);
        assert_eq!(cfg.tcp_start_in_flight_hard_cap(), 4);
        assert_eq!(cfg.tcp_start_in_flight_soft_cap(), 5);
        assert_eq!(cfg.tcp_start_latency_breaker_p95_ms(), 6);
        assert_eq!(cfg.tcp_start_latency_breaker_close_p95_ms(), 7);
        assert_eq!(cfg.tcp_pressure_connect_timeout_ms(), 8);
        assert_eq!(cfg.tcp_breaker_connect_timeout_ms(), 9);
    }

    #[test]
    fn flow_pressure_low_water_round_trips_before_ffi_validation() {
        let below = TransparentProxyConfig::new()
            .with_flow_pressure_soft_cap(10)
            .with_flow_pressure_low_water(0);
        assert_eq!(below.flow_pressure_low_water(), 0);

        let above = TransparentProxyConfig::new()
            .with_flow_pressure_soft_cap(10)
            .with_flow_pressure_low_water(11);
        assert_eq!(above.flow_pressure_low_water(), 11);

        let at_cap = TransparentProxyConfig::new()
            .with_flow_pressure_soft_cap(10)
            .with_flow_pressure_low_water(10);
        assert_eq!(at_cap.flow_pressure_low_water(), 10);

        let disabled = TransparentProxyConfig::new()
            .with_flow_pressure_soft_cap(0)
            .with_flow_pressure_low_water(11);
        assert_eq!(disabled.flow_pressure_low_water(), 11);
    }

    /// Pin the default for the `exclude` flag — flipping the
    /// default would silently turn every existing user's rules
    /// into exclusions, bypassing the proxy entirely.
    #[test]
    fn network_rule_default_is_included() {
        let r = TransparentProxyNetworkRule::any();
        assert!(
            !r.exclude(),
            "TransparentProxyNetworkRule::any() must default to INCLUDED \
             (exclude=false). Flipping this default is a breaking change \
             that silently routes 0% of traffic through the proxy.",
        );
    }

    #[test]
    fn remote_net_sets_network_and_prefix() {
        let net: IpNet = "10.1.2.3/8".parse().unwrap();
        let r = TransparentProxyNetworkRule::for_remote_net(net);
        // host bits dropped → network address
        assert_eq!(
            r.remote_network().map(ToString::to_string).as_deref(),
            Some("10.0.0.0")
        );
        assert_eq!(r.remote_prefix(), Some(8));
        assert!(!r.exclude());
    }

    #[test]
    fn exclude_ip_scopes_appends_excluded_cidr_rules() {
        let base = TransparentProxyConfig::new();
        let base_len = base.rules().len();
        let cfg = base.with_exclude_ip_scopes(IpScopes::LOCAL);
        let added = &cfg.rules()[base_len..];
        assert_eq!(added.len(), scope_cidrs(IpScopes::LOCAL).len());
        assert!(
            added
                .iter()
                .all(|r| r.exclude() && r.remote_prefix().is_some()),
            "every scope-derived rule must be an excluded CIDR rule"
        );
    }

    /// Builder coverage for `with_exclude` + `excluded`.
    #[test]
    fn network_rule_exclude_builders_round_trip() {
        let with = TransparentProxyNetworkRule::any().with_exclude(true);
        assert!(with.exclude());
        let explicit = TransparentProxyNetworkRule::any().excluded();
        assert!(explicit.exclude());
        let toggled = TransparentProxyNetworkRule::any()
            .with_exclude(true)
            .with_exclude(false);
        assert!(!toggled.exclude(), "later setter wins");
    }

    #[test]
    fn network_rule_default_remote_port_is_none() {
        assert_eq!(TransparentProxyNetworkRule::any().remote_port(), None);
    }

    #[test]
    fn network_rule_with_remote_port_round_trips() {
        let r = TransparentProxyNetworkRule::any().with_remote_port(443);
        assert_eq!(r.remote_port(), Some(443));
        let r2 = TransparentProxyNetworkRule::any()
            .with_remote_port(80)
            .with_remote_port(8080);
        assert_eq!(r2.remote_port(), Some(8080), "later setter wins");
    }

    /// Keepalive must default ON — flipping it re-opens the sleep/wake
    /// "wedged flow until the 60 s watchdog" hang.
    #[test]
    fn tcp_connect_options_default_enables_keepalive() {
        let opts = NwTcpConnectOptions::default();
        assert!(
            opts.tcp_keepalive_enabled,
            "egress TCP keepalive defaults ON"
        );
        // Timings default to None ⇒ Swift applies its own.
        assert_eq!(opts.tcp_keepalive_idle, None);
        assert_eq!(opts.tcp_keepalive_interval, None);
        assert_eq!(opts.tcp_keepalive_count, None);
        assert!(
            opts.tcp_no_delay,
            "egress TCP_NODELAY defaults ON — the relay is the only Nagle \
             decision-maker in the path (flipping this re-introduces \
             delayed-ACK TTFB stalls on every intercepted flow)"
        );
    }
}
