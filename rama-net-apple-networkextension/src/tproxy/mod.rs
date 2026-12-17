//! Apple Transparent Proxy Support
//!
//! ## Tech Notes
//!
//! - [App proxy provider — Implement a VPN client for a flow-oriented, custom VPN protocol](https://developer.apple.com/documentation/NetworkExtension/app-proxy-provider)
//! - [NETransparentProxyProvider](https://developer.apple.com/documentation/NetworkExtension/NETransparentProxyProvider)
//! - [`handleNewFlow(_:)` — return `false` "indicates that the flow should be closed"](https://developer.apple.com/documentation/networkextension/neappproxyprovider/handlenewflow(_:))
//! - [Apple DTS: returning `false` can fail the originating process; set up rules so you're not passed the flow (TCP)](https://developer.apple.com/forums/thread/716594)
//! - [Apple DTS: transparent proxy UDP flows / not-handling a flow](https://developer.apple.com/forums/thread/690456)
//!
//! ## Re-entrant traffic deadlocks in flow handlers
//!
//! Anything a [`TransparentProxyHandler::match_tcp_flow`] /
//! [`TransparentProxyHandler::match_udp_flow`] handler does
//! synchronously that itself produces network traffic the provider
//! intercepts can wedge: the new traffic shows up as a flow whose
//! decision the engine is waiting for, which can't make progress
//! because the original call hasn't returned. DNS lookups (UDP/53,
//! TCP/53, mDNSResponder, DoH) are the most common offenders, but the
//! pattern applies to any out-of-band traffic the handler initiates
//! (control-plane HTTP fetch, telemetry post, NTP, etc.) when it goes
//! through the same network stack.
//!
//! Mitigations:
//!
//! - keep the handler async-correct and don't issue traffic from it
//!   on the hot path,
//! - resolve / fetch on a separate worker outside the engine,
//! - cache decisions / lookups at startup,
//! - rely on [`TransparentProxyFlowMeta::remote_endpoint`], which the
//!   system already provides as a [`HostWithPort`].
//!
//! The [decision deadline](TransparentProxyEngineBuilder::with_decision_deadline)
//! is a recovery backstop; this guidance is what avoids the wedge in
//! the first place.
//!
//! ## Stacked-provider attribution: the packet-filter blind spot
//!
//! When the engine intercepts a flow it opens its own egress
//! `NWConnection` from the extension process. The egress packets
//! that `NWConnection` emits then traverse the rest of the on-system
//! NE stack. Two attribution paths exist:
//!
//! - Downstream **`NEAppProxyProvider`** (e.g. an enterprise proxy
//!   agent running on the same Mac): sees the egress flow as a flow
//!   object and reads its `NEFlowMetaData`. This crate stamps the
//!   original flow's metadata onto the egress `NWParameters` via
//!   `NEAppProxyFlow.setMetadata(_:)` (default behaviour, opt out
//!   via [`NwEgressParameters::preserve_original_meta_data`]) so a
//!   downstream proxy sees the original app rather than the
//!   extension process.
//!
//! - Downstream **`NEFilterPacketProvider`** (e.g. an enterprise
//!   webfilter): operates at L3 packets. It sees the *kernel
//!   socket's owning PID*, which is the extension process — there is
//!   no Apple API that propagates `NEFlowMetaData` (or any other
//!   per-flow attribution) to a packet-level filter. Per-process or
//!   per-bundle policy on a downstream packet filter therefore
//!   evaluates against this extension, not the original app.
//!
//! Deployment implication: stacked with a packet-level filter that
//! has per-process / per-bundle deny rules, this extension's egress
//! is treated as a single distinct process for that filter's
//! policy. Either allowlist the extension's signing identifier in
//! the upstream filter, or carve out the affected destinations in
//! the handler's passthrough policy. There is no rama-side fix;
//! this is a framework-level constraint.
//!
//! ## System HTTP/SOCKS proxy loop
//!
//! A system HTTP/SOCKS or PAC proxy can re-originate our TCP egress and
//! cause another interception. [`NwEgressParameters::allow_proxy`] defaults
//! to `false`: Network.framework receives the public direct preference. Swift
//! builds with the opt-in `PrivateNetworkProxyControl` trait additionally use
//! `nw_parameters_set_no_proxy` when available, resolving it once per process.
//! Without the trait or symbol, proxy fallback remains possible.
//! `allow_proxy=true` permits proxy use.
//!
//! The existing establishment log records the request (`allow_proxy`), the
//! applied control (`proxy_policy=allowed|no_proxy_applied|prefer_direct_only`),
//! and the observed `used_proxy` / `proxy_configured` / `proxy_endpoint` fields.
//! Failed establishment normally has no report; proxy use stays unknown while
//! policy, timing, errors and flow metadata remain available. Disabled logging
//! skips report collection.
//!
//! The private control is unsupported by Apple: symbol presence does not prove
//! behavior on future OS releases or App Store eligibility. Validate deployed
//! versions. Other NE providers and VPNs remain in the path. TCP still uses
//! Network.framework with native `NEAppProxyFlow.setMetadata(_:)` stamping.
//!
//! See the SDK's `<Network/parameters.h>` comment for
//! [`nw_parameters_set_prefer_no_proxy`](https://developer.apple.com/documentation/network/nw_parameters_set_prefer_no_proxy(_:_:)),
//! and Apple's [DTS clarification](https://developer.apple.com/forums/thread/828775)
//! and [frameworks reply](https://developer.apple.com/forums/thread/832291).
//!
//! ## Declining a flow (`return false`) IS the per-flow passthrough mechanism
//!
//! For `NETransparentProxyProvider` — which is what this crate's provider
//! subclasses — Apple documents the decline as a hand-off, not a close:
//! "Returning `NO` from `handleNewFlow(_:)` and
//! `handleNewUDPFlow(_:initialRemoteEndpoint:)` causes the flow to proceed to
//! communicate directly with the flow's ultimate destination, instead of
//! closing the flow with a 'Connection Refused' error." The often-quoted "the
//! flow should be closed" text belongs to `NEAppProxyProvider`, the base
//! class, whose semantics the transparent subclass overrides.
//!
//! This holds for TCP. Declining a UDP flow can panic the kernel, so a UDP
//! [`FlowAction::Relay`] is carried out by intercepting the flow and
//! relaying its datagrams untouched; see
//! [UDP flows: what refusing or closing does to the app](#udp-flows-what-refusing-or-closing-does-to-the-app).
//!
//! Prefer [`FlowAction::Decline`] for ordinary TCP bypass. Use [`FlowAction::Relay`]
//! for explicit bidirectional forwarding through the provider. Every claimed flow
//! costs an in-provider egress `NWConnection`, and NECP makes each
//! connection start pay a path-update walk over all registered handlers in
//! the process, serialized on one workloop. A process that re-originates
//! all machine traffic (SASE clients) then drives the provider to a
//! CPU-bound collapse. The UDP relay egresses through plain sockets instead.
//!
//! The two passthrough tiers, by decision shape:
//!
//! - **`excludedNetworkRules`** — the flow is never diverted to the provider,
//!   so it takes the default path with zero involvement. Correct for static,
//!   remote-endpoint/CIDR-shaped exclusions (private ranges, known VPN infra).
//! - **[`FlowAction::Decline`] or [`FlowAction::Relay`] in the handler** — per-flow / per-app
//!   decisions that can't be expressed as a static rule. By default a TCP flow is
//!   declined (`return false`) and proceeds directly per the
//!   transparent-provider contract above, at zero further cost to the
//!   provider. A UDP flow is relayed untouched by the engine
//!   ([`FlowAction::Relay`], the default): it counts toward the live-flow
//!   caps, holds one unconnected egress socket standing in for the app's
//!   socket (one source port for every destination; datagrams are accepted
//!   only from addresses the app has sent to on that flow, from any port),
//!   and its datagrams cross the provider, so DNS and other
//!   passed-through UDP depend on the provider staying healthy. The relay does
//!   not carry the app's socket options (TOS, TTL, don't-fragment), ICMP
//!   errors or ECN, and the network sees the provider process as the sender.
//!   Prefer the rule tier for UDP that needs no decision.
//!
//! ## Live network rules
//!
//! After startup, call [`TransparentProxyServiceContext::replace_network_rules`]
//! from a control task with the complete set of included and excluded rules.
//! Updates are scoped to one engine generation. Keep your desired rules separately:
//! restarting the provider reapplies its startup configuration. A timed-out call
//! may still take effect. Existing sockets may remain diverted or be interrupted,
//! and new flows may race a settings change. Do not rely on an update to rescue an
//! already diverted socket.
//!
//! ## UDP flows: what refusing or closing does to the app
//!
//! A diverted UDP flow is the app's socket. Its remote endpoint is the first
//! `sendto` (or the `connect`), and the socket's later datagrams, to any
//! destination, travel on the same flow. `NEAppProxyUDPFlow` has no
//! per-datagram error, so the only signal the provider can give the app is
//! closing the whole flow. Any provider-side close is terminal: the system
//! opens no new flow for later sends on that socket.
//!
//! The error codes below were observed on macOS 26; the terminal effect on
//! the socket is the contract, the exact codes may differ per version.
//!
//! | provider action | connected socket | unconnected socket |
//! |---|---|---|
//! | close with an error: [`FlowAction::Blocked`], [`FlowRefusalAction::Block`], eviction under flow pressure | `recv` fails with `ENETDOWN`, then `send` with `EPIPE` | `ENETDOWN`, then `EINVAL` for every destination |
//! | clean close: the service ends the flow, [idle timeout](TransparentProxyEngineBuilder::with_udp_idle_timeout), [max lifetime](TransparentProxyEngineBuilder::with_udp_max_flow_lifetime) | `EPIPE` at once | `EINVAL` at once |
//! | decline: [`FlowRefusalAction::Passthrough`], [`FlowAction::Decline`] | the kernel takes the flow back and replays its buffered datagrams | same |
//!
//! - On macOS, flow diversion can mark even an unconnected UDP socket as connected.
//!   A network policy (NECP) change can then render it defunct while the relay
//!   is still healthy. For example, a packet-tunnel VPN sending from a wildcard
//!   address may see `EPIPE` until it rebinds. Exclude known VPN endpoints up
//!   front (e.g. the server's IPv4 /32 on UDP port 443) to avoid diversion.
//!   Changing the provider's egress socket cannot repair the app's socket.
//! - An unconnected socket is lost for all destinations, not only the blocked
//!   one. To drop traffic to one destination while the others keep working,
//!   intercept the flow and drop those datagrams in the service.
//! - Declining a UDP flow can panic the kernel on some hardware and macOS
//!   versions, in the kernel's replay of the flow's buffered datagrams.
//!   [`TransparentProxyConfig::udp_flow_refusal_action`] therefore defaults to
//!   [`FlowRefusalAction::Block`], independent of the TCP setting. The
//!   default UDP verdict is [`FlowAction::Relay`]. A decision deadline or handler
//!   panic is a refusal and follows the refusal action, not the relay.
//!
//! [`HostWithPort`]: rama_net::address::HostWithPort
//! [`NwEgressParameters::preserve_original_meta_data`]: types::NwEgressParameters::preserve_original_meta_data
//! [`NwEgressParameters::allow_proxy`]: types::NwEgressParameters::allow_proxy

#[cfg(feature = "dial9")]
#[cfg_attr(docsrs, doc(cfg(feature = "dial9")))]
pub mod dial9;

pub(crate) mod engine;

mod types;

pub use self::{
    engine::{
        BoxedClosedSink, BoxedDemandSink, BoxedServerBytesSink, BoxedServerDatagramSink,
        BoxedTransparentProxyEngine, DEFAULT_DECISION_CONCURRENCY_LIMIT, DEFAULT_DECISION_DEADLINE,
        DEFAULT_STOP_DRAIN_MAX_WAIT, DEFAULT_TCP_IDLE_TIMEOUT, DEFAULT_TCP_PAUSED_DRAIN_MAX_WAIT,
        DEFAULT_UDP_CHANNEL_CAPACITY, DEFAULT_UDP_INGRESS_GLOBAL_MAX_BYTES,
        DEFAULT_UDP_INGRESS_PER_FLOW_MAX_BYTES, DEFAULT_UDP_INGRESS_PROBE_LEASE,
        DEFAULT_UDP_WRITE_PUMP_MAX_PENDING_BYTES, DEFAULT_UDP_WRITE_PUMP_MAX_PENDING_ITEMS,
        DecisionDeadlineAction, DefaultTransparentProxyAsyncRuntimeFactory, FlowAction,
        MAX_UDP_CHANNEL_CAPACITY, MAX_UDP_DATAGRAM_PAYLOAD_SIZE, MAX_UDP_INGRESS_PROBE_LEASE,
        MAX_UDP_INGRESS_QUEUED_DATAGRAMS, MAX_UDP_WRITE_PUMP_MAX_PENDING_BYTES,
        MAX_UDP_WRITE_PUMP_MAX_PENDING_ITEMS, Promote, PromoteError, PromoteHandle, PromoteLayer,
        SessionFlowAction, TcpDeliverStatus, TcpEgressReport, TcpProxyPolicy,
        TransparentProxyAsyncRuntime, TransparentProxyAsyncRuntimeFactory, TransparentProxyEngine,
        TransparentProxyEngineBuilder, TransparentProxyHandler, TransparentProxyHandlerFactory,
        TransparentProxyNetworkPath, TransparentProxyNetworkStatus, TransparentProxyServiceContext,
        TransparentProxyTcpSession, TransparentProxyUdpSession, UdpDropCounts,
        UdpPassthroughDropCounts, log_engine_build_error, log_engine_build_panic,
        tcp_egress_reporting_enabled,
    },
    types::{
        DEFAULT_FLOW_PRESSURE_IDLE_FLOOR_MS, DEFAULT_FLOW_PRESSURE_LOW_WATER,
        DEFAULT_FLOW_PRESSURE_SOFT_CAP, DEFAULT_LIVE_FLOW_HARD_CAP,
        DEFAULT_TCP_BREAKER_CONNECT_TIMEOUT_MS, DEFAULT_TCP_PRESSURE_CONNECT_TIMEOUT_MS,
        DEFAULT_TCP_START_IN_FLIGHT_HARD_CAP, DEFAULT_TCP_START_IN_FLIGHT_SOFT_CAP,
        DEFAULT_TCP_START_LATENCY_BREAKER_CLOSE_P95_MS, DEFAULT_TCP_START_LATENCY_BREAKER_P95_MS,
        DEFAULT_WRITER_MEMORY_MAX_BYTES, DEFAULT_WRITER_MEMORY_MAX_ITEMS, FlowRefusalAction,
        MAX_WRITER_MEMORY_MAX_BYTES, MAX_WRITER_MEMORY_MAX_ITEMS, NwAttribution,
        NwEgressParameters, NwInterfaceType, NwMultipathServiceType, NwServiceClass,
        NwTcpConnectOptions, TransparentProxyConfig, TransparentProxyFlowAction,
        TransparentProxyFlowMeta, TransparentProxyFlowProtocol, TransparentProxyInitConfig,
        TransparentProxyNetworkRule, TransparentProxyRuleProtocol,
        WRITER_MEMORY_UDP_SERVICE_RESERVE_BYTES, endpoint_on_interface,
    },
};
pub use crate::process::AuditToken;
