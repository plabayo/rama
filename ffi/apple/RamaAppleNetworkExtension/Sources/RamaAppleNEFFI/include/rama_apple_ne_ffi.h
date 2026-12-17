#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Pointers are non-null unless annotated `_Nullable`.
#pragma clang assume_nonnull begin

/* ============================================================================
 * Threading & concurrency contract (violating any of this is UB).
 *
 * - Engine handle: methods are Send + Sync and may be called
 *   concurrently from any thread.
 * - Session handles: single-owner. Never make two concurrent FFI
 *   calls on the same pointer; the Swift wrappers serialise via
 *   NSLock and any other consumer must do the same.
 * - Cancellation (`_tcp_session_cancel`, `_udp_session_on_client_close`):
 *   flips the engine's `callback_active` guard, drops senders, signals
 *   shutdown, and returns. In-flight bridge dispatches that already
 *   passed the guard run to completion before `_session_free` releases
 *   the Swift callback box.
 * - `_session_free` / `_engine_stop`: consume the pointer. The Swift
 *   wrappers null their stored pointer so double-free is a no-op.
 * - Pointer + length pairs: NULL or zero length means empty; otherwise the
 *   bytes stay readable and unmodified for the call (len <= PTRDIFF_MAX).
 * - Callbacks never unwind (no C++ exceptions or ObjC throws escape them).
 * ==========================================================================*/

/// Opaque transparent proxy engine handle managed by Rust.
typedef struct RamaTransparentProxyEngine RamaTransparentProxyEngine;
/// Opaque TCP flow/session handle managed by Rust.
///
/// Concurrency: see the contract block at the top of this header. The
/// session is single-owner; no two concurrent FFI calls on the same
/// pointer.
typedef struct RamaTransparentProxyTcpSession RamaTransparentProxyTcpSession;
/// Opaque UDP flow/session handle managed by Rust.
///
/// Concurrency: see the contract block at the top of this header.
typedef struct RamaTransparentProxyUdpSession RamaTransparentProxyUdpSession;

/// Opaque C11 atomic used by process/core-lifetime Swift payload budgets.
///
/// Swift cannot directly import `_Atomic uint64_t`, so this tiny wrapper keeps
/// the healthy writer admission/release path as a packed lock-free CAS without
/// adding a package dependency. The packed value's layout is owned by Swift.
typedef struct RamaWriterBudgetAtomic RamaWriterBudgetAtomic;

RamaWriterBudgetAtomic* _Nullable rama_writer_budget_atomic_new(uint64_t initial_value);
void rama_writer_budget_atomic_free(RamaWriterBudgetAtomic* _Nullable atomic);
uint64_t rama_writer_budget_atomic_load(const RamaWriterBudgetAtomic* atomic);
/// Strong compare-and-exchange: false means the value differed from `expected`,
/// which is then updated to the observed value. Never fails spuriously; Swift
/// also uses this for one-shot, exclusively owned telemetry state transitions.
bool rama_writer_budget_atomic_compare_exchange(
    RamaWriterBudgetAtomic* atomic,
    uint64_t* expected,
    uint64_t desired
);
/// Sequentially-consistent variants for publication handshakes which span
/// multiple atomics. Capacity counters should keep using the cheaper API above.
/// Compare-and-exchange has the same strong semantics as the API above.
uint64_t rama_writer_budget_atomic_load_seq_cst(const RamaWriterBudgetAtomic* atomic);
bool rama_writer_budget_atomic_compare_exchange_seq_cst(
    RamaWriterBudgetAtomic* atomic,
    uint64_t* expected,
    uint64_t desired
);
bool rama_writer_budget_atomic_is_lock_free(const RamaWriterBudgetAtomic* atomic);
/// Relaxed wrapping add for telemetry counters; returns the previous value.
uint64_t rama_writer_budget_atomic_fetch_add_relaxed(
    RamaWriterBudgetAtomic* atomic,
    uint64_t value
);

// UDP idle activity packs the flow state and uptime in one lock-free word.
#define RAMA_UDP_IDLE_ACTIVITY_OPENED 0x4000000000000000ULL
#define RAMA_UDP_IDLE_ACTIVITY_CLOSED 0x8000000000000000ULL
bool rama_udp_idle_activity_record(
    RamaWriterBudgetAtomic* atomic,
    uint64_t uptime_ns,
    bool mark_open
);
void rama_udp_idle_activity_record_now(RamaWriterBudgetAtomic* atomic);

/// Borrowed byte view.
///
/// Ownership is retained by the caller. `ptr` may be NULL only if `len == 0`.
typedef struct {
    /// Borrowed pointer to bytes.
    const uint8_t* _Nullable ptr;
    /// Number of bytes at `ptr`.
    size_t len;
} RamaBytesView;

/// Owned byte buffer allocated by Rust.
///
/// Must be released with `rama_owned_bytes_free`.
typedef struct {
    /// Owned allocation pointer (or NULL when empty).
    uint8_t* _Nullable ptr;
    /// Number of initialized bytes.
    size_t len;
    /// Allocation capacity.
    size_t cap;
} RamaBytesOwned;

/// Swift→Rust ingress buffer that transfers buffer ownership to Rust, so
/// it can be enqueued without copying.
///
/// Ownership: Rust takes ownership of `ptr`/`len` and calls `release(owner)`
/// exactly once IFF the corresponding `_owned` call returns
/// `RAMA_TCP_DELIVER_ACCEPTED` (0). On `RAMA_TCP_DELIVER_PAUSED` (1) /
/// `RAMA_TCP_DELIVER_CLOSED` (2) the caller keeps ownership and `release` is
/// NOT called (the caller must replay on paused, free on closed) — the same
/// retain/replay discipline the borrowed `RamaBytesView` path requires.
/// `release` may run on any thread. It may be NULL only when the caller
/// cannot transfer ownership, in which case Rust copies defensively.
typedef struct {
    /// Pointer to the buffer; must stay valid until `release` runs.
    const uint8_t* ptr;
    /// Number of bytes at `ptr`.
    size_t len;
    /// Opaque owner handle passed back to `release` verbatim.
    void* _Nullable owner;
    /// Releases `owner`; invoked exactly once, from any thread.
    void (* _Nullable release)(void* _Nullable owner);
} RamaBytesOwnedView;

/// Transport protocol for one intercepted flow.
typedef enum {
    /// TCP flow.
    RAMA_FLOW_PROTOCOL_TCP = 1,
    /// UDP flow.
    RAMA_FLOW_PROTOCOL_UDP = 2,
} RamaTransparentProxyFlowProtocol;

/// Flow policy action returned by Rust transparent-proxy policy code.
typedef enum {
    /// Intercept the flow and route it through the Rust engine.
    RAMA_FLOW_ACTION_INTERCEPT = 1,
    /// Leave the flow untouched and let the system handle it normally.
    /// For UDP this declines the flow, which can panic the kernel; see
    /// "UDP flows: what refusing or closing does to the app" in the Rust `tproxy`
    /// module docs.
    RAMA_FLOW_ACTION_PASSTHROUGH = 2,
    /// Explicitly reject the flow. For UDP this ends the app's socket; see
    /// "UDP flows: what refusing or closing does to the app" in the Rust `tproxy`
    /// module docs.
    RAMA_FLOW_ACTION_BLOCKED = 3,
} RamaTransparentProxyFlowAction;

typedef struct {
    RamaTransparentProxyFlowAction action;
    /// Non-NULL only when `action == RAMA_FLOW_ACTION_INTERCEPT`.
    RamaTransparentProxyTcpSession* _Nullable session;
} RamaTransparentProxyTcpSessionResult;

typedef struct {
    RamaTransparentProxyFlowAction action;
    /// Non-NULL only when `action == RAMA_FLOW_ACTION_INTERCEPT`.
    RamaTransparentProxyUdpSession* _Nullable session;
} RamaTransparentProxyUdpSessionResult;

/// Protocol filter used by network interception rules.
typedef enum {
    /// Match any protocol.
    RAMA_RULE_PROTOCOL_ANY = 0,
    /// Match TCP only.
    RAMA_RULE_PROTOCOL_TCP = 1,
    /// Match UDP only.
    RAMA_RULE_PROTOCOL_UDP = 2,
} RamaTransparentProxyRuleProtocol;

/// Endpoint metadata (`host:port`) for one flow side.
///
/// If endpoint is not available, set `host_utf8 = NULL`, `host_utf8_len = 0`,
/// and `port = 0`.
///
/// Apple references:
/// - https://developer.apple.com/documentation/networkextension/neappproxytcpflow/remoteendpoint
/// - https://developer.apple.com/documentation/networkextension/neappproxyudpflow
typedef struct {
    /// UTF-8 hostname/IP bytes (not NUL-terminated). May be NULL.
    const char* _Nullable host_utf8;
    /// Length of `host_utf8` bytes.
    size_t host_utf8_len;
    /// TCP/UDP port.
    uint16_t port;
} RamaTransparentProxyFlowEndpoint;

/// Per-flow metadata passed from Swift to Rust.
///
/// String fields are not C strings. They are UTF-8 byte slices
/// (`pointer + length`) and are not required to be NUL-terminated.
/// Optional string fields are absent when encoded as (`NULL`, `0`).
///
/// Apple references:
/// - https://developer.apple.com/documentation/networkextension/neappproxyflow/metadata
/// - https://developer.apple.com/documentation/networkextension/neflowmetadata/sourceappsigningidentifier
typedef struct {
    /// One of `RamaTransparentProxyFlowProtocol`.
    uint32_t protocol;
    /// Intended remote endpoint of this flow.
    RamaTransparentProxyFlowEndpoint remote_endpoint;
    /// Local endpoint assigned to this flow (if known).
    RamaTransparentProxyFlowEndpoint local_endpoint;
    /// Source app signing identifier UTF-8 bytes (not NUL-terminated). May be NULL.
    const char* _Nullable source_app_signing_identifier_utf8;
    /// Length of `source_app_signing_identifier_utf8`.
    size_t source_app_signing_identifier_utf8_len;
    /// Source app bundle identifier UTF-8 bytes (not NUL-terminated). May be NULL.
    const char* _Nullable source_app_bundle_identifier_utf8;
    /// Length of `source_app_bundle_identifier_utf8`.
    size_t source_app_bundle_identifier_utf8_len;
    /// Source app audit token bytes. May be NULL.
    const uint8_t* _Nullable source_app_audit_token_bytes;
    /// Length of `source_app_audit_token_bytes`.
    size_t source_app_audit_token_bytes_len;
    /// Source app PID resolved by Swift when available.
    /// Only valid when `source_app_pid_is_set` is true.
    int32_t source_app_pid;
    /// Whether `source_app_pid` is explicitly set.
    bool source_app_pid_is_set;
    /// Remote hostname (DNS name, not resolved IP) the originating app
    /// connected to, when exposed by the OS. UTF-8 bytes (not NUL-terminated).
    /// May be NULL.
    const char* _Nullable remote_hostname_utf8;
    /// Length of `remote_hostname_utf8`.
    size_t remote_hostname_utf8_len;
    /// Name of the network interface this flow egresses on (e.g. `en0`,
    /// `utun4`). UTF-8 bytes (not NUL-terminated). May be NULL.
    const char* _Nullable local_interface_name_utf8;
    /// Length of `local_interface_name_utf8`.
    size_t local_interface_name_utf8_len;
    /// Egress interface index. Only valid when `local_interface_index_is_set`.
    uint32_t local_interface_index;
    /// Whether `local_interface_index` is explicitly set.
    bool local_interface_index_is_set;
    /// Egress interface type, as a `RamaNwInterfaceType` discriminant. Swift
    /// maps `nw_interface_type_t` to this. Only valid when
    /// `local_interface_type_is_set`.
    uint8_t local_interface_type;
    /// Whether `local_interface_type` is explicitly set.
    bool local_interface_type_is_set;
    /// Whether the app bound this flow to a specific interface.
    /// Only valid when `is_bound_is_set`.
    bool is_bound;
    /// Whether `is_bound` is explicitly set.
    bool is_bound_is_set;
} RamaTransparentProxyFlowMeta;

/// One transparent-proxy network rule used to build Apple NE settings.
///
/// Apple reference:
/// - https://developer.apple.com/documentation/networkextension/nenetworkrule
typedef struct {
    /// Optional remote network address UTF-8 bytes (not NUL-terminated). May be NULL.
    const char* _Nullable remote_network_utf8;
    /// Length of `remote_network_utf8`.
    size_t remote_network_utf8_len;
    /// Prefix length for remote network (CIDR).
    /// Only valid when `remote_prefix_is_set` is true.
    uint8_t remote_prefix;
    /// Whether `remote_prefix` is explicitly set.
    bool remote_prefix_is_set;
    /// Remote port to match. Only valid when `remote_port_is_set` is true.
    uint16_t remote_port;
    /// Whether `remote_port` is explicitly set.
    bool remote_port_is_set;
    /// Optional local network address UTF-8 bytes (not NUL-terminated). May be NULL.
    const char* _Nullable local_network_utf8;
    /// Length of `local_network_utf8`.
    size_t local_network_utf8_len;
    /// Prefix length for local network (CIDR).
    /// Only valid when `local_prefix_is_set` is true.
    uint8_t local_prefix;
    /// Whether `local_prefix` is explicitly set.
    bool local_prefix_is_set;
    /// One of `RamaTransparentProxyRuleProtocol`.
    uint32_t protocol;
    /// `true` ⇒ excludedNetworkRules; `false` ⇒ includedNetworkRules.
    bool exclude;
} RamaTransparentProxyNetworkRule;

/// Transparent proxy configuration returned by Rust to Swift.
///
/// This structure owns its memory and must be released exactly once with
/// `rama_transparent_proxy_config_free`.
///
/// Apple references:
/// - https://developer.apple.com/documentation/networkextension/netransparentproxynetworksettings
/// - https://developer.apple.com/documentation/networkextension/netransparentproxyprovider
typedef struct {
    /// Placeholder tunnel remote address UTF-8 bytes (not NUL-terminated).
    /// NULL when the address is empty.
    const char* _Nullable tunnel_remote_address_utf8;
    /// Length of `tunnel_remote_address_utf8`.
    size_t tunnel_remote_address_utf8_len;
    /// Pointer to `rules_len` rules (may be NULL when empty).
    const RamaTransparentProxyNetworkRule* _Nullable rules;
    /// Number of rules at `rules`.
    size_t rules_len;
    /// Per-flow TCP write-pump back-pressure cap in bytes.
    /// Authoritative on the Swift side — the value emitted here is the
    /// value the pump uses. Default is 256 KiB; there is no
    /// "0 means unset" path.
    size_t tcp_write_pump_max_pending_bytes;
    /// Combined TCP+UDP live-flow soft cap that triggers the idle flow
    /// pressure reaper (idle TCP first, then idle UDP). 0 disables this established-flow reaper.
    uint32_t flow_pressure_soft_cap;
    /// Requested target; Swift validates it against the soft cap.
    uint32_t flow_pressure_low_water;
    /// Minimum idle age before a TCP or UDP flow is eligible for pressure reaping.
    uint32_t flow_pressure_idle_floor_ms;
    /// Hard cap on pre-ready TCP egress starts. 0 disables hard refusal.
    uint32_t tcp_start_in_flight_hard_cap;
    /// Soft cap used with the start-latency breaker. 0 disables breaker refusal.
    uint32_t tcp_start_in_flight_soft_cap;
    /// p95 start-to-ready latency threshold that opens the breaker.
    uint32_t tcp_start_latency_breaker_p95_ms;
    /// p95 start-to-ready latency threshold that closes the breaker.
    uint32_t tcp_start_latency_breaker_close_p95_ms;
    /// Connect-timeout clamp once pre-ready pressure reaches the soft cap.
    uint32_t tcp_pressure_connect_timeout_ms;
    /// Connect-timeout clamp while the start-latency breaker is open.
    uint32_t tcp_breaker_connect_timeout_ms;
    /// How the provider treats a TCP flow it declines for its own reasons
    /// (start hard cap / latency breaker, or a missing session): `0` = Block
    /// (fail closed), `1` = Passthrough (default, fail open). Always logged
    /// either way.
    uint32_t flow_refusal_action;
    /// Combined TCP+UDP live-flow admission ceiling. 0 disables the ceiling.
    uint32_t live_flow_hard_cap;
    /// How the provider treats a UDP flow it declines for its own reasons,
    /// independent of `flow_refusal_action` (same encoding, default `0` =
    /// Block). Always logged either way. See
    /// "UDP flows: what refusing or closing does to the app" in the Rust `tproxy`
    /// module docs.
    uint32_t udp_flow_refusal_action;
} RamaTransparentProxyConfig;

/// Initialization config passed once before using engine APIs.
///
/// All string fields are UTF-8 byte slices (`pointer + length`) and are not
/// required to be NUL-terminated.
typedef struct {
    /// Writable storage directory for Rust-managed state (certs, cache, etc).
    /// May be NULL/0 to let Rust choose a fallback directory.
    const char* _Nullable storage_dir_utf8;
    /// Length of `storage_dir_utf8`.
    size_t storage_dir_utf8_len;
    /// Optional shared app-group directory if available.
    /// May be NULL/0 when no app-group is configured.
    const char* _Nullable app_group_dir_utf8;
    /// Length of `app_group_dir_utf8`.
    size_t app_group_dir_utf8_len;
    /// Bundle identifier of the process hosting the Rust engine.
    /// May be NULL/0 outside an application or extension bundle.
    const char* _Nullable bundle_identifier_utf8;
    /// Length of `bundle_identifier_utf8`.
    size_t bundle_identifier_utf8_len;
} RamaTransparentProxyInitConfig;

#if UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(RamaBytesView) == 16, "RamaBytesView ABI drift");
_Static_assert(sizeof(RamaBytesOwned) == 24, "RamaBytesOwned ABI drift");
_Static_assert(sizeof(RamaBytesOwnedView) == 32, "RamaBytesOwnedView ABI drift");
_Static_assert(sizeof(RamaTransparentProxyFlowEndpoint) == 24, "RamaTransparentProxyFlowEndpoint ABI drift");
_Static_assert(sizeof(RamaTransparentProxyFlowMeta) == 160, "RamaTransparentProxyFlowMeta ABI drift");
_Static_assert(offsetof(RamaTransparentProxyFlowMeta, remote_endpoint) == 8, "RamaTransparentProxyFlowMeta.remote_endpoint offset drift");
_Static_assert(offsetof(RamaTransparentProxyFlowMeta, source_app_pid) == 104, "RamaTransparentProxyFlowMeta.source_app_pid offset drift");
_Static_assert(offsetof(RamaTransparentProxyFlowMeta, remote_hostname_utf8) == 112, "RamaTransparentProxyFlowMeta.remote_hostname_utf8 offset drift");
_Static_assert(offsetof(RamaTransparentProxyFlowMeta, local_interface_name_utf8) == 128, "RamaTransparentProxyFlowMeta.local_interface_name_utf8 offset drift");
_Static_assert(offsetof(RamaTransparentProxyFlowMeta, local_interface_index) == 144, "RamaTransparentProxyFlowMeta.local_interface_index offset drift");
_Static_assert(offsetof(RamaTransparentProxyFlowMeta, is_bound) == 151, "RamaTransparentProxyFlowMeta.is_bound offset drift");
_Static_assert(sizeof(RamaTransparentProxyNetworkRule) == 56, "RamaTransparentProxyNetworkRule ABI drift");
_Static_assert(offsetof(RamaTransparentProxyNetworkRule, local_network_utf8) == 24, "RamaTransparentProxyNetworkRule.local_network_utf8 offset drift");
_Static_assert(offsetof(RamaTransparentProxyNetworkRule, protocol) == 44, "RamaTransparentProxyNetworkRule.protocol offset drift");
_Static_assert(sizeof(RamaTransparentProxyConfig) == 88, "RamaTransparentProxyConfig ABI drift");
_Static_assert(offsetof(RamaTransparentProxyConfig, flow_pressure_soft_cap) == 40, "RamaTransparentProxyConfig.flow_pressure_soft_cap offset drift");
_Static_assert(offsetof(RamaTransparentProxyConfig, tcp_breaker_connect_timeout_ms) == 72, "RamaTransparentProxyConfig.tcp_breaker_connect_timeout_ms offset drift");
_Static_assert(offsetof(RamaTransparentProxyConfig, flow_refusal_action) == 76, "RamaTransparentProxyConfig.flow_refusal_action offset drift");
_Static_assert(offsetof(RamaTransparentProxyConfig, live_flow_hard_cap) == 80, "RamaTransparentProxyConfig.live_flow_hard_cap offset drift");
_Static_assert(offsetof(RamaTransparentProxyConfig, udp_flow_refusal_action) == 84, "RamaTransparentProxyConfig.udp_flow_refusal_action offset drift");
_Static_assert(sizeof(RamaTransparentProxyInitConfig) == 48, "RamaTransparentProxyInitConfig ABI drift");
_Static_assert(offsetof(RamaTransparentProxyInitConfig, bundle_identifier_utf8) == 32, "RamaTransparentProxyInitConfig.bundle_identifier_utf8 offset drift");
#endif

/// Outcome of `rama_transparent_proxy_tcp_session_on_client_bytes` /
/// `rama_transparent_proxy_tcp_session_on_egress_bytes`.
///
/// Swift MUST distinguish `Paused` from `Closed`:
///   * On `Paused`, pause reads and resume only when the matching
///     `on_*_read_demand` callback fires.
///   * On `Closed`, terminate the read pump immediately — no demand
///     callback will ever follow.
///
/// The underlying type is fixed at `uint8_t` to match the Rust side's
/// `#[repr(u8)]` exactly. Without the explicit `: uint8_t` the C standard
/// leaves the enum width implementation-defined (typically `int`), which
/// would mismatch the 1-byte Rust return on some ABIs / bindgen configs.
typedef enum : uint8_t {
    /// Bytes were queued; Swift may continue reading from the kernel.
    RAMA_TCP_DELIVER_ACCEPTED = 0,
    /// Per-flow channel is full; pause until on_*_read_demand fires.
    RAMA_TCP_DELIVER_PAUSED = 1,
    /// Per-flow channel is closed (session teardown); stop reading.
    RAMA_TCP_DELIVER_CLOSED = 2,
} RamaTcpDeliverStatus;

_Static_assert(sizeof(RamaTcpDeliverStatus) == 1, "RamaTcpDeliverStatus ABI drift");

/// Returns a `RamaTcpDeliverStatus` so the Rust bridge can pause when Swift's
/// `TcpClientWritePump` is full. Swift MUST call
/// `rama_transparent_proxy_tcp_session_signal_server_drain` after its writer
/// drains capacity following a `Paused` return — without that the bridge
/// stays parked forever.
typedef RamaTcpDeliverStatus (*RamaTcpServerBytesFn)(void* _Nullable context, RamaBytesView bytes);
typedef void (*RamaTcpServerClosedFn)(void* _Nullable context);
typedef void (*RamaTcpClientReadDemandFn)(void* _Nullable context);

/// Callbacks Swift provides for Rust TCP session events.
///
/// Lifetime / threading contract for `context`:
///   * `context` MUST remain valid (and the pointee MUST NOT move) until the
///     corresponding session has been freed via
///     `rama_transparent_proxy_tcp_session_free`. Calling
///     `rama_transparent_proxy_tcp_session_cancel` guarantees that no further
///     callbacks fire, but `context` must still outlive the `_free` call —
///     concurrent callbacks already in flight can still observe the pointer
///     until they complete.
///   * Callbacks may be invoked from any thread (Rust async runtime worker
///     threads). The Swift side is responsible for any synchronization the
///     pointee requires.
///   * A callback body MUST NOT synchronously call back into this session
///     (`_cancel`, `_free`, `_on_client_close`, `_signal_*_drain`, …): the
///     engine holds a non-reentrant lifetime gate across dispatch, while the
///     foreign wrapper can hold its own session-entry lock. Re-entry can invert
///     those locks and deadlock. Dispatch such work to another queue and return.
///   * `bytes` passed to `on_server_bytes` is borrowed for the duration of the
///     call; the receiver MUST copy any data it needs to retain.
///   * If the registering call returns no session, Rust keeps no reference to
///     `context` once that call returns.
typedef struct {
    /// Opaque user context passed back to callbacks. See lifetime contract above.
    void* context;
    /// Called when Rust has bytes to write to client-side TCP flow.
    RamaTcpServerBytesFn on_server_bytes;
    /// Called when Rust closes server-side TCP direction.
    RamaTcpServerClosedFn on_server_closed;
    /// Called when the Rust ingress channel has space again after
    /// `rama_transparent_proxy_tcp_session_on_client_bytes` returned
    /// `RAMA_TCP_DELIVER_PAUSED`. Swift MUST keep `flow.readData` paused between
    /// that return and this callback firing — otherwise bytes pile up in Apple's
    /// per-flow NE kernel buffer and eventually abort the shared
    /// NEAppProxyProvider director.
    RamaTcpClientReadDemandFn on_client_read_demand;
} RamaTransparentProxyTcpSessionCallbacks;

/// Per-datagram peer endpoint passed across the FFI in both directions.
///
/// `present = false` means the caller has no endpoint attribution for
/// this datagram (rare; usually a test or a kernel-callback edge case).
/// When `present = true`, `host_utf8` is the textual host — in
/// production this is a numeric IP literal because the kernel's
/// `flow.readDatagrams` returns resolved IPs and Rust's
/// unconnected `tokio::net::UdpSocket::recv_from` also returns
/// resolved IPs. `host_utf8` is NOT required to be NUL-terminated.
///
/// `scope_id` is the IPv6 zone identifier, or zero when absent and for IPv4.
/// Borrowed for the duration of the call; the Swift side may stage
/// the host bytes on the stack of the closure that issues the C call,
/// and the Rust side does the same in reverse.
typedef struct {
    bool present;
    const uint8_t* _Nullable host_utf8;
    size_t host_utf8_len;
    uint16_t port;
    uint32_t scope_id;
} RamaUdpPeerView;

/// UDP peer with IPv6 flow information in host byte order.
typedef struct {
    RamaUdpPeerView peer;
    uint32_t flow_info;
} RamaUdpPeerViewV2;

typedef void (*RamaUdpServerDatagramFn)(void* _Nullable context, RamaBytesView bytes, RamaUdpPeerView peer);
typedef void (*RamaUdpClientReadDemandFn)(void* _Nullable context, uint64_t probe_id);
typedef void (*RamaUdpServerClosedFn)(void* _Nullable context);

/// Callbacks Swift provides for Rust UDP session events.
///
/// `context` lifetime / threading contract: see the matching contract on
/// `RamaTransparentProxyTcpSessionCallbacks` above. Same rules apply here — the
/// pointee must outlive the `*_free` call, callbacks may run on any thread, and
/// `bytes` is borrowed for the duration of each call.
/// The read-demand callback MUST only schedule the foreign read and return;
/// it MUST NOT synchronously re-enter this session. A zero `probe_id` is an
/// ordinary read demand. For a non-zero ID, after that read completes,
/// ACK the exact ID first with
/// `rama_transparent_proxy_udp_session_on_client_read_complete`, then submit
/// every datagram from that completion with
/// `rama_transparent_proxy_udp_session_on_client_datagram`. Delivery before the
/// exact ACK is rejected and cannot consume the leased capacity.
typedef struct {
    void* context;
    RamaUdpServerDatagramFn on_server_datagram;
    RamaUdpClientReadDemandFn on_client_read_demand;
    RamaUdpServerClosedFn on_server_closed;
} RamaTransparentProxyUdpSessionCallbacks;

typedef void (*RamaUdpServerDatagramFnV2)(void* _Nullable context, RamaBytesView bytes, RamaUdpPeerViewV2 peer);

/// Same callback contract as RamaTransparentProxyUdpSessionCallbacks.
typedef struct {
    void* context;
    RamaUdpServerDatagramFnV2 on_server_datagram;
    RamaUdpClientReadDemandFn on_client_read_demand;
    RamaUdpServerClosedFn on_server_closed;
} RamaTransparentProxyUdpSessionCallbacksV2;

// ── Egress (NWConnection) options ────────────────────────────────────────────

/// NWParameters-level settings applied to TCP egress NWConnections.
/// (UDP egress is service-owned in Rust and does not consume these.)
///
/// service_class values:
///   0=Default 1=Background 2=InteractiveVideo 3=InteractiveVoice
///   4=ResponsiveData 5=Signaling
///
/// multipath_service_type values:
///   0=Disabled 1=Handover 2=Interactive 3=Aggregate
///
/// required_interface_type / prohibited mask bits:
///   0=Cellular 1=Loopback 2=Other 3=Wifi 4=Wired
///
/// attribution values:
///   0=Developer 1=User
///
/// Apple references:
/// - https://developer.apple.com/documentation/network/nwparameters
typedef struct {
    bool has_service_class;
    uint8_t service_class;
    bool has_multipath_service_type;
    uint8_t multipath_service_type;
    bool has_required_interface_type;
    uint8_t required_interface_type;
    bool has_attribution;
    uint8_t attribution;
    /// Bitmask: bit0=Cellular bit1=Loopback bit2=Other bit3=Wifi bit4=Wired.
    uint8_t prohibited_interface_types_mask;
    /// When true, Swift stamps the intercepted flow's NEFlowMetaData onto the
    /// egress NWParameters via NEAppProxyFlow.setMetadata(_:) before
    /// constructing the NWConnection. Defaults to true on the Rust side.
    bool preserve_original_meta_data;
    /// False (default): prefer direct. The opt-in PrivateNetworkProxyControl
    /// SwiftPM trait also enables the private no-proxy control when available.
    /// Without that control, fallback can still use a system/PAC proxy.
    /// True clears both controls and permits, but does not force, proxy use.
    /// The establishment event records the requested/applied policy and result.
    /// Private API behavior is unsupported; validate each deployed OS version.
    /// Other NE providers / VPNs remain unaffected. TCP only; UDP is Rust-owned.
    bool allow_proxy;
} RamaNwEgressParameters;

/// Options for the egress NWConnection on TCP flows.
///
/// Apple reference:
/// - https://developer.apple.com/documentation/network/nwprotocoltcp/options/connectiontimeout
typedef struct {
    RamaNwEgressParameters parameters;
    bool has_connect_timeout_ms;
    /// TCP connection timeout in milliseconds (maps to NWProtocolTCP.Options.connectionTimeout).
    uint32_t connect_timeout_ms;
    /// Whether `linger_close_ms` carries a meaningful value;
    /// `false` ⇒ Swift uses its built-in default.
    bool has_linger_close_ms;
    /// Grace (ms) after a promoted flow reaches terminal before Swift
    /// force-cancels its egress NWConnection. A successful local FIN alone
    /// does not start this grace because the response half may remain quiet.
    uint32_t linger_close_ms;
    /// Whether `egress_eof_grace_ms` carries a meaningful value;
    /// `false` ⇒ Swift uses its built-in default.
    bool has_egress_eof_grace_ms;
    /// Grace window (ms) after an abnormal egress-read stop before the
    /// Swift side force-cancels the connection. Covers read errors, a
    /// vanished Swift session, or Rust dropping its egress consumer.
    /// Clean peer EOF does not arm this short fallback because the
    /// client-to-server half may legally remain quiet and resume later.
    uint32_t egress_eof_grace_ms;
    /// Enable TCP keepalive (NWProtocolTCP.Options.enableKeepalive). No
    /// `has_` flag — always meaningful, defaults true. Self-heals a
    /// silently-dead egress (sleep / VPN reset / NAT rebind leaving the
    /// connection .ready over a black-holed path): failed probes surface
    /// as .failed and the existing reaper handles it. Set false to opt out.
    bool tcp_keepalive_enabled;
    /// Whether `tcp_keepalive_idle_secs` carries a meaningful value;
    /// `false` ⇒ Swift uses its built-in default.
    bool has_tcp_keepalive_idle_secs;
    /// Idle period (seconds) before the first keepalive probe
    /// (NWProtocolTCP.Options.keepaliveIdle).
    uint32_t tcp_keepalive_idle_secs;
    /// Whether `tcp_keepalive_interval_secs` carries a meaningful value;
    /// `false` ⇒ Swift uses its built-in default.
    bool has_tcp_keepalive_interval_secs;
    /// Interval (seconds) between keepalive probes after the first
    /// (NWProtocolTCP.Options.keepaliveInterval).
    uint32_t tcp_keepalive_interval_secs;
    /// Whether `tcp_keepalive_count` carries a meaningful value;
    /// `false` ⇒ Swift uses its built-in default.
    bool has_tcp_keepalive_count;
    /// Number of unanswered probes before the connection is declared
    /// dead (NWProtocolTCP.Options.keepaliveCount). Worst-case
    /// time-to-detect a dead path ≈ idle + interval * count.
    uint32_t tcp_keepalive_count;
    /// NWProtocolTCP.Options.noDelay (TCP_NODELAY). No `has_*` companion —
    /// always meaningful, defaults true on the Rust side (like keepalive):
    /// on a claimed flow the app has no real socket, so this is the only
    /// Nagle decision in the path. Set false to opt back into Nagle.
    bool tcp_no_delay;
    /// Whether `tcp_no_push` carries a meaningful value.
    bool has_tcp_no_push;
    /// NWProtocolTCP.Options.noPush (TCP_NOPUSH, BSD TCP_CORK analog).
    bool tcp_no_push;
    /// Whether `tcp_no_options` carries a meaningful value.
    bool has_tcp_no_options;
    /// NWProtocolTCP.Options.noOptions — disable TCP option negotiation.
    bool tcp_no_options;
    /// Whether `tcp_retransmit_fin_drop` carries a meaningful value.
    bool has_tcp_retransmit_fin_drop;
    /// NWProtocolTCP.Options.retransmitFinDrop.
    bool tcp_retransmit_fin_drop;
    /// Whether `tcp_disable_ack_stretching` carries a meaningful value.
    bool has_tcp_disable_ack_stretching;
    /// NWProtocolTCP.Options.disableAckStretching (suppress Darwin's
    /// delayed-ACK stretching).
    bool tcp_disable_ack_stretching;
    /// Whether `tcp_enable_fast_open` carries a meaningful value.
    bool has_tcp_enable_fast_open;
    /// NWProtocolTCP.Options.enableFastOpen (TFO). Only sound when
    /// replaying the first write is safe.
    bool tcp_enable_fast_open;
    /// Whether `tcp_disable_ecn` carries a meaningful value.
    bool has_tcp_disable_ecn;
    /// NWProtocolTCP.Options.disableECN.
    bool tcp_disable_ecn;
    /// Whether `tcp_maximum_segment_size` carries a meaningful value.
    bool has_tcp_maximum_segment_size;
    /// NWProtocolTCP.Options.maximumSegmentSize (bytes).
    uint32_t tcp_maximum_segment_size;
    /// Whether `tcp_connection_drop_time_secs` carries a meaningful value.
    bool has_tcp_connection_drop_time_secs;
    /// NWProtocolTCP.Options.connectionDropTime (seconds) — cap on
    /// unacknowledged retransmissions before the connection is dropped.
    uint32_t tcp_connection_drop_time_secs;
    /// Whether `tcp_persist_timeout_secs` carries a meaningful value.
    bool has_tcp_persist_timeout_secs;
    /// NWProtocolTCP.Options.persistTimeout (seconds) — cap on
    /// zero-window persist before the connection is dropped.
    uint32_t tcp_persist_timeout_secs;
} RamaTcpEgressConnectOptions;

// ABI pins for the by-value structs above (mirror the Rust `offset_of!` pins).
#if UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(RamaTransparentProxyTcpSessionResult) == 16, "RamaTransparentProxyTcpSessionResult ABI drift");
_Static_assert(offsetof(RamaTransparentProxyTcpSessionResult, session) == 8, "RamaTransparentProxyTcpSessionResult.session offset drift");
_Static_assert(sizeof(RamaTransparentProxyUdpSessionResult) == 16, "RamaTransparentProxyUdpSessionResult ABI drift");
_Static_assert(offsetof(RamaTransparentProxyUdpSessionResult, session) == 8, "RamaTransparentProxyUdpSessionResult.session offset drift");
_Static_assert(sizeof(RamaTransparentProxyTcpSessionCallbacks) == 32, "RamaTransparentProxyTcpSessionCallbacks ABI drift");
_Static_assert(offsetof(RamaTransparentProxyTcpSessionCallbacks, on_client_read_demand) == 24, "RamaTransparentProxyTcpSessionCallbacks.on_client_read_demand offset drift");
_Static_assert(sizeof(RamaTransparentProxyUdpSessionCallbacks) == 32, "RamaTransparentProxyUdpSessionCallbacks ABI drift");
_Static_assert(offsetof(RamaTransparentProxyUdpSessionCallbacks, on_server_closed) == 24, "RamaTransparentProxyUdpSessionCallbacks.on_server_closed offset drift");
#endif
_Static_assert(sizeof(RamaUdpPeerViewV2) == 40, "RamaUdpPeerViewV2 ABI drift");
_Static_assert(offsetof(RamaUdpPeerViewV2, flow_info) == 32, "RamaUdpPeerViewV2.flow_info offset drift");
_Static_assert(sizeof(RamaUdpPeerView) == 32, "RamaUdpPeerView ABI drift");
_Static_assert(offsetof(RamaUdpPeerView, host_utf8) == 8, "RamaUdpPeerView.host_utf8 offset drift");
_Static_assert(offsetof(RamaUdpPeerView, host_utf8_len) == 16, "RamaUdpPeerView.host_utf8_len offset drift");
_Static_assert(offsetof(RamaUdpPeerView, port) == 24, "RamaUdpPeerView.port offset drift");
_Static_assert(offsetof(RamaUdpPeerView, scope_id) == 28, "RamaUdpPeerView.scope_id offset drift");
_Static_assert(sizeof(RamaNwEgressParameters) == 11, "RamaNwEgressParameters ABI drift");
_Static_assert(offsetof(RamaNwEgressParameters, prohibited_interface_types_mask) == 8, "RamaNwEgressParameters mask offset drift");
_Static_assert(sizeof(RamaTcpEgressConnectOptions) == 92, "RamaTcpEgressConnectOptions ABI drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, has_connect_timeout_ms) == 11, "RamaTcpEgressConnectOptions.has_connect_timeout_ms offset drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, connect_timeout_ms) == 12, "RamaTcpEgressConnectOptions.connect_timeout_ms offset drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, linger_close_ms) == 20, "RamaTcpEgressConnectOptions.linger_close_ms offset drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, egress_eof_grace_ms) == 28, "RamaTcpEgressConnectOptions.egress_eof_grace_ms offset drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, tcp_keepalive_count) == 52, "RamaTcpEgressConnectOptions.tcp_keepalive_count offset drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, tcp_no_delay) == 56, "RamaTcpEgressConnectOptions.tcp_no_delay offset drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, tcp_disable_ecn) == 68, "RamaTcpEgressConnectOptions.tcp_disable_ecn offset drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, tcp_maximum_segment_size) == 72, "RamaTcpEgressConnectOptions.tcp_maximum_segment_size offset drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, tcp_connection_drop_time_secs) == 80, "RamaTcpEgressConnectOptions.tcp_connection_drop_time_secs offset drift");
_Static_assert(offsetof(RamaTcpEgressConnectOptions, tcp_persist_timeout_secs) == 88, "RamaTcpEgressConnectOptions.tcp_persist_timeout_secs offset drift");

/// Returns a `RamaTcpDeliverStatus` so the Rust bridge can pause when Swift's
/// `NwTcpConnectionWritePump` is full. Swift MUST call
/// `rama_transparent_proxy_tcp_session_signal_egress_drain` after its writer
/// drains capacity following a `Paused` return.
typedef RamaTcpDeliverStatus (*RamaTcpEgressWriteFn)(void* _Nullable context, RamaBytesView bytes);
typedef void (*RamaTcpEgressCloseFn)(void* _Nullable context);
typedef void (*RamaTcpEgressReadDemandFn)(void* _Nullable context);

/// Callbacks passed to `rama_transparent_proxy_tcp_session_activate`.
///
/// These are the Rust→Swift data path: Rust calls `on_write_to_egress` when
/// the service has bytes to send to the remote server via the NWConnection,
/// and `on_close_egress` when the service is done writing.
///
/// `context` lifetime / threading contract: see the matching contract on
/// `RamaTransparentProxyTcpSessionCallbacks` above. The pointee must outlive
/// the corresponding `_session_free` call, callbacks may run on any thread,
/// and `bytes` is borrowed for the call's duration.
typedef struct {
    /// Opaque user context passed back to callbacks. See lifetime contract above.
    ///
    /// Do NOT use if for sensitive information and other secrets,
    /// as it is is information freely logged by Apple code.
    void* context;
    RamaTcpEgressWriteFn on_write_to_egress;
    RamaTcpEgressCloseFn on_close_egress;
    /// Called when the Rust egress channel has space again after
    /// `rama_transparent_proxy_tcp_session_on_egress_bytes` returned
    /// `RAMA_TCP_DELIVER_PAUSED`. Swift MUST keep `connection.receive(...)`
    /// paused between that return and this callback firing.
    RamaTcpEgressReadDemandFn on_egress_read_demand;
} RamaTransparentProxyTcpEgressCallbacks;

/// Status code passed to
/// `rama_transparent_proxy_tcp_session_confirm_promoted`.
typedef uint8_t RamaPromoteConfirmStatus;
/// Swift completed the cutover. Rust drops its ingress sender so the
/// service sees EOF after in-flight bytes drain, then the
/// service-bound `PromoteHandle::into_passthrough` future resolves
/// with `Ok(())`.
#define RAMA_PROMOTE_CONFIRM_OK ((RamaPromoteConfirmStatus)0)
/// Swift could not complete the cutover. The optional UTF-8 reason
/// is surfaced via `PromoteError::SwiftCutoverFailed { reason }`;
/// the in-Rust data path keeps running unchanged.
#define RAMA_PROMOTE_CONFIRM_FAILED ((RamaPromoteConfirmStatus)1)

/// `on_promote_request` fires when the in-Rust per-flow service
/// calls `PromoteHandle::into_passthrough`. Swift drains its
/// pending writers, atomically rewires the data path to bypass
/// Rust, then asynchronously ACKs by calling
/// `rama_transparent_proxy_tcp_session_confirm_promoted`. The callback MUST
/// queue-hop that work and return immediately; it must not make the
/// same-session call synchronously. See the no-re-entry rule above.
typedef void (*RamaTcpPromoteRequestFn)(void* _Nullable context);

/// Callbacks passed to
/// `rama_transparent_proxy_tcp_session_register_promote_callbacks`.
///
/// `context` lifetime / threading contract: see the matching
/// contract on `RamaTransparentProxyTcpSessionCallbacks` above.
/// The pointee must outlive the corresponding `_session_free`
/// call; callbacks may run on any Tokio worker thread (the
/// Swift side is responsible for any synchronization the
/// pointee requires — e.g. hopping to a per-flow dispatch queue).
typedef struct {
    /// Opaque user context passed back to the callback. See
    /// lifetime contract above. Do NOT use for sensitive
    /// information / secrets.
    void* context;
    /// May be NULL — then a promote request is a no-op (see the register fn).
    RamaTcpPromoteRequestFn _Nullable on_promote_request;
} RamaTransparentProxyTcpPromoteCallbacks;

#if UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(RamaTransparentProxyTcpEgressCallbacks) == 32, "RamaTransparentProxyTcpEgressCallbacks ABI drift");
_Static_assert(offsetof(RamaTransparentProxyTcpEgressCallbacks, on_egress_read_demand) == 24, "RamaTransparentProxyTcpEgressCallbacks.on_egress_read_demand offset drift");
_Static_assert(sizeof(RamaTransparentProxyTcpPromoteCallbacks) == 16, "RamaTransparentProxyTcpPromoteCallbacks ABI drift");
_Static_assert(offsetof(RamaTransparentProxyTcpPromoteCallbacks, on_promote_request) == 8, "RamaTransparentProxyTcpPromoteCallbacks.on_promote_request offset drift");
#endif

/// Resolve a macOS audit token to a PID.
///
/// Returns `-1` when `bytes/len` do not contain one complete `audit_token_t`.
int32_t rama_apple_audit_token_to_pid(const uint8_t* _Nullable bytes, size_t len);


// Engine lifecycle

/// Initialize Rust-side transparent proxy subsystem (idempotent).
///
/// `config` may be NULL. In that case Rust uses internal fallback paths.
bool rama_transparent_proxy_initialize(const RamaTransparentProxyInitConfig* _Nullable config);

/// Fetch transparent proxy configuration for NETransparentProxyProvider setup.
///
/// Returns an owned pointer, or NULL on failure.
/// Caller must release it with `rama_transparent_proxy_config_free`.
RamaTransparentProxyConfig* _Nullable rama_transparent_proxy_get_config(RamaTransparentProxyEngine* engine);

/// Transfers one retain. Callbacks may run on any thread. Copy config before
/// returning and complete each token once, even after the engine has stopped.
void rama_transparent_proxy_install_rule_writer(
    RamaTransparentProxyEngine* engine, void* context,
    void (*apply)(void* context, const RamaTransparentProxyConfig* config, void* token),
    void (*release)(void* context)
);
/// Permanently close the writer and wake outstanding callers before draining
/// readers. This is a shared operation and does not consume the engine.
void rama_transparent_proxy_stop_rule_updates(RamaTransparentProxyEngine* engine);
/// Pass NULL for success or a borrowed NUL-terminated UTF-8 error message.
void rama_transparent_proxy_complete_rule_update(void* token, const char* _Nullable error);

/// Effective UDP idle timeout used by this engine, in milliseconds.
/// Zero (the default) means no UDP idle expiration. Swift mirrors a non-zero
/// value for its independent kernel-flow watchdog. Expiry ends the app's
/// socket; see "UDP flows: what refusing or closing does to the app" in the
/// Rust `tproxy` module docs.
uint64_t rama_transparent_proxy_engine_udp_idle_timeout_ms(
    RamaTransparentProxyEngine* engine
);

size_t rama_transparent_proxy_engine_udp_channel_capacity(
    RamaTransparentProxyEngine* engine
);
/// Per-flow Swift UDP write-pump caps: datagrams and payload bytes queued or
/// in flight to the app. A datagram beyond either cap is dropped and counted;
/// the flow stays up. Both return zero for a NULL engine.
size_t rama_transparent_proxy_engine_udp_write_pump_max_pending_items(
    RamaTransparentProxyEngine* engine
);
size_t rama_transparent_proxy_engine_udp_write_pump_max_pending_bytes(
    RamaTransparentProxyEngine* engine
);

/// UDP datagrams one engine dropped on the Rust side of the bridge, per
/// cause, since the engine was built. Monotonic; all zero for a NULL engine.
typedef struct {
    /// Client datagrams dropped because the flow's UDP channel was full.
    uint64_t ingress_channel_full;
    /// Client datagrams dropped at the per-flow retained-byte cap.
    uint64_t ingress_flow_bytes;
    /// Client datagrams dropped at the engine-wide retained-byte cap.
    uint64_t ingress_global_bytes;
    /// Client datagrams dropped at the engine-wide queued-datagram ceiling.
    uint64_t ingress_global_items;
    /// Client datagrams delivered after their flow closed ingress.
    uint64_t ingress_closed;
    /// Service datagrams sent after their flow's callbacks were closed.
    uint64_t egress_closed;
} RamaTransparentProxyUdpDropCounts;

#if UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(RamaTransparentProxyUdpDropCounts) == 48, "RamaTransparentProxyUdpDropCounts ABI drift");
_Static_assert(offsetof(RamaTransparentProxyUdpDropCounts, ingress_global_items) == 24, "RamaTransparentProxyUdpDropCounts.ingress_global_items offset drift");
_Static_assert(offsetof(RamaTransparentProxyUdpDropCounts, ingress_closed) == 32, "RamaTransparentProxyUdpDropCounts.ingress_closed offset drift");
_Static_assert(offsetof(RamaTransparentProxyUdpDropCounts, egress_closed) == 40, "RamaTransparentProxyUdpDropCounts.egress_closed offset drift");
#endif

RamaTransparentProxyUdpDropCounts rama_transparent_proxy_engine_udp_drop_counts(
    RamaTransparentProxyEngine* engine
);

size_t rama_transparent_proxy_engine_udp_ingress_per_flow_max_bytes(
    RamaTransparentProxyEngine* engine
);
size_t rama_transparent_proxy_engine_udp_ingress_global_max_bytes(
    RamaTransparentProxyEngine* engine
);
/// Effective maximum TCP payload view/read size (not a TCP window).
/// Returns zero for a NULL engine; live engines return at least one byte.
size_t rama_transparent_proxy_engine_tcp_payload_view_max_bytes(
    RamaTransparentProxyEngine* engine
);
size_t rama_transparent_proxy_engine_writer_memory_max_bytes(
    RamaTransparentProxyEngine* engine
);
size_t rama_transparent_proxy_engine_writer_memory_max_items(
    RamaTransparentProxyEngine* engine
);

/// Free a config previously returned by `rama_transparent_proxy_get_config`.
///
/// NULL is allowed and ignored.
void rama_transparent_proxy_config_free(
    RamaTransparentProxyConfig* _Nullable config
);

/// Allocate a new transparent proxy engine.
///
/// Returns NULL on failure.
RamaTransparentProxyEngine* _Nullable rama_transparent_proxy_engine_new(void);

/// Allocate a new transparent proxy engine with an optional opaque config blob.
///
/// `engine_config` is borrowed for the duration of the call only.
/// Returns NULL on failure.
RamaTransparentProxyEngine* _Nullable rama_transparent_proxy_engine_new_with_config(RamaBytesView engine_config);

/// Free an engine previously returned by `rama_transparent_proxy_engine_new`.
///
/// NULL is allowed and ignored.
void rama_transparent_proxy_engine_free(RamaTransparentProxyEngine* _Nullable engine);

/// Stop the transparent proxy engine with provider stop reason.
///
/// Consumes the engine pointer. Do not free the engine again after calling this.
///
/// NULL is allowed and ignored.
/// Apple reference:
/// - https://developer.apple.com/documentation/networkextension/neproviderstopreason
void rama_transparent_proxy_engine_stop(RamaTransparentProxyEngine* _Nullable engine, int32_t reason);

/// Forward an app-to-provider message into the transparent proxy handler.
///
/// `message` is borrowed for the duration of the call.
/// Returns an owned reply payload. Empty reply means "no reply payload".
RamaBytesOwned rama_transparent_proxy_engine_handle_app_message(
    RamaTransparentProxyEngine* engine,
    RamaBytesView message
);

/// Notify the Rust handler that the system is going to sleep.
/// Fire-and-forget; the handler's `on_system_sleep` runs detached
/// on the engine runtime.  NULL engine is allowed and ignored.
void rama_transparent_proxy_engine_notify_system_sleep(
    RamaTransparentProxyEngine* _Nullable engine
);

/// Symmetric counterpart of
/// `rama_transparent_proxy_engine_notify_system_sleep`.
void rama_transparent_proxy_engine_notify_system_wake(
    RamaTransparentProxyEngine* _Nullable engine
);

/** Provider path hint; status 0 unknown, 1 satisfied, 2 unsatisfied, 3 requires connection.
 * preferred_interface is zero or the first available interface index. flags bit 0 expensive,
 * bit 1 constrained. engine is null or live for this call, which cannot overlap its destruction.
 * All scalars are copied; no caller memory is retained. */
void rama_transparent_proxy_engine_notify_network_change(
    RamaTransparentProxyEngine * _Nullable engine, uint32_t status, uint32_t preferred_interface, uint32_t flags);


// TCP flow lifecycle

/// Create a TCP session for one intercepted flow.
///
/// `meta` may be NULL (Rust will fall back to default TCP metadata).
/// Returns the merged Rust decision plus an optional session handle.
RamaTransparentProxyTcpSessionResult rama_transparent_proxy_engine_new_tcp_session(
    RamaTransparentProxyEngine* engine,
    const RamaTransparentProxyFlowMeta* _Nullable meta,
    RamaTransparentProxyTcpSessionCallbacks callbacks
);

/// Free a TCP session.
///
/// NULL is allowed and ignored.
void rama_transparent_proxy_tcp_session_free(RamaTransparentProxyTcpSession* _Nullable session);

/// Deliver client->server TCP bytes into the Rust session.
///
/// `bytes` is borrowed for duration of the call.
///
/// Returns a `RamaTcpDeliverStatus`:
///   * `RAMA_TCP_DELIVER_ACCEPTED`: Swift may keep reading from the kernel.
///   * `RAMA_TCP_DELIVER_PAUSED`: per-flow ingress channel is full; pause
///     `flow.readData` until `on_client_read_demand` fires.
///   * `RAMA_TCP_DELIVER_CLOSED`: session has been torn down; terminate the
///     read pump immediately, no demand callback will follow.
RamaTcpDeliverStatus rama_transparent_proxy_tcp_session_on_client_bytes(
    RamaTransparentProxyTcpSession* session,
    RamaBytesView bytes
);

/// Owned-buffer variant of `rama_transparent_proxy_tcp_session_on_client_bytes`:
/// the caller transfers ownership of `bytes` so Rust enqueues it without
/// copying. See `RamaBytesOwnedView` for the ownership contract — Rust calls
/// `release` IFF this returns `RAMA_TCP_DELIVER_ACCEPTED`; on PAUSED/CLOSED the
/// caller keeps ownership.
RamaTcpDeliverStatus rama_transparent_proxy_tcp_session_on_client_bytes_owned(
    RamaTransparentProxyTcpSession* session,
    RamaBytesOwnedView bytes
);

/// Signal EOF on client->server TCP direction.
void rama_transparent_proxy_tcp_session_on_client_eof(RamaTransparentProxyTcpSession* session);

/// Cancel TCP session and suppress any future server callbacks for this session.
void rama_transparent_proxy_tcp_session_cancel(RamaTransparentProxyTcpSession* session);

/// Borrowed diagnostic snapshot. String pointers are valid for their lengths
/// during the call only. Unavailable reports leave proxy fields unknown.
typedef struct {
    bool ready;
    bool report_available;
    bool used_proxy;
    bool proxy_configured;
    bool allow_proxy;
    /// 0: allowed, 1: private no-proxy applied, 2: public preference only.
    uint8_t proxy_policy;
    uint64_t connect_duration_ms;
    uint64_t report_duration_ms;
    const char *proxy_endpoint_utf8;
    size_t proxy_endpoint_utf8_len;
    const char *error_utf8;
    size_t error_utf8_len;
} RamaTcpEgressReport;

#if UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(RamaTcpEgressReport) == 56, "RamaTcpEgressReport ABI drift");
_Static_assert(offsetof(RamaTcpEgressReport, connect_duration_ms) == 8, "RamaTcpEgressReport.connect_duration_ms offset drift");
_Static_assert(offsetof(RamaTcpEgressReport, error_utf8_len) == 48, "RamaTcpEgressReport.error_utf8_len offset drift");
#endif

/// Filter check before requesting an establishment report; no session required.
bool rama_transparent_proxy_tcp_egress_reporting_enabled(void);

/// Read-only diagnostics are valid even after cancel, until session_free.
/// Serialize these calls with all other entries on the same live session.
uint64_t rama_transparent_proxy_tcp_session_flow_id(RamaTransparentProxyTcpSession *session);
void rama_transparent_proxy_tcp_session_report_egress(
    RamaTransparentProxyTcpSession *session, const RamaTcpEgressReport *report);

/// Query handler-supplied egress connect options for a TCP session.
///
/// Fills `out_options` and returns `true` when the handler provided custom
/// options. Returns `false` when Swift should use default NWParameters.
///
/// `out_options` must point to caller-allocated storage.
bool rama_transparent_proxy_tcp_session_get_egress_connect_options(
    RamaTransparentProxyTcpSession* session,
    RamaTcpEgressConnectOptions* out_options
);

/// Activate a TCP session after the egress NWConnection is ready and the
/// intercepted flow has been successfully opened.
///
/// `callbacks` provides the Rust→Swift write channel for the egress direction.
void rama_transparent_proxy_tcp_session_activate(
    RamaTransparentProxyTcpSession* session,
    RamaTransparentProxyTcpEgressCallbacks callbacks
);

/// Deliver bytes from the egress NWConnection to the Rust TCP session.
///
/// Called by Swift when NWConnection.receive delivers data from the remote server.
/// `bytes` is borrowed for the duration of the call.
///
/// Same `RamaTcpDeliverStatus` return contract as
/// `rama_transparent_proxy_tcp_session_on_client_bytes`.
RamaTcpDeliverStatus rama_transparent_proxy_tcp_session_on_egress_bytes(
    RamaTransparentProxyTcpSession* session,
    RamaBytesView bytes
);

/// Owned-buffer variant of `rama_transparent_proxy_tcp_session_on_egress_bytes`;
/// same ownership contract as
/// `rama_transparent_proxy_tcp_session_on_client_bytes_owned`.
RamaTcpDeliverStatus rama_transparent_proxy_tcp_session_on_egress_bytes_owned(
    RamaTransparentProxyTcpSession* session,
    RamaBytesOwnedView bytes
);

/// Signal EOF on the egress NWConnection direction.
///
/// Called by Swift when the NWConnection closes cleanly.
void rama_transparent_proxy_tcp_session_on_egress_eof(
    RamaTransparentProxyTcpSession* session
);

/// Signal a read failure on the egress NWConnection direction.
void rama_transparent_proxy_tcp_session_on_egress_error(
    RamaTransparentProxyTcpSession* session
);

/// First recorded abnormal Rust stream terminal as a POSIX error code, or zero.
/// Published before the corresponding close callback, retained until session
/// release, and not cleared by a clean EOF on either half. Query only while the
/// session is alive; serialize with other session operations and release.
int32_t rama_transparent_proxy_tcp_session_terminal_error_code(
    const RamaTransparentProxyTcpSession* session
);

/// Whether the Rust service aborted the egress stream: reset the egress
/// connection instead of draining it and sending a FIN. Unlike the terminal
/// error code, no earlier abnormal end masks it. Published before the egress
/// close callback and retained until session release. Query only while the
/// session is alive; serialize with other session operations and release.
bool rama_transparent_proxy_tcp_session_egress_aborted(
    const RamaTransparentProxyTcpSession* session
);

/// Swift → Rust: signal that the response writer pump (`TcpClientWritePump`)
/// has drained capacity after `on_server_bytes` returned `RAMA_TCP_DELIVER_PAUSED`.
///
/// Wakes the Rust bridge so it resumes pulling response bytes through the
/// duplex. Idempotent — collapses redundant calls into a single permit.
void rama_transparent_proxy_tcp_session_signal_server_drain(
    RamaTransparentProxyTcpSession* session
);

/// Swift → Rust: signal that the egress writer pump
/// (`NwTcpConnectionWritePump`) has drained capacity after
/// `on_write_to_egress` returned `RAMA_TCP_DELIVER_PAUSED`.
void rama_transparent_proxy_tcp_session_signal_egress_drain(
    RamaTransparentProxyTcpSession* session
);

/// Register a Swift callback fired when the in-Rust per-flow
/// service calls `PromoteHandle::into_passthrough` on this
/// session.
///
/// Idempotent: a later call replaces any prior registration.
/// If `callbacks.on_promote_request` is NULL the call is a
/// no-op. If no callback is ever registered, services that
/// invoke `into_passthrough` see `PromoteError::NoCallbackRegistered`
/// and `PromoteLayer` falls through to the in-Rust data path.
///
/// After Swift completes the cutover it MUST call
/// `rama_transparent_proxy_tcp_session_confirm_promoted` to
/// resolve the pending future. The promote callback must queue-hop that work;
/// it must not make the same-session call synchronously.
///
/// NULL `session` is allowed and ignored.
void rama_transparent_proxy_tcp_session_register_promote_callbacks(
    RamaTransparentProxyTcpSession* _Nullable session,
    RamaTransparentProxyTcpPromoteCallbacks callbacks
);

/// Swift → Rust ACK for an in-flight
/// `PromoteHandle::into_passthrough` cutover.
///
/// `status` is one of:
///   * `RAMA_PROMOTE_CONFIRM_OK` — Rust drops its ingress
///     sender so the service sees EOF after draining in-flight
///     bytes, then `into_passthrough` resolves with `Ok(())`.
///   * `RAMA_PROMOTE_CONFIRM_FAILED` — surfaces as
///     `PromoteError::SwiftCutoverFailed { reason }`. The in-Rust
///     data path keeps running unchanged.
///
/// `reason_ptr` / `reason_len` carry an optional UTF-8 reason
/// for the `FAILED` case. Pass `(NULL, 0)` for none.
/// `reason_*` is borrowed for the call's duration.
///
/// Calling without a pending promote (e.g. before any service
/// ran `into_passthrough`, or after a previous confirm) is a
/// no-op. NULL `session` is allowed and ignored.
void rama_transparent_proxy_tcp_session_confirm_promoted(
    RamaTransparentProxyTcpSession* _Nullable session,
    RamaPromoteConfirmStatus status,
    const char* _Nullable reason_ptr,
    size_t reason_len
);

// UDP flow lifecycle

/// Create a UDP session for one intercepted flow.
///
/// `meta` may be NULL (Rust will fall back to default UDP metadata).
/// Returns the merged Rust decision plus an optional session handle; a NULL
/// `engine` returns `RAMA_FLOW_ACTION_BLOCKED`. See
/// "UDP flows: what refusing or closing does to the app" in the Rust `tproxy`
/// module docs for what each action does to the app's socket.
RamaTransparentProxyUdpSessionResult rama_transparent_proxy_engine_new_udp_session(
    RamaTransparentProxyEngine* engine,
    const RamaTransparentProxyFlowMeta* _Nullable meta,
    RamaTransparentProxyUdpSessionCallbacks callbacks
);

RamaTransparentProxyUdpSessionResult rama_transparent_proxy_engine_new_udp_session_v2(
    RamaTransparentProxyEngine* engine,
    const RamaTransparentProxyFlowMeta* _Nullable meta,
    RamaTransparentProxyUdpSessionCallbacksV2 callbacks
);

/// Free a UDP session.
///
/// NULL is allowed and ignored.
void rama_transparent_proxy_udp_session_free(RamaTransparentProxyUdpSession* _Nullable session);

/// Deliver one client->server UDP datagram into Rust session.
///
/// `bytes` and `peer` are borrowed for duration of the call.
/// `peer.present = false` is allowed and is treated as "no peer
/// attribution"; in production every kernel-delivered datagram comes
/// with an endpoint.
/// Admission is nonblocking and lossy: a full channel, exhausted byte budget,
/// or paused session drops the datagram and emits sampled pressure telemetry.
/// A global-pressure probe reserves one datagram, not its whole read batch;
/// later datagrams require ordinary capacity and cannot bypass queued waiters.
void rama_transparent_proxy_udp_session_on_client_datagram(
    RamaTransparentProxyUdpSession* session,
    RamaBytesView bytes,
    RamaUdpPeerView peer
);

void rama_transparent_proxy_udp_session_on_client_datagram_v2(
    RamaTransparentProxyUdpSession* session,
    RamaBytesView bytes,
    RamaUdpPeerViewV2 peer
);

/// ACK completion of the Apple read associated with `probe_id`. An exact ACK
/// marks the read complete while preserving its charged admission credit until
/// the owning datagram is consumed, the flow closes, or the bounded delivery
/// grace expires. Zero and stale IDs are harmless no-ops and can never affect a
/// newer provisional coordinator credit. Call this only after the foreign read
/// callback completes, before submitting any datagram produced by that read;
/// never call it synchronously from `on_client_read_demand`.
void rama_transparent_proxy_udp_session_on_client_read_complete(
    RamaTransparentProxyUdpSession* session,
    uint64_t probe_id
);

/// Signal UDP flow closure from client side.
void rama_transparent_proxy_udp_session_on_client_close(RamaTransparentProxyUdpSession* session);

/// Activate a UDP session.
///
/// UDP egress is the handler's responsibility (one or more sockets,
/// pooled or per-flow, opened however the handler's service wants
/// using rama-udp / `tokio::net::UdpSocket` / anything else).
/// Subsequent calls are ignored.
void rama_transparent_proxy_udp_session_activate(
    RamaTransparentProxyUdpSession* session
);

// RAII

/// Free Rust-owned byte buffer returned over FFI.
void rama_owned_bytes_free(RamaBytesOwned bytes);

#pragma clang assume_nonnull end

#ifdef __cplusplus
}
#endif
