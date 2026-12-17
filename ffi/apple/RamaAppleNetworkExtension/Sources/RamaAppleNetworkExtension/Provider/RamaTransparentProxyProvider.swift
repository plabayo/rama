import Darwin
import Foundation
import NetworkExtension
import RamaAppleNEFFI

// MARK: - Closure-capture rules (DO NOT REMOVE THIS COMMENT BLOCK)
//
// Every closure that is *stored* by a long-lived owner — meaning the
// closure outlives the call site that constructed it — MUST capture
// the receiver weakly. The owners that store closures in this file:
//
//   * `TcpFlowLike` / `UdpFlowLike` implementations (real or mock)
//     hold `readData`, `writeData`, `readDatagrams`, `writeDatagrams`,
//     and `open` completion handlers in their internal callback
//     queues until either the kernel fires them or the flow itself
//     is destroyed.
//   * `NwConnectionLike` implementations hold `receive`, `send`,
//     and `stateUpdateHandler` closures the same way.
//   * The Rust engine's `TcpSessionCallbackBox` /
//     `UdpSessionCallbackBox` hold `onServerBytes`,
//     `onServerClosed`, `onClientReadDemand`, `onServerDatagram`,
//     `onCloseEgress` closures for the lifetime of the session
//     handle.
//   * `DispatchSource.makeTimerSource` and `DispatchWorkItem` hold
//     their handler closure until cancel or fire.
//   * `TcpWritePumpCore.doWrite`, `.onDrained`, `.onDrainedClose`,
//     and `.logHwm` are stored on the core for its entire lifetime.
//
// For every such closure, the pattern is:
//
//   x.someAsyncCall { [weak self] args in
//       guard let self else { return }
//       self.queue.async { [weak self] in
//           guard let self else { return }
//           …
//       }
//   }
//
// Both the outer closure AND any nested `queue.async` block inside
// it need `[weak self]`. Once you have `guard let self`, the captured
// `self` inside that scope is strong; an inner async block re-captures
// it strongly unless you write `[weak self]` again.
//
// Cautionary example: a single missing `[weak self]` on
// `TcpClientReadPump.requestReadLocked`'s `flow.readData` callback
// produced the cycle `pump → flow (let) → kernel callback queue →
// closure → pump`. ARC can't see it; code review missed it for
// months in production. The retain cycle leaked every intercepted
// flow's per-flow context graph until the kernel-side flow state
// machine wrapped up, which under stuck-peer conditions never
// happened promptly. Please keep the closure-capture rule above
// in mind when adding any new async surface.

enum FlowLogLevel: Equatable {
    case trace
    case debug
    case info
    case error
}

struct FlowLogMessage {
    let level: FlowLogLevel
    let text: String
    /// Optional privacy-safe marker for automated diagnostics. `text` always
    /// remains private because it can contain OS error descriptions.
    let publicText: String?

    init(level: FlowLogLevel, text: String, publicText: String? = nil) {
        self.level = level
        self.text = text
        self.publicText = publicText
    }
}

/// Network Extension entry point that delivered a UDP flow.
enum UdpFlowCallbackSource: String, Sendable {
    case modern
    case legacy
    case genericFallback = "generic-fallback"
}

/// Rama's policy result before it is mapped onto Network Extension's
/// callback Boolean.
enum UdpFlowHandlingDecision: String, Sendable {
    case passthrough
    case intercept
    case blocked

    /// `false` declines the flow so the transparent provider passes it through.
    var callbackReturnValue: Bool {
        self != .passthrough
    }
}

/// Framework-independent endpoint snapshot passed into Rama flow metadata.
struct EndpointHostPort: Equatable, Sendable, CustomStringConvertible {
    let host: String
    let port: UInt16

    var description: String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }
}

/// Mirror of Apple's `NEAppProxyFlowError` values used to classify callback errors.
///
/// Source of truth for the numeric enum values:
/// - Xcode SDK header:
///   `NetworkExtension.framework/Headers/NEAppProxyFlow.h`
/// - Apple enum docs:
///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code
private enum AppProxyFlowErrorCode: Int {
    /// The flow is not connected.
    ///
    /// We treat this as a normal teardown/disconnect signal in read/write callbacks.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorNotConnected = 1`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/notconnected
    case notConnected = 1

    /// The remote peer reset the flow.
    ///
    /// We treat this as an expected remote-close outcome, not a provider bug.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorPeerReset = 2`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/peerreset
    case peerReset = 2

    /// The remote peer is unreachable.
    ///
    /// This is a network-path/connectivity issue and remains worth surfacing at debug level.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorHostUnreachable = 3`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/hostunreachable
    case hostUnreachable = 3

    /// An invalid argument was passed to an `NEAppProxyFlow` method.
    ///
    /// This suggests a provider bug or incorrect API usage and should be treated as actionable.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorInvalidArgument = 4`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/invalidargument
    case invalidArgument = 4

    /// The flow was aborted.
    ///
    /// This can happen during shutdown, but when not already closing it may still indicate
    /// a noteworthy runtime interruption.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorAborted = 5`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/aborted
    case aborted = 5

    /// The flow was refused/disallowed.
    ///
    /// This is treated as an environment or policy failure rather than an expected disconnect.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorRefused = 6`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/refused
    case refused = 6

    /// The flow timed out.
    ///
    /// This is a network/runtime condition and remains visible at debug level.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorTimedOut = 7`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/timedout
    case timedOut = 7

    /// An internal NetworkExtension error occurred.
    ///
    /// This is not expected during normal flow teardown and should be treated as actionable.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorInternal = 8`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/internal
    case `internal` = 8

    /// A UDP datagram exceeded the socket receive window.
    ///
    /// This is an operational misuse/limit condition and is treated as actionable.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorDatagramTooLarge = 9`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/datagramtoolarge
    case datagramTooLarge = 9

    /// A second read was started while another read was still pending.
    ///
    /// This should not occur in our serialized read loops and therefore indicates a logic bug.
    ///
    /// Normative source:
    /// - SDK header: `NEAppProxyFlowErrorReadAlreadyPending = 10`
    /// - Apple symbol docs:
    ///   https://developer.apple.com/documentation/networkextension/neappproxyflowerror-swift.struct/code/readalreadypending
    case readAlreadyPending = 10
}

private let appProxyFlowErrorDomains: Set<String> = [
    "NEAppProxyFlowErrorDomain",
    "NEAppProxyErrorDomain",
]

private let expectedDisconnectPosixCodes: Set<Int32> = [
    ECONNABORTED,
    ECONNRESET,
    ENOTCONN,
    EPIPE,
]

/// POSIX errors we treat as **transient backpressure** when a write into
/// `NEAppProxyFlow.writeData` (or the egress `NWConnection.send`) fails.
///
/// Hitting these does NOT mean the flow is dead — Apple's per-flow NE kernel
/// buffer is temporarily full because the destination app drains slower than
/// upstream produces. The correct response is to back off briefly and retry
/// the same chunk, not to tear the flow down. Tearing down on the first
/// `ENOBUFS` is what surfaces large-h2-response downloads (`go mod download`,
/// large github / golang artifacts) as "random unrelated errors" mid-transfer.
private let transientWriteBackpressurePosixCodes: Set<Int32> = [
    ENOBUFS,
    EAGAIN,
    // EWOULDBLOCK aliases EAGAIN on macOS.
]

/// Returns true when `error` should make a writer pump retry the same chunk
/// after a short backoff instead of tearing the flow down.
func isTransientWriteBackpressure(_ error: Error) -> Bool {
    // NWError bridges to domain "Network.NWError", not NSPOSIXErrorDomain.
    // Inspect its typed case first so DNS/TLS errors with matching numeric
    // codes cannot accidentally enter the TCP backpressure retry loop.
    if let networkError = error as? NWError {
        guard case .posix(let code) = networkError else { return false }
        return transientWriteBackpressurePosixCodes.contains(code.rawValue)
    }
    let nsError = error as NSError
    return nsError.domain == NSPOSIXErrorDomain
        && transientWriteBackpressurePosixCodes.contains(Int32(clamping: nsError.code))
}

/// Initial / capped backoff delays (ms) for transient-error retry. Capped so
/// we keep retrying but at a bounded rate; the caller's natural drain cycle
/// is sub-second on a working flow, so 200 ms is plenty.
let writeRetryInitialDelayMs: Int = 5
let writeRetryMaxDelayMs: Int = 200

/// Memory budget (in bytes) each writer pump (TCP response and TCP egress)
/// keeps queued before it tells the Rust bridge to pause.
///
/// The byte budget is paired with `tcpWritePumpMaxPendingItems`. Bytes bound
/// payload storage while the item cap bounds `Data`, queue-entry, and dispatch
/// metadata when a producer emits pathologically small writes. Neither bound
/// replaces the other: a byte-only budget could retain one item per byte, and
/// a count-only budget would retain `N * max_chunk_size` payload bytes.
///
/// Default 256 KiB, two pumps per flow = 512 KiB worst-case per flow on
/// the write side. Smaller than it sounds: any actively backpressured flow
/// uses far less because Swift hands us chunks of 4–16 KiB on a typical
/// kernel read, so the pump pauses well before the byte cap. Handlers
/// that proxy bulk transfers with rare backpressure can raise this via
/// `RamaTransparentProxyConfig.tcp_write_pump_max_pending_bytes` for the
/// flows that benefit; the global default is sized for the common case
/// (many concurrent flows, modest per-flow throughput).
nonisolated(unsafe) var writePumpMaxPendingBytes: Int = 256 * 1024

/// Total non-empty chunks accepted by one TCP write pump, including queued,
/// dispatch-pending, in-flight, and transient-retry work. The normal 4–16 KiB
/// transport chunks reach the default byte cap after only 16–64 entries, so
/// this second bound is inactive on the ordinary path while preventing tiny
/// writes from manufacturing hundreds of thousands of retained objects.
let tcpWritePumpMaxPendingItems: Int = 256

/// Default drop-on-full item bound of one UDP kernel-write pump, matching
/// Rust's `DEFAULT_UDP_WRITE_PUMP_MAX_PENDING_ITEMS`. UDP is lossy by
/// definition, so the pump drops the newest datagram on overflow rather than
/// buffer without bound. The engine builder can change it per generation.
let udpWritePumpMaxPending: Int = 256
/// Default payload bytes retained by one UDP kernel-write pump, including the
/// in-flight datagram; matches Rust's `DEFAULT_UDP_WRITE_PUMP_MAX_PENDING_BYTES`.
let udpWritePumpMaxRetainedBytes: Int = 256 * 1024

// ── High-water telemetry thresholds ──────────────────────────────────────────

/// `pendingBytes` level at which a TCP write pump emits its first
/// high-water trace log. Set at 50 % of the cap so a memory spike is
/// visible in logs before backpressure kicks in, making it possible to
/// tie a spike to an exact flow from the log timestamp rather than
/// inferring it from a vmmap snapshot after the fact.
nonisolated(unsafe) var writePumpHwmLogThresholdBytes: Int = writePumpMaxPendingBytes / 2


/// Base grace after a flow reaches terminal before
/// Swift force-cancels its egress NWConnection. Applied when
/// `RamaTcpEgressConnectOptions.has_linger_close_ms`
/// is `false`; an explicit Rust-side `NwTcpConnectOptions.linger_close_timeout`
/// overrides this base. Session drain grace is at least the writer stall
/// allowance on both Rust-mediated and promoted paths. A local FIN does not
/// start this grace because the
/// opposite response half may remain quiet and legally resume later.
///
/// `var` for tests that need a short linger to keep ARC-leak-check
/// runtime bounded — same pattern as `defaultPathRecoveryMs`.
/// The terminal linger watchdog holds `connection` strongly until it fires;
/// tests that assert `weakConn == nil` after teardown need to clamp
/// this so the watchdog releases before the polling deadline.
nonisolated(unsafe) var defaultLingerCloseMs: UInt32 = 5_000

/// Default grace window after an abnormal egress-read stop. Applied when
/// `RamaTcpEgressConnectOptions.has_egress_eof_grace_ms` is `false`.
/// It bounds cleanup after a read error, a vanished Swift session, or Rust
/// dropping its egress consumer. Clean server→client EOF deliberately does
/// not arm it because a still-active upload may remain quiet and resume.
let defaultEgressEofGraceMs: UInt32 = 2_000

/// One recovery budget for every path-loss signal of an established flow, so
/// no signal cuts another's allowance short. `var` for tests.
nonisolated(unsafe) var defaultPathRecoveryMs: UInt32 = 15_000

/// Budget for an egress `NWConnection` in `.waiting(_)` *before* it
/// ever reaches `.ready` (path down at connect — boot, wake, VPN
/// transition). Fail fast instead of hanging the full connect timeout;
/// a few seconds, not instant, rides out a sub-second connect blip that
/// recovers to `.ready`. `var` for tests.
nonisolated(unsafe) var defaultEgressPreReadyWaitingBudgetMs: UInt32 = 3_000

/// Default per-UDP-flow idle watchdog in milliseconds; `0` disables it. Off by
/// default because closing a UDP flow ends the app's socket for good: a
/// connected socket gets `EPIPE`, an unconnected one `EINVAL` for every
/// destination, and the system opens no new flow for it. Quiet UDP flows are
/// instead reaped under flow pressure, after idle TCP flows. A configured engine
/// value replaces this one.
///
/// `var` for tests that need a short timeout to keep ARC-leak-check
/// runtime bounded — same pattern as `defaultLingerCloseMs`.
nonisolated(unsafe) var defaultUdpIdleTimeoutMs: UInt64 = 0

/// Idle (no-progress) reaper deadline for promoted-path TCP flows
/// (`TcpDirectForwarder`), in milliseconds. `0` disables the reaper.
///
/// The promoted path has NO in-Rust idle backstop: once a flow promotes, its
/// Rust service task drains to EOF and exits, so the engine's
/// `DEFAULT_TCP_IDLE_TIMEOUT` (15 min, byte-progress based) no longer applies.
/// Without this, an established promoted flow whose peer goes silent — yet
/// stays TCP-alive, so egress keepalive never fails it — pins its egress
/// `NWConnection`'s kernel nexus-flow slot indefinitely; enough of them
/// exhaust the extension's per-process NECP allocation and freeze ALL proxied
/// networking (`NECP_CLIENT_ACTION_ADD_FLOW … ENOMEM`).
///
/// Default 15 min mirrors the engine's `viaRust` idle timeout EXACTLY, so a
/// promoted flow is reaped on the same schedule it would have been before
/// promotion: this RESTORES PARITY, it does not add a more aggressive kill.
/// Like that timeout it keys on APP-byte progress, not TCP liveness — it
/// cannot distinguish a silently-dead peer from a genuinely idle-but-alive
/// one. Egress TCP keepalive (`applyTcpKeepalive`) is the precise dead-peer
/// detector; this is the coarse last-resort backstop for the alive-but-idle
/// remainder.
///
/// `var` so tests can shorten it to keep runtime bounded — same pattern as
/// `defaultLingerCloseMs` / `defaultUdpIdleTimeoutMs`.
nonisolated(unsafe) var defaultPromotedIdleTimeoutMs: UInt32 = 900_000

// ── Flow-pressure backstop (nexus-slot exhaustion) ───────────────────────────
//
// A macOS NE app-proxy provider has a per-process kernel nexus-flow allocation;
// each intercepted flow consumes a slot (the app's ingress NEAppProxyFlow plus
// our egress NWConnection). When `NECP_CLIENT_ACTION_ADD_FLOW` starts returning
// ENOMEM, ALL proxied networking stalls — a machine-wide freeze. Keepalive
// (dead peers, ~30s) and the idle reapers (wedged/idle flows, minutes) keep the
// steady-state population bounded, but a fast BURST of connections can approach
// the ceiling faster than those act. This is the burst backstop.
//
// Established-flow pressure policy (deliberately conservative — see the
// constraints it honours below):
//   * Triggered when the COMBINED live flow count (TCP + UDP — the nexus ceiling
//     is global across the flowswitch) crosses `…SoftCap` at admission time, on
//     BOTH TCP and UDP admission (a UDP burst can approach the ceiling too).
//   * This reaper never refuses or delays a new flow: the new flow is admitted;
//     the reap (async, off the delivery thread) frees room for SUBSEQUENT flows.
//     A burst of triggers is coalesced (`pressureReapSlot`) into one scan,
//     victims still tearing down stay excluded and count as gone (so triggers
//     in that window select nothing twice), and after a scan finds nothing
//     idle past the floor, rescans are skipped until the closest flow could
//     possibly cross it (bounded to 250ms–5s) — under a churn burst the
//     registry is not re-sorted per admission.
//     Separate TCP start admission caps below may still reject pre-ready egress
//     starts before another expensive `NWConnection.start` is added.
//   * NEVER touches an active or recently-active flow: only flows idle past
//     `…IdleFloorMs` are eligible, evicted oldest-idle first (LRU) down to
//     `…LowWater` for hysteresis. There is intentionally NO activity-blind
//     eviction: under genuine all-active saturation we admit and log (once per
//     episode) rather than reset a live connection — the SoftCap margin below
//     the ceiling is the cushion for that (rare) case.
//   * Mode-agnostic eviction: BOTH `viaRust` and `.promoted` flows are evictable
//     (both bump `lastActivityAt` from their read and write pumps, so the
//     idle-floor check excludes an actively-transferring flow of either mode).
//   * Idle TCP flows go first, then idle UDP flows, each oldest-idle first and
//     with the same idle floor. An evicted TCP connection can be re-established
//     by the app; an evicted UDP flow is the app's socket, dead for every
//     destination. UDP has no idle timer by default, so this is what bounds a
//     quiet UDP population. (The Rust engine's `DEFAULT_TCP_IDLE_TIMEOUT` and
//     the promoted maintenance reaper remain the slower per-mode hygiene
//     backstops; this is the fast, global one.)
//
// The kernel ceiling is undocumented (~600 live flows observed). Calibrate
// these margins with on-device burst and soak workloads. A zero soft cap
// disables the soft backstop. Startup publishes the controls under one lock;
// the byte and datagram paths do not read them.
private struct FlowPressureDefaults {
    var softCap: UInt32 = 450
    var lowWater: UInt32 = 350
    var idleFloorMs: UInt32 = 120_000
    var hardCap: UInt32 = 500
}

private let flowPressureDefaults = Locked(FlowPressureDefaults())

var defaultFlowPressureSoftCap: UInt32 {
    get { flowPressureDefaults.withLock { $0.softCap } }
    set { flowPressureDefaults.withLock { $0.softCap = newValue } }
}

var defaultFlowPressureLowWater: UInt32 {
    get { flowPressureDefaults.withLock { $0.lowWater } }
    set { flowPressureDefaults.withLock { $0.lowWater = newValue } }
}

var defaultFlowPressureIdleFloorMs: UInt32 {
    get { flowPressureDefaults.withLock { $0.idleFloorMs } }
    set { flowPressureDefaults.withLock { $0.idleFloorMs = newValue } }
}

var defaultLiveFlowHardCap: UInt32 {
    get { flowPressureDefaults.withLock { $0.hardCap } }
    set { flowPressureDefaults.withLock { $0.hardCap = newValue } }
}

private func setFlowPressureDefaults(
    softCap: UInt32, lowWater: UInt32, idleFloorMs: UInt32,
    hardCap: UInt32
) {
    flowPressureDefaults.withLock { defaults in
        defaults.softCap = softCap
        defaults.lowWater = lowWater
        defaults.idleFloorMs = idleFloorMs
        defaults.hardCap = hardCap
    }
}

/// Keep an enabled pressure-reaper trigger at or below an enabled admission
/// ceiling. Otherwise a hard-cap refusal can wake the reaper while registered
/// occupancy is still below its trigger, making the wake an unconditional
/// no-op. Zero retains its documented meaning on either side: a zero soft cap
/// disables reaping, while a zero hard cap leaves admission unbounded.
func normalizedFlowPressureSoftCap(softCap: UInt32, hardCap: UInt32) -> UInt32 {
    guard softCap > 0, hardCap > 0 else { return softCap }
    return min(softCap, hardCap)
}

/// Keep the latency/timeout pressure threshold reachable below an enabled
/// in-flight admission ceiling. Zero preserves its documented disable meaning
/// for either threshold.
func normalizedTcpStartSoftCap(softCap: UInt32, hardCap: UInt32) -> UInt32 {
    guard softCap > 0, hardCap > 0 else { return softCap }
    return min(softCap, hardCap)
}

/// Keep an enabled reaper's target strictly below its trigger. This guarantees
/// at least one slot of hysteresis; deployments that want a larger batch gap
/// configure a lower target. A cap of one has the sole meaningful target zero.
/// A zero soft cap disables pressure reaping, so its unused target is preserved.
func normalizedFlowPressureLowWater(softCap: UInt32, lowWater: UInt32) -> UInt32 {
    guard softCap > 0 else { return lowWater }
    return min(lowWater, softCap - 1)
}

/// Hard cap on egress `NWConnection.start` calls that have not reached
/// `.ready` yet. This is the admission-side circuit breaker: every pre-ready
/// egress connection is exactly the expensive NECP handler population that
/// makes the next `nw_connection_start` slower, so once this cap is full we
/// refuse newly-claimed intercepted flows — declined to the direct route, or
/// blocked, per `defaultFlowRefusalPassthrough` — instead of adding another
/// stalled start. `0` disables hard admission refusal.
nonisolated(unsafe) var defaultTcpStartInFlightHardCap: UInt32 = 128

/// When the provider declines a TCP flow for its OWN reasons — the start hard cap /
/// latency breaker tripping, or the engine handing back an intercept decision
/// without a session — hand the flow to the kernel untouched (fail open) instead
/// of blocking it (fail closed). `true` (Passthrough) is the default, mirroring
/// the Rust `FlowRefusalAction` default: these are capacity refusals, and the
/// direct route the flow declines onto is the same one every policy-passthrough
/// flow already takes. Blocking turns transient overload into hard connect
/// errors machine-wide, whose retry storms feed the overload. A strict-posture
/// deployment opts into that via
/// `TransparentProxyConfig::with_flow_refusal_action(Block)`. The chosen action
/// is logged at each decision site regardless.
nonisolated(unsafe) var defaultFlowRefusalPassthrough: Bool = true

/// UDP refusal action for engine-less paths and tests, independent of
/// `defaultFlowRefusalPassthrough`. `false` (Block) is the default, mirroring
/// Rust's `TransparentProxyConfig::udp_flow_refusal_action`: declining a UDP
/// flow can panic the kernel. Production reads the Rust config.
nonisolated(unsafe) var defaultUdpFlowRefusalPassthrough: Bool = false

/// Softer pre-ready pressure level used by the latency breaker. A slow
/// start-to-ready window opens the breaker, but admission refusal only begins
/// once there is also real pre-ready pressure at/above this cap. That avoids
/// treating one slow cellular/VPN connect as global overload. `0` disables
/// latency-breaker admission refusal (the hard cap above still applies).
nonisolated(unsafe) var defaultTcpStartInFlightSoftCap: UInt32 = 64

/// Start-to-ready latency threshold for the breaker, in milliseconds. The core
/// tracks a rolling window of recent egress starts; if p95 crosses this
/// threshold while pre-ready pressure is present, it opens the breaker and
/// begins shedding new intercepted starts at the soft cap. Evaluated on
/// completion, on admission at/over the soft cap (ahead of the hard-cap
/// check), and on the maintenance tick, so the admission that brings pressure
/// onto an already-slow window opens it rather than the next completion. The
/// window is completed starts only; see `TcpOverloadState.percentile`.
nonisolated(unsafe) var defaultTcpStartLatencyBreakerP95Ms: UInt32 = 1_500

/// Close threshold for the start-latency breaker. Once p95 drops below this
/// and in-flight starts are below the soft cap, admission returns to normal.
nonisolated(unsafe) var defaultTcpStartLatencyBreakerCloseP95Ms: UInt32 = 500

/// Connect-timeout clamp once pre-ready pressure reaches the soft cap. The
/// normal Rust-provided/default timeout is useful at low load, but under an
/// overload spiral long pre-ready waits keep expensive NECP handlers alive and
/// make every subsequent start slower. This clamp bounds that residency while
/// still allowing a few seconds for transient path recovery.
nonisolated(unsafe) var defaultTcpPressureConnectTimeoutMs: UInt32 = 5_000

/// Stricter connect-timeout clamp while the latency breaker is open.
nonisolated(unsafe) var defaultTcpBreakerConnectTimeoutMs: UInt32 = 3_000

// ── Per-pump lifecycle / state enums ─────────────────────────────────────────

/// Queue-confined phase for read pumps.  Three `Bool` fields
/// (`readPending`/`receiving`, `paused`, `closed`) encoded the same
/// information; the compiler now enforces that only one branch is live
/// at a time.
enum ReadPumpPhase {
    /// Idle — ready to schedule the next read when asked.
    case open
    /// A `readData` or `connection.receive` call is in flight.
    case reading
    /// Rust signalled backpressure; waiting for `resume()`.
    case paused
    /// Terminal — no further transitions.
    case closed
}

/// Queue-confined lifecycle for TCP write pumps.  Replaces the pair of
/// `opened: Bool` + `closeRequested: Bool` flags so the compiler can
/// reason about valid transitions instead of scattered boolean checks.
enum WritePumpLifecycle {
    /// `markOpened()` has not yet been called; chunks are queued but
    /// `flushLocked` will not start a write until we transition.
    case pending
    /// Opened and accepting new chunks.
    case open
    /// `closeWhenDrained()` called; pump drains the queue then signals
    /// the FIN / `onDrainedClose` completion.
    case draining
}

/// Error a blocked or refused flow is closed with. For UDP this ends the app's
/// socket; see "UDP flows: what refusing or closing does to the app" in the
/// Rust `tproxy` module docs.
func blockedFlowError() -> NSError {
    NSError(
        domain: "NEAppProxyFlowErrorDomain",
        code: AppProxyFlowErrorCode.refused.rawValue,
        userInfo: [
            NSLocalizedDescriptionKey: "Flow blocked by transparent proxy policy",
            NSLocalizedFailureReasonErrorKey:
                "The transparent proxy policy rejected this flow.",
        ]
    )
}

/// Pressure eviction closes with an error, not cleanly, so an app blocked in
/// `recv` on an evicted UDP socket wakes instead of waiting forever.
func pressureEvictedFlowError() -> NSError {
    NSError(
        domain: "rama.tproxy.pressure-evicted", code: Int(ECONNABORTED),
        userInfo: [
            NSLocalizedDescriptionKey:
                "idle flow evicted under nexus-flow pressure; flow force-dropped"
        ])
}

func tcpUpstreamUnavailableError() -> NSError {
    NSError(
        domain: "NEAppProxyFlowErrorDomain",
        code: AppProxyFlowErrorCode.refused.rawValue,
        userInfo: [
            NSLocalizedDescriptionKey: "TCP upstream connection failed",
            NSLocalizedFailureReasonErrorKey:
                "The transparent proxy could not establish the outbound TCP connection.",
        ]
    )
}

/// Minimal read surface the client read pump needs. Abstracts
/// `NEAppProxyTCPFlow` so the pump can be driven by a mock flow in
/// unit tests — without it, the pump is only reachable through a
/// real Apple-internal flow object that can't be subclassed.
/// `@Sendable` on the completion handler matches Apple's declared
/// signature so Swift 6 strict-concurrency mode accepts the
/// conformance.
protocol TcpFlowReadable: AnyObject, Sendable {
    func readData(completionHandler: @escaping @Sendable (Data?, Error?) -> Void)
}
extension NEAppProxyTCPFlow: TcpFlowReadable {}

/// Routing decision when the client read pump terminates. Splitting
/// the natural-EOF path from the hard-error path is the dispatcher's
/// load-bearing distinction: natural EOF must defer write-side
/// teardown to the writer pump's drain so queued response bytes
/// reach the originating app, while a hard error tears the whole
/// flow down immediately.
///
/// Pulled out of the dispatcher's closure graph so the routing
/// decision is a single, testable surface — the alternative is an
/// inline `if let` deep inside `handleTcpFlow`, where a future edit
/// can silently swap branches and only surface in production
/// stress as the close-reason histogram regressing.
struct TcpReadTerminal: Sendable {
    let onNaturalEof: @Sendable () -> Void
    let onHardError: @Sendable (Error) -> Void

    func dispatch(_ readError: Error?) {
        if let err = readError {
            onHardError(err)
        } else {
            onNaturalEof()
        }
    }
}

/// Classify a `NEAppProxyFlow` callback error into an expected
/// disconnect vs. an actionable failure. Codes come from
/// `NEAppProxyFlow.h`; disconnect-like outcomes log at `trace` so
/// they don't drown out genuine provider faults.
func classifyFlowCallbackError(
    _ error: Error,
    operation: String,
    isClosing: Bool = false
) -> FlowLogMessage {
    let nsError = error as NSError
    let detail =
        "domain=\(nsError.domain) code=\(nsError.code) description=\(nsError.localizedDescription)"
    let operationToken = operation.replacingOccurrences(of: " ", with: "_")

    if appProxyFlowErrorDomains.contains(nsError.domain),
        let code = AppProxyFlowErrorCode(rawValue: nsError.code)
    {
        switch code {
        case .notConnected:
            let reason =
                isClosing ? "normal flow shutdown already in progress" : "flow already disconnected"
            return FlowLogMessage(
                level: .trace,
                text: "\(operation) ended during \(reason): \(detail)"
            )
        case .peerReset:
            return FlowLogMessage(
                level: .trace,
                text: "\(operation) ended after peer reset the flow: \(detail)"
            )
        case .aborted:
            let level: FlowLogLevel = isClosing ? .trace : .debug
            let reason =
                isClosing ? "flow shutdown already in progress" : "flow was aborted by the system"
            return FlowLogMessage(
                level: level,
                text: "\(operation) ended because \(reason): \(detail)"
            )
        case .hostUnreachable, .refused, .timedOut:
            return FlowLogMessage(
                level: .debug,
                text: "\(operation) failed because the network path was unavailable: \(detail)"
            )
        case .invalidArgument, .internal, .datagramTooLarge, .readAlreadyPending:
            return FlowLogMessage(
                level: .error,
                text: "\(operation) failed with an unexpected provider/runtime error: \(detail)",
                publicText:
                    "flow_callback_error operation=\(operationToken) classification=unexpected_provider_runtime"
            )
        }
    }

    if nsError.domain == NSPOSIXErrorDomain,
        expectedDisconnectPosixCodes.contains(Int32(nsError.code))
    {
        let reason = isClosing ? "normal flow shutdown already in progress" : "peer disconnected"
        return FlowLogMessage(
            level: .trace,
            text: "\(operation) ended during \(reason): \(detail)"
        )
    }

    return FlowLogMessage(
        level: .debug,
        text: "\(operation) failed with an unclassified callback error: \(detail)"
    )
}

/// Async-write surface the writer pump needs. `NEAppProxyTCPFlow`
/// already conforms structurally; abstracting via a protocol lets
/// unit tests drive the pump with a stub that simulates kernel-buffer
/// stalls without an actual NE flow. The completion handler is
/// `@Sendable` to match Apple's declared signature so Swift 6
/// strict-concurrency mode accepts the conformance.
protocol TcpFlowWritable: AnyObject, Sendable {
    func write(_ data: Data, withCompletionHandler: @escaping @Sendable (Error?) -> Void)
}
extension NEAppProxyTCPFlow: TcpFlowWritable {}

/// Full surface the per-flow TCP state machine needs from a flow:
/// the read + write halves (`TcpFlowReadable` + `TcpFlowWritable`),
/// plus the lifecycle methods `open` / `closeReadWithError` /
/// `closeWriteWithError`, plus a hook for applying NEFlowMetaData
/// onto egress NWParameters. Apple's `NEAppProxyTCPFlow` conforms
/// trivially; tests pass a `MockTcpFlow` that captures every call
/// for assertion. Existence of this protocol is what lets
/// `TransparentProxyCore.handleTcpFlow` be generic over flow type
/// — and therefore unit-testable end-to-end without a live system
/// extension.
protocol TcpFlowLike: TcpFlowReadable, TcpFlowWritable, AnyObject {
    func open(
        withLocalEndpoint localEndpoint: NWHostEndpoint?,
        completionHandler: @escaping @Sendable (Error?) -> Void
    )
    func closeReadWithError(_ error: Error?)
    func closeWriteWithError(_ error: Error?)
    /// Stamp the intercepted flow's NEFlowMetaData (source app identifier,
    /// audit token, …) onto genuine native Network.framework parameters.
    /// The public C overload is available on all supported macOS versions;
    /// unlike the Swift NWParameters overload it needs no wrapper conversion.
    func applyMetadata(to params: nw_parameters_t)
    /// Interface the app bound its socket to, nil when unbound.
    /// Conformance lives in FlowInterfaceMeta.swift (needs Network).
    var boundInterface: nw_interface_t? { get }
}

extension NEAppProxyTCPFlow: @unchecked @retroactive Sendable {}
extension NEAppProxyTCPFlow: TcpFlowLike {
    func applyMetadata(to params: nw_parameters_t) {
        setMetadata(params)
    }
}

/// Async-read surface the UDP read pump needs. Mirror of
/// `TcpFlowReadable` for the datagram path. `[NWEndpoint]?` tracks
/// the per-datagram source so `sentBy:` on a corresponding write
/// echoes back to the same peer.
protocol UdpFlowReadable: AnyObject, Sendable {
    func readDatagrams(
        completionHandler: @escaping @Sendable ([Data]?, [NWEndpoint]?, Error?) -> Void
    )
}
extension NEAppProxyUDPFlow: UdpFlowReadable {}

/// Async-write surface the UDP writer pump needs.
protocol UdpFlowWritable: AnyObject, Sendable {
    func writeDatagrams(
        _ datagrams: [Data],
        sentBy remoteEndpoints: [NWEndpoint],
        completionHandler: @escaping @Sendable (Error?) -> Void
    )
}
extension NEAppProxyUDPFlow: UdpFlowWritable {}

/// Full surface the per-flow UDP state machine needs from a flow.
/// Symmetric to `TcpFlowLike`: read + write halves plus the
/// open/close lifecycle and the metadata stamping hook.
protocol UdpFlowLike: UdpFlowReadable, UdpFlowWritable, AnyObject {
    func open(
        withLocalEndpoint localEndpoint: NWHostEndpoint?,
        completionHandler: @escaping @Sendable (Error?) -> Void
    )
    func closeReadWithError(_ error: Error?)
    func closeWriteWithError(_ error: Error?)
}

extension NEAppProxyUDPFlow: @unchecked @retroactive Sendable {}
extension NEAppProxyUDPFlow: UdpFlowLike {}

/// Cross-thread state of `TcpClientWritePump`. Reachable only via
/// `Locked.withLock` so the closed-flag / byte-budget / drain-signal
/// triple is always read and updated as one consistent snapshot.
struct TcpWriterState {
    var closed: Bool = false
    /// Sum of bytes currently queued OR in-flight on the writer.
    /// Source of truth for backpressure decisions.
    var pendingBytes: Int = 0
    /// Number of accepted non-empty chunks currently dispatch-pending, queued,
    /// in-flight, or retained for transient retry. Charged over the same
    /// lifetime as `pendingBytes` so the asynchronous handoff itself is bounded.
    var pendingItems: Int = 0
    /// Exact byte count whose TCP retry is parked behind the process-wide
    /// writer envelope. A precharged grant must only satisfy this same retry.
    var aggregateWaitExpectedBytes: Int?
    var aggregateWaiter: WriterMemoryWaiter?
    var aggregateGrant: WriterMemoryGrant?
    /// Set when an `enqueue` returned `.paused`. We fire `onDrained`
    /// on the first removal that leaves headroom under both caps, then clear —
    /// edge-triggered so we never spam Rust with redundant drain signals while
    /// the queue churns at either cap.
    var pausedSignaled: Bool = false
    /// All-time peak of `pendingBytes` for this pump instance. Updated
    /// atomically under the lock; telemetry logs only its first threshold
    /// crossing so a byte-at-a-time producer cannot amplify logging.
    var pendingBytesHwm: Int = 0
}

/// Sendable wrapper for Apple's provider-start completion while it is
/// captured by the settings callback.
///
/// Invocation is deliberately unsynchronised: the caller must leave all
/// lifecycle locks and group leases before entering this external callback,
/// which is allowed to synchronously re-enter provider teardown.
private final class ProviderStartCompletion: @unchecked Sendable {
    private let body: (Error?) -> Void

    init(_ body: @escaping (Error?) -> Void) {
        self.body = body
    }

    func callAsFunction(_ error: Error?) {
        body(error)
    }
}

/// The engine owns its writer. Keep only a weak link back to the provider.
/// Generation admission protects settings submission against concurrent detach.
private final class RuleTarget: @unchecked Sendable {
    private weak var provider: RamaTransparentProxyProvider?
    private let generation: UInt64
    private let startup: RamaTransparentProxyConfigBridge

    init(_ provider: RamaTransparentProxyProvider, generation: UInt64,
         startup: RamaTransparentProxyConfigBridge) {
        self.provider = provider
        self.generation = generation
        self.startup = startup
    }

    func apply(_ rules: [RamaTransparentProxyRuleBridge], _ done: RuleUpdateCompletion) {
        guard let provider else {
            done.finish("provider released")
            return
        }
        let core = provider.core
        var replacement = startup
        replacement.rules = rules
        do {
            let settings = try RamaTransparentProxyProvider.replacementSettings(from: replacement)
            let admitted = core.withActiveEngineGeneration(generation) {
                provider.setTunnelNetworkSettings(settings) { [generation] error in
                    // Even a synchronous completion must leave the admission
                    // lease before checking the generation again.
                    let message = error.map { String(describing: $0 as NSError) }
                    DispatchQueue.global().async {
                        let current = core.withActiveEngineGeneration(generation) {}
                        done.finish(current ? message : "provider stopped or replaced")
                    }
                }
            }
            if !admitted { done.finish("provider stopped or replaced") }
        } catch {
            done.finish(error.localizedDescription)
        }
    }
}

public final class RamaTransparentProxyProvider: NETransparentProxyProvider {
    /// The Apple-framework-free state machine, engine handle, and
    /// per-flow registration maps live here. This subclass exists
    /// only because the system extension runtime requires a
    /// `NETransparentProxyProvider` to instantiate; every override
    /// below is a thin delegation onto the core (plus the
    /// Apple-framework calls that can't move out of the subclass,
    /// like `setTunnelNetworkSettings` and the metadata extraction
    /// from `NEFlowMetaData`).
    let core = TransparentProxyCore()

    public override func startProxy(
        options: [String: Any]?, completionHandler: @escaping (Error?) -> Void
    ) {
        let storageDir = Self.defaultRustStorageDirectory()?.path
        RamaLog.info("startProxy called pid=\(ProcessInfo.processInfo.processIdentifier)")
        guard RamaTransparentProxyEngineHandle.initialize(storageDir: storageDir, appGroupDir: nil)
        else {
            RamaLog.error(
                "initialize() returned false — rust tracing or allocator init failed; "
                + "pid=\(ProcessInfo.processInfo.processIdentifier) "
                + "storageDir=\(storageDir ?? "<nil>")"
            )
            let error = NSError(
                domain: "RamaTransparentProxy.Startup",
                code: 1,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "rust initialization failed before provider startup completed",
                    NSLocalizedFailureReasonErrorKey:
                        "rama_transparent_proxy_initialize returned false",
                    NSLocalizedRecoverySuggestionErrorKey:
                        "Inspect extension bootstrap logs for entitlement, protected-storage, or Rust startup failures.",
                    "storageDir": storageDir ?? NSNull(),
                    "startupStage": "initialize",
                ]
            )
            completionHandler(error)
            return
        }
        core.logLifecycle("extension startProxy")

        let engineConfigJson = Self.engineConfigJson(
            protocolConfiguration: self.protocolConfiguration as? NETunnelProviderProtocol,
            startOptions: options
        )
        if let engineConfigJson {
            core.logLifecycle("engine config json bytes=\(engineConfigJson.count)")
        }
        guard let engine = RamaTransparentProxyEngineHandle(engineConfigJson: engineConfigJson)
        else {
            core.logLifecycleError("engine creation error")
            completionHandler(
                NSError(
                    domain: "org.ramaproxy.example.tproxy.engine",
                    code: 1,
                    userInfo: [
                        NSLocalizedDescriptionKey: "Failed to create transparent proxy engine"
                    ]
                )
            )
            return
        }
        guard let startup = engine.config() else {
            core.logLifecycleError("failed to get transparent proxy config from rust")
            // The core is deliberately not attached until configuration is
            // installed. Stop this locally-owned engine because Apple does
            // not compensate a failed `startProxy` with `stopProxy`.
            engine.stop(reason: 0)
            let error = NSError(
                domain: "RamaTransparentProxy.Startup",
                code: 2,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "rust startup configuration could not be loaded",
                    NSLocalizedFailureReasonErrorKey:
                        "rama_transparent_proxy_get_config returned nil",
                    NSLocalizedRecoverySuggestionErrorKey:
                        "Inspect extension bootstrap logs for Rust-side configuration or secret-loading failures.",
                    "storageDir": storageDir ?? NSNull(),
                    "startupStage": "config",
                ]
            )
            completionHandler(error)
            return
        }

        let runtimePolicy = Self.makeRuntimePolicy(from: startup) { [core] msg in
            core.logLifecycle(msg)
        }
        // Publish the engine and its fully-built policy in one core transaction.
        // No maintenance task or flow callback can observe a partial config.
        let engineGeneration = core.attachEngine(engine, runtimePolicy: runtimePolicy)
        core.logLifecycle("engine created")

        let settings = Self.buildNetworkSettings(
            from: startup,
            logInfo: { [core] msg in core.logInfo(msg) },
            logError: { [core] msg in core.logError(msg) }
        )

        let completion = ProviderStartCompletion(completionHandler)
        let target = RuleTarget(self, generation: engineGeneration, startup: startup)
        setTunnelNetworkSettings(settings) { [weak engine, core, completion] error in
            if let error {
                if core.detachEngine(ifGeneration: engineGeneration, reason: 0) {
                    core.logLifecycleError("setTunnelNetworkSettings error: \(error)")
                    // Apple won't compensate via `stopProxy`, so the current
                    // failed start must tear down its own engine locally.
                    completion(error)
                } else {
                    completion(Self.supersededStartError())
                }
                return
            }
            engine?.installRuleWriter(NetworkRuleWriter { rules, done in
                DispatchQueue.global().async { target.apply(rules, done) }
            })
            Self.completeStartAfterSettingsSuccess(
                core: core,
                engineGeneration: engineGeneration
            ) { error in
                completion(error)
            }
        }
    }

    /// Linearise a successful settings callback against engine replacement,
    /// then notify Apple only after the lifecycle-group lease has been left.
    /// The external completion may synchronously call back into `stopProxy`.
    internal static func completeStartAfterSettingsSuccess(
        core: TransparentProxyCore,
        engineGeneration: UInt64,
        completion: (Error?) -> Void
    ) {
        let completed = core.withActiveEngineGeneration(engineGeneration) {
            core.logLifecycle("setTunnelNetworkSettings ok")
        }
        completion(completed ? nil : supersededStartError())
    }

    private static func supersededStartError() -> NSError {
        NSError(
            domain: "RamaTransparentProxy.Startup",
            code: 3,
            userInfo: [
                NSLocalizedDescriptionKey:
                    "transparent proxy start was stopped or superseded before settings completed"
            ])
    }

    public override func stopProxy(
        with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
    ) {
        core.logLifecycle("extension stopProxy reason=\(reason.rawValue)")
        core.detachEngine(reason: Int32(reason.rawValue))
        completionHandler()
    }

    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)? = nil
    ) {
        core.handleAppMessage(messageData, completionHandler: completionHandler)
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        core.handleSystemSleep(completion: completionHandler)
    }

    public override func wake() {
        core.handleSystemWake()
    }

    public override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        // The adapter has one Apple-specific job here: extract the
        // NEFlowMetaData snapshot (and, for UDP, the callback-provided
        // initial remote endpoint) before handing the flow to the
        // core. Once the metadata is a plain struct the core's
        // per-flow handler is generic over `TcpFlowLike` /
        // `UdpFlowLike`, so the same code path is reused verbatim by
        // unit tests that pass in a mock flow.
        if let tcp = flow as? NEAppProxyTCPFlow {
            let meta = Self.tcpMeta(flow: tcp)
            return core.handleTcpFlow(tcp, meta: meta)
        }
        if let udp = flow as? NEAppProxyUDPFlow {
            // The designated UDP callbacks below supply the intended remote
            // endpoint. This generic fallback deliberately does not inspect
            // NEAppProxyUDPFlow via KVC: that object has no public remote
            // endpoint property on the modern API.
            return handleNewUdpFlow(
                udp,
                callback: .genericFallback,
                remoteEndpoint: nil,
                localEndpoint: Self.udpLocalEndpoint(flow: udp)
            )
        }
        core.logDebug("handleNewFlow unsupported type=\(String(describing: type(of: flow)))")
        return false
    }

    /// Deprecated NetworkExtension UDP entry point retained for supported
    /// macOS releases before 15.
    @available(macOS, deprecated: 15.0, message: "Use NEAppProxyUDPFlowHandling")
    public override func handleNewUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteEndpoint remoteEndpoint: NWEndpoint
    ) -> Bool {
        handleNewUdpFlow(
            flow,
            callback: .legacy,
            remoteEndpoint: Self.endpointHostPort(remoteEndpoint),
            localEndpoint: Self.udpLocalEndpoint(flow: flow)
        )
    }

    /// Shared policy path for the modern and legacy UDP callbacks. Endpoint
    /// conversion happens at the typed framework boundary; metadata creation,
    /// Rama policy invocation, decision logging, and Bool mapping happen here
    /// exactly once so the callbacks cannot drift apart.
    internal func handleNewUdpFlow(
        _ flow: NEAppProxyUDPFlow,
        callback: UdpFlowCallbackSource,
        remoteEndpoint: EndpointHostPort?,
        localEndpoint: EndpointHostPort?
    ) -> Bool {
        let meta = Self.udpMeta(
            flow: flow,
            remoteEndpoint: remoteEndpoint,
            localEndpoint: localEndpoint
        )
        let decision = core.handleUdpFlowDecision(flow, meta: meta)
        return Self.finishUdpCallback(
            callback: callback,
            remoteEndpoint: remoteEndpoint,
            sourceAppSigningIdentifier: meta.sourceAppSigningIdentifier,
            decision: decision,
            logDebug: { publicMessage, privateMetadata in
                RamaLog.debug(publicMessage, privateMetadata: privateMetadata)
            }
        )
    }

    /// One decision-to-Bool mapping and one structured log shape for every
    /// UDP callback generation. Kept pure/injectable for unit tests.
    internal static func finishUdpCallback(
        callback: UdpFlowCallbackSource,
        remoteEndpoint: EndpointHostPort?,
        sourceAppSigningIdentifier: String?,
        decision: UdpFlowHandlingDecision,
        logDebug: (_ publicMessage: String, _ privateMetadata: String) -> Void
    ) -> Bool {
        let callbackReturn = decision.callbackReturnValue
        // Callback/decision/callback-return are stable public counters and
        // routing evidence. Source-app identity and destination are flow
        // metadata and must remain private.
        logDebug(
            "udp_callback=\(callback.rawValue) rama_decision=\(decision.rawValue) callback_return=\(callbackReturn)",
            "source_app=\(sourceAppSigningIdentifier ?? "<missing>") "
                + "initial_remote=\(remoteEndpoint?.description ?? "<unsupported-or-missing>")"
        )
        return callbackReturn
    }

    /// A live update must never silently omit an invalid exclusion or inclusion.
    internal static func replacementSettings(from config: RamaTransparentProxyConfigBridge)
        throws -> NETransparentProxyNetworkSettings
    {
        for (index, rule) in config.rules.enumerated() {
            if rule.remotePort == 53
                || (rule.remoteNetwork == nil && rule.remotePrefix != nil)
                || (rule.localNetwork == nil && rule.localPrefix != nil)
            {
                throw NSError(domain: "RamaTransparentProxy.Rules", code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "invalid network rule[\(index)]"])
            }
        }
        var failure: String?
        let settings = buildNetworkSettings(from: config, logError: { failure = $0 })
        if let failure {
            throw NSError(domain: "RamaTransparentProxy.Rules", code: 1,
                userInfo: [NSLocalizedDescriptionKey: failure])
        }
        return settings
    }

    /// Translate a transparent-proxy config (tunnel address +
    /// list of rules) into the `NETransparentProxyNetworkSettings`
    /// that `startProxy` hands to `setTunnelNetworkSettings`.
    ///
    /// Pure with respect to its inputs except for the two log
    /// callbacks — extracted out of `startProxy` so the
    /// rule-iteration loop (which is where most validation
    /// edge cases live) can be exercised under unit tests
    /// without standing up an Apple-runtime `NETransparentProxyProvider`.
    /// Rules that `makeNetworkRules` rejects are logged via
    /// `logError` and skipped; every other rule contributes one
    /// or more entries to `includedNetworkRules` / `excludedNetworkRules`.
    /// `excludedNetworkRules` is left `nil` (not `[]`) when no
    /// exclude rules survive, matching Apple's documented
    /// "absent" sentinel.
    internal static func buildNetworkSettings(
        from config: RamaTransparentProxyConfigBridge,
        logInfo: (String) -> Void = { _ in },
        logError: (String) -> Void = { _ in }
    ) -> NETransparentProxyNetworkSettings {
        let settings = NETransparentProxyNetworkSettings(
            tunnelRemoteAddress: config.tunnelRemoteAddress
        )
        var includedRules: [NENetworkRule] = []
        var excludedRules: [NENetworkRule] = []
        for (idx, rule) in config.rules.enumerated() {
            let kind = rule.exclude ? "exclude" : "include"
            let built = makeNetworkRules(rule)
            if built.isEmpty {
                logError(
                    "invalid \(kind) rule[\(idx)] remote=\(rule.remoteNetwork ?? "<any>") remotePrefix=\(rule.remotePrefix.map(String.init) ?? "<none>") remotePort=\(rule.remotePort.map(String.init) ?? "<none>") local=\(rule.localNetwork ?? "<any>") localPrefix=\(rule.localPrefix.map(String.init) ?? "<none>") proto=\(rule.protocolRaw)"
                )
                continue
            }
            for one in built {
                if rule.exclude {
                    excludedRules.append(one)
                } else {
                    includedRules.append(one)
                }
            }
            logInfo(
                "\(kind) rule[\(idx)] remote=\(rule.remoteNetwork ?? "<any>") remotePrefix=\(rule.remotePrefix.map(String.init) ?? "<none>") remotePort=\(rule.remotePort.map(String.init) ?? "<none>") local=\(rule.localNetwork ?? "<any>") localPrefix=\(rule.localPrefix.map(String.init) ?? "<none>") proto=\(rule.protocolRaw) emitted=\(built.count)"
            )
        }
        settings.includedNetworkRules = includedRules
        settings.excludedNetworkRules = excludedRules.isEmpty ? nil : excludedRules
        logInfo(
            "network rules: included=\(includedRules.count) excluded=\(excludedRules.count)"
        )
        return settings
    }

    /// Build the immutable engine-generation policy for runtime knobs that live
    /// outside Apple's `NETransparentProxyNetworkSettings`.
    ///
    /// Rust's `TransparentProxyConfig` is authoritative. This function is pure
    /// apart from logging: a replacement start must not mutate policy observed
    /// by the still-active or retiring generation before atomic attachment.
    internal static func makeRuntimePolicy(
        from startup: RamaTransparentProxyConfigBridge,
        logLifecycle: (String) -> Void = { _ in }
    ) -> TransparentProxyRuntimePolicy {
        let policy = TransparentProxyRuntimePolicy(startup: startup)
        let flowPressure = policy.flowPressure
        let tcpStart = policy.tcpStartAdmission

        if flowPressure.softCap != startup.flowPressureSoftCap {
            logLifecycle(
                "flow pressure softCap=\(startup.flowPressureSoftCap) exceeds enabled "
                    + "liveHardCap=\(startup.liveFlowHardCap); using \(flowPressure.softCap)"
            )
        }
        if flowPressure.lowWater != startup.flowPressureLowWater {
            logLifecycle(
                "flow pressure lowWater=\(startup.flowPressureLowWater) outside 0..<"
                    + "\(flowPressure.softCap); using \(flowPressure.lowWater)"
            )
        }
        if tcpStart.softCap != startup.tcpStartInFlightSoftCap {
            logLifecycle(
                "tcp start softCap=\(startup.tcpStartInFlightSoftCap) exceeds enabled "
                    + "hardCap=\(startup.tcpStartInFlightHardCap); using \(tcpStart.softCap)"
            )
        }
        logLifecycle(
            "tcp write pump cap set to \(policy.tcpWritePump.maxPendingBytes) bytes from engine config")
        logLifecycle(
            "udp queue caps from engine config channel=\(policy.udpIngressStaging.maxItemsPerFlow) "
                + "writePumpItems=\(policy.udpWritePump.maxPendingItems) "
                + "writePumpBytes=\(policy.udpWritePump.maxPendingBytes)")
        logLifecycle(
            "flow refusal action=\(policy.flowRefusal == .passthrough ? "passthrough (fail open)" : "block (fail closed)")"
                + " udp=\(policy.udpFlowRefusal == .passthrough ? "passthrough (fail open)" : "block (fail closed)")"
        )
        logLifecycle(
            "tcp overload config hardCap=\(tcpStart.hardCap) softCap=\(tcpStart.softCap) openP95Ms=\(tcpStart.breakerOpenP95Ms) closeP95Ms=\(tcpStart.breakerCloseP95Ms) pressureTimeoutMs=\(tcpStart.pressureConnectTimeoutMs) breakerTimeoutMs=\(tcpStart.breakerConnectTimeoutMs)"
        )
        logLifecycle(
            "flow pressure config softCap=\(flowPressure.softCap) lowWater=\(flowPressure.lowWater) idleFloorMs=\(flowPressure.idleFloorMs) liveHardCap=\(flowPressure.liveHardCap)"
        )
        return policy
    }

    #if DEBUG || RAMA_TESTING
    /// Compatibility shim for tests that intentionally exercise the legacy
    /// engine-less defaults. Production startup never calls this mutating
    /// helper; it builds `makeRuntimePolicy` and publishes the value with the
    /// engine instead.
    @discardableResult
    internal static func applyRuntimeConfig(
        from startup: RamaTransparentProxyConfigBridge,
        logLifecycle: (String) -> Void = { _ in }
    ) -> TransparentProxyRuntimePolicy {
        let policy = makeRuntimePolicy(from: startup, logLifecycle: logLifecycle)
        writePumpMaxPendingBytes = policy.tcpWritePump.maxPendingBytes
        writePumpHwmLogThresholdBytes = policy.tcpWritePump.hwmLogThresholdBytes
        setFlowPressureDefaults(
            softCap: policy.flowPressure.softCap,
            lowWater: policy.flowPressure.lowWater,
            idleFloorMs: policy.flowPressure.idleFloorMs,
            hardCap: policy.flowPressure.liveHardCap)
        defaultUdpIdleTimeoutMs = policy.udpIdleTimeoutMs
        defaultTcpStartInFlightHardCap = policy.tcpStartAdmission.hardCap
        defaultTcpStartInFlightSoftCap = policy.tcpStartAdmission.softCap
        defaultTcpStartLatencyBreakerP95Ms = policy.tcpStartAdmission.breakerOpenP95Ms
        defaultTcpStartLatencyBreakerCloseP95Ms =
            policy.tcpStartAdmission.breakerCloseP95Ms
        defaultTcpPressureConnectTimeoutMs =
            policy.tcpStartAdmission.pressureConnectTimeoutMs
        defaultTcpBreakerConnectTimeoutMs =
            policy.tcpStartAdmission.breakerConnectTimeoutMs
        defaultFlowRefusalPassthrough = policy.flowRefusal.isPassthrough
        defaultUdpFlowRefusalPassthrough = policy.udpFlowRefusal.isPassthrough
        return policy
    }
    #endif

    /// Translate one Rust-side rule into one or more
    /// `NENetworkRule`s. Returns an empty array on invalid
    /// input. A port-only rule (no `remoteNetwork`) expands to
    /// two rules — one for IPv4, one for IPv6 wildcards — so
    /// the port constraint is preserved at the framework level.
    internal static func makeNetworkRules(_ rule: RamaTransparentProxyRuleBridge)
        -> [NENetworkRule]
    {
        let proto = networkRuleProtocol(rule.protocolRaw)
        let local = networkEndpoint(from: rule.localNetwork, port: nil)

        // Port-only: synthesise wildcard endpoints so the port
        // constraint actually reaches Apple's framework. Two
        // rules — v4 + v6 — because a wildcard endpoint can
        // only carry one address family.
        if rule.remoteNetwork == nil, let port = rule.remotePort {
            let portStr = String(port)
            let v4 = NWHostEndpoint(hostname: "0.0.0.0", port: portStr)
            let v6 = NWHostEndpoint(hostname: "::", port: portStr)
            let localPrefix =
                resolvedPrefix(
                    endpoint: local,
                    networkText: rule.localNetwork,
                    explicitPrefix: rule.localPrefix
                ) ?? 0
            return [v4, v6].map {
                NENetworkRule(
                    remoteNetwork: $0,
                    remotePrefix: 0,
                    localNetwork: local,
                    localPrefix: localPrefix,
                    protocol: proto,
                    direction: .outbound
                )
            }
        }

        let remote = networkEndpoint(from: rule.remoteNetwork, port: rule.remotePort)

        // Host/domain-only rule (no local matcher): use destination-host initializer.
        // This avoids forcing CIDR for non-IP hosts (e.g. example.com).
        if let remote, local == nil, rule.remotePrefix == nil {
            return [NENetworkRule(destinationHost: remote, protocol: proto)]
        }

        guard
            let remotePrefix = resolvedPrefix(
                endpoint: remote,
                networkText: rule.remoteNetwork,
                explicitPrefix: rule.remotePrefix
            ),
            let localPrefix = resolvedPrefix(
                endpoint: local,
                networkText: rule.localNetwork,
                explicitPrefix: rule.localPrefix
            )
        else {
            return []
        }

        return [
            NENetworkRule(
                remoteNetwork: remote,
                remotePrefix: remotePrefix,
                localNetwork: local,
                localPrefix: localPrefix,
                protocol: proto,
                direction: .outbound
            )
        ]
    }

    internal static func resolvedPrefix(
        endpoint: NWHostEndpoint?,
        networkText: String?,
        explicitPrefix: UInt8?
    ) -> Int? {
        guard endpoint != nil else { return 0 }
        if let explicitPrefix {
            guard
                let maxPrefix = maxPrefixLength(endpoint: endpoint, networkText: networkText),
                Int(explicitPrefix) <= maxPrefix
            else {
                return nil
            }
            return Int(explicitPrefix)
        }
        guard let networkText else { return nil }
        return inferredHostPrefix(networkText)
    }

    private static func maxPrefixLength(
        endpoint: NWHostEndpoint?,
        networkText: String?
    ) -> Int? {
        if let networkText, let prefix = inferredHostPrefix(networkText) {
            return prefix
        }
        guard let endpoint else { return nil }
        return inferredHostPrefix(endpoint.hostname)
    }

    internal static func networkEndpoint(from network: String?, port: UInt16?) -> NWHostEndpoint? {
        guard let network, !network.isEmpty else { return nil }
        let portStr = port.map(String.init) ?? "0"
        return NWHostEndpoint(hostname: network, port: portStr)
    }

    /// Pull `engineConfigJson` from `startOptions` (preferred — the
    /// container app passes it in the start API call) or from
    /// `providerConfiguration` (fallback, for cases where the
    /// container app stored it on the protocol configuration).
    ///
    /// # Security note
    ///
    /// `providerConfiguration` is **logged automatically** by the
    /// system: it shows up in Apple diagnostic output (`log show`
    /// streams, sysdiagnose archives, crash reports) with no way for
    /// the extension to suppress this. **Never put secrets, private
    /// keys, or credentials in `engineConfigJson`** — only
    /// non-sensitive runtime settings (timeouts, domain exclusions,
    /// feature flags, telemetry knobs, public-info config). For
    /// sensitive material, use the system keychain (see
    /// `system_keychain` in the rama Rust crate) or transport it
    /// over a secure XPC connection from the container app at
    /// runtime.
    ///
    /// The `startOptions` path is less leaky than
    /// `providerConfiguration` (it's not part of the persisted
    /// configuration), but Apple makes no guarantees that start
    /// options aren't logged either — the rule of thumb is the same:
    /// no secrets here.
    internal static func engineConfigJson(
        protocolConfiguration: NETunnelProviderProtocol?,
        startOptions: [String: Any]?
    ) -> Data? {
        if let json = startOptions?["engineConfigJson"] as? Data, !json.isEmpty {
            return json
        }
        if let json = startOptions?["engineConfigJson"] as? String, !json.isEmpty {
            return Data(json.utf8)
        }

        let providerConfiguration = protocolConfiguration?.providerConfiguration
        if let json = providerConfiguration?["engineConfigJson"] as? Data, !json.isEmpty {
            return json
        }
        if let json = providerConfiguration?["engineConfigJson"] as? String, !json.isEmpty {
            return Data(json.utf8)
        }

        return nil
    }

    internal static func networkRuleProtocol(_ raw: UInt32) -> NENetworkRule.`Protocol` {
        switch raw {
        case UInt32(RAMA_RULE_PROTOCOL_TCP.rawValue): return .TCP
        case UInt32(RAMA_RULE_PROTOCOL_UDP.rawValue): return .UDP
        default: return .any
        }
    }

    internal static func tcpMeta(flow: NEAppProxyTCPFlow) -> RamaTransparentProxyFlowMetaBridge {
        let remote: Any?
        if #available(macOS 15.0, *) {
            remote = flow.remoteFlowEndpoint
        } else {
            remote = flow.remoteEndpoint
        }
        let remoteEndpoint = endpointHostPort(remote)
        // NEAppProxyTCPFlow exposes the remote endpoint but no public local
        // endpoint on either callback generation. Keep the field absent rather
        // than probing undeclared selectors on the flow object.
        let localEndpoint: EndpointHostPort? = nil
        let appMeta = sourceAppMeta(flow)
        let ifaceMeta = flowInterfaceMeta(flow)
        return RamaTransparentProxyFlowMetaBridge(
            protocolRaw: UInt32(RAMA_FLOW_PROTOCOL_TCP.rawValue),
            remoteHost: remoteEndpoint?.host,
            remotePort: remoteEndpoint?.port ?? 0,
            localHost: localEndpoint?.host,
            localPort: localEndpoint?.port ?? 0,
            sourceAppSigningIdentifier: appMeta.signingIdentifier,
            sourceAppBundleIdentifier: appMeta.bundleIdentifier,
            sourceAppAuditToken: appMeta.auditToken,
            sourceAppPid: appMeta.pid,
            remoteHostname: ifaceMeta.remoteHostname,
            localInterfaceName: ifaceMeta.interfaceName,
            localInterfaceType: ifaceMeta.interfaceType,
            localInterfaceIndex: ifaceMeta.interfaceIndex,
            isBound: ifaceMeta.isBound
        )
    }

    internal static func udpMeta(
        flow: NEAppProxyUDPFlow?,
        remoteEndpoint: EndpointHostPort?,
        localEndpoint: EndpointHostPort?
    ) -> RamaTransparentProxyFlowMetaBridge {
        let appMeta = sourceAppMeta(flow)
        let ifaceMeta = flowInterfaceMeta(flow)
        return RamaTransparentProxyFlowMetaBridge(
            protocolRaw: UInt32(RAMA_FLOW_PROTOCOL_UDP.rawValue),
            remoteHost: remoteEndpoint?.host,
            remotePort: remoteEndpoint?.port ?? 0,
            localHost: localEndpoint?.host,
            localPort: localEndpoint?.port ?? 0,
            sourceAppSigningIdentifier: appMeta.signingIdentifier,
            sourceAppBundleIdentifier: appMeta.bundleIdentifier,
            sourceAppAuditToken: appMeta.auditToken,
            sourceAppPid: appMeta.pid,
            remoteHostname: ifaceMeta.remoteHostname,
            localInterfaceName: ifaceMeta.interfaceName,
            localInterfaceType: ifaceMeta.interfaceType,
            localInterfaceIndex: ifaceMeta.interfaceIndex,
            isBound: ifaceMeta.isBound
        )
    }

    internal static func sourceAppMeta(_ flow: NEAppProxyFlow?) -> (
        signingIdentifier: String?, bundleIdentifier: String?, auditToken: Data?, pid: Int32?
    ) {
        guard let flow else { return (nil, nil, nil, nil) }
        let raw = flow.metaData.sourceAppSigningIdentifier.trimmingCharacters(
            in: .whitespacesAndNewlines)
        let signingIdentifier = raw.isEmpty ? nil : raw
        let auditToken = flow.metaData.sourceAppAuditToken
        let pid: Int32? =
            auditToken.flatMap { token in
                guard !token.isEmpty else { return nil }
                let resolved = token.withUnsafeBytes { raw in
                    rama_apple_audit_token_to_pid(
                        raw.bindMemory(to: UInt8.self).baseAddress,
                        raw.count
                    )
                }
                return resolved >= 0 ? resolved : nil
            }
        return (
            signingIdentifier, deriveBundleId(fromSigningId: signingIdentifier), auditToken, pid
        )
    }

    /// Best-effort derivation of the bundle identifier from
    /// `NEFlowMetaData.sourceAppSigningIdentifier`. Apple does not
    /// expose a separate `sourceAppBundleIdentifier` on
    /// `NEFlowMetaData`; the signing identifier is either the bundle
    /// id directly (system / unsigned processes such as
    /// `org.mozilla.firefox`) or the bundle id prefixed with the
    /// 10-character Apple Developer team ID and a dot
    /// (e.g. `7VPF8GD6J4.com.example.app`).
    ///
    /// Returns the substring after the team-id prefix when one is
    /// detected, otherwise the signing identifier as-is. Per-app
    /// policy code that expects raw bundle ids (e.g.
    /// `com.fortinet.forticlient.ztagent`) needs this stripping;
    /// without it, team-signed apps silently fail to match because
    /// their signing id carries the prefix.
    ///
    /// **Heuristic, not exact.** A signing identifier whose first
    /// component happens to be exactly 10 uppercase alphanumeric
    /// characters followed by a dot (e.g.
    /// `ABCDEFGHIJ.example.weird-app`) is indistinguishable from a
    /// team-prefixed identifier. Real-world reverse-DNS bundle ids
    /// almost never collide with the team-id shape (they start with
    /// short lowercase TLD-style components), but rare exceptions
    /// will be misclassified. If exact attribution matters, key on
    /// the raw signing identifier instead.
    public static func deriveBundleId(fromSigningId signingId: String?) -> String? {
        guard let signingId, !signingId.isEmpty else { return nil }
        let teamIdLength = 10
        let scalars = signingId.unicodeScalars
        guard scalars.count > teamIdLength + 1 else { return signingId }
        let prefixEnd = scalars.index(scalars.startIndex, offsetBy: teamIdLength)
        // Team ID is exactly 10 ASCII alphanumeric chars, uppercase
        // letters or digits. Anything else means the signing id is
        // already a bare bundle id (e.g. `org.mozilla.firefox`).
        let isTeamPrefix = scalars[..<prefixEnd].allSatisfy { scalar in
            (scalar.value >= 0x41 && scalar.value <= 0x5A)  // A-Z
                || (scalar.value >= 0x30 && scalar.value <= 0x39)  // 0-9
        }
        guard isTeamPrefix, scalars[prefixEnd] == "." else { return signingId }
        let bundleStart = scalars.index(after: prefixEnd)
        return String(String.UnicodeScalarView(scalars[bundleStart...]))
    }

    internal static func udpLocalEndpoint(flow: NEAppProxyUDPFlow) -> EndpointHostPort? {
        if #available(macOS 15.0, *) {
            return flow.localFlowEndpoint.flatMap { networkEndpointHostPort($0) }
        }
        return legacyUdpLocalEndpoint(flow: flow)
    }

    /// `localEndpoint` is the public pre-15 UDP API. Isolating the deprecated
    /// reference in an obsoleted helper keeps the modern path warning-free.
    @available(macOS, introduced: 10.11, obsoleted: 15.0)
    internal static func legacyUdpLocalEndpoint(
        flow: NEAppProxyUDPFlow
    ) -> EndpointHostPort? {
        endpointHostPort(flow.localEndpoint)
    }

    internal static func endpointHostPort(_ endpoint: Any?) -> EndpointHostPort? {
        guard let endpoint else { return nil }

        // A typed Network endpoint (including TCP's macOS 15+
        // `remoteFlowEndpoint`) always uses the public enum conversion above.
        if let converted = networkEndpointHostPortFromAny(endpoint) {
            return converted
        }

        // Fast path: NWHostEndpoint (NetworkExtension class, works on macOS ≤ 15).
        if let hostEndpoint = endpoint as? NWHostEndpoint {
            let host = hostEndpoint.hostname.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !host.isEmpty, let port = UInt16(hostEndpoint.port) else {
                return nil
            }
            return EndpointHostPort(host: host, port: port)
        }

        // macOS 15 can deliver the retained legacy callback's argument as the
        // private NWConcreteHostEndpoint class. It is not an NWHostEndpoint
        // subclass, but it exposes the same hostname/port Objective-C shape.
        // Keep this compatibility fallback after both public typed paths.
        if let object = endpoint as? NSObject {
            let hostnameSelector = NSSelectorFromString("hostname")
            let portSelector = NSSelectorFromString("port")
            if object.responds(to: hostnameSelector), object.responds(to: portSelector),
                let rawHostname = object.value(forKey: "hostname") as? String
            {
                let host = rawHostname.trimmingCharacters(in: .whitespacesAndNewlines)
                let rawPort = object.value(forKey: "port")
                let portText: String?
                if let string = rawPort as? String {
                    portText = string
                } else if let number = rawPort as? NSNumber {
                    portText = number.stringValue
                } else {
                    portText = nil
                }
                if !host.isEmpty, let portText, let port = UInt16(portText) {
                    return EndpointHostPort(host: host, port: port)
                }
            }
        }

        // Last resort: parse the endpoint's string description. That format is unstable
        // across macOS releases; log at DEBUG so a future breakage shows up as debug
        // chatter rather than silently degrading every flow to "no remote endpoint".
        let raw = String(describing: endpoint)
        guard !raw.isEmpty else { return nil }
        let parsed = parseEndpointString(raw)
        let typeName = String(reflecting: type(of: endpoint))
        if parsed != nil {
            RamaLog.debug(
                "endpointHostPort: description fallback succeeded for \(typeName): raw=\(raw)"
            )
        } else {
            RamaLog.debug(
                "endpointHostPort: all fallbacks failed for \(typeName): raw=\(raw)"
            )
        }
        return parsed.map { EndpointHostPort(host: $0.host, port: $0.port) }
    }

}

extension RamaTransparentProxyProvider {
    fileprivate static func defaultRustStorageDirectory() -> URL? {
        guard
            let base = FileManager.default.urls(
                for: .applicationSupportDirectory,
                in: .userDomainMask
            ).first
        else {
            return nil
        }
        return
            base
            .appendingPathComponent("rama", isDirectory: true)
            .appendingPathComponent("tproxy", isDirectory: true)
    }
}
