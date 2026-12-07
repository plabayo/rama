import Foundation
import RamaAppleNEFFI

/// Why the Swift side of the UDP bridge dropped a datagram.
enum UdpDropCause: Int, CaseIterable, Sendable {
    /// Client write pump held its per-flow datagram cap.
    case writerItems
    /// Client write pump held its per-flow payload byte cap.
    case writerBytes
    /// Reply larger than one UDP payload.
    case writerOversized
    /// Process-wide writer memory budget denied the reply.
    case writerAggregate
    /// Zero-length reply, which `writeDatagrams` rejects.
    case writerEmpty
    /// Reply without a usable `sentBy` endpoint.
    case writerOrphan
    /// Reply that reached a closing or closed pump.
    case writerClosed
    /// A borrowed reply arrived while the writer inbox was being mutated.
    case writerContention
    /// Kernel read suffix beyond the per-flow staging item cap.
    case stagingFlowItems
    /// Kernel read suffix beyond the per-flow staging byte cap.
    case stagingFlowBytes
    /// Kernel read suffix beyond the process-wide staging item cap.
    case stagingGenerationItems
    /// Kernel read suffix beyond the process-wide staging byte cap.
    case stagingGenerationBytes
    /// Kernel read whose first datagram can never be staged.
    case stagingOversized
    /// Kernel read completed after the flow closed staging.
    case stagingClosed

    var logKey: String {
        switch self {
        case .writerItems: return "writerItems"
        case .writerBytes: return "writerBytes"
        case .writerOversized: return "writerOversized"
        case .writerAggregate: return "writerAggregate"
        case .writerEmpty: return "writerEmpty"
        case .writerOrphan: return "writerOrphan"
        case .writerClosed: return "writerClosed"
        case .writerContention: return "writerContention"
        case .stagingFlowItems: return "stagingFlowItems"
        case .stagingFlowBytes: return "stagingFlowBytes"
        case .stagingGenerationItems: return "stagingGenerationItems"
        case .stagingGenerationBytes: return "stagingGenerationBytes"
        case .stagingOversized: return "stagingOversized"
        case .stagingClosed: return "stagingClosed"
        }
    }

    init(staging reason: UdpIngressStagingDropReason) {
        switch reason {
        case .flowItems: self = .stagingFlowItems
        case .flowBytes: self = .stagingFlowBytes
        case .generationItems: self = .stagingGenerationItems
        case .generationBytes: self = .stagingGenerationBytes
        case .oversizedBytes: self = .stagingOversized
        case .closed: self = .stagingClosed
        }
    }
}

/// Datagram counts per `UdpDropCause`, all zero by default.
struct UdpDropCounts: Sendable, Equatable {
    private var values = [UInt64](repeating: 0, count: UdpDropCause.allCases.count)

    subscript(cause: UdpDropCause) -> UInt64 {
        get { values[cause.rawValue] }
        set { values[cause.rawValue] = newValue }
    }

    var total: UInt64 {
        values.reduce(0) { sum, value in
            let (next, overflow) = sum.addingReportingOverflow(value)
            return overflow ? .max : next
        }
    }

    /// Counts since `earlier`; wrapping keeps a monotonic counter's delta exact.
    func since(_ earlier: UdpDropCounts) -> UdpDropCounts {
        var delta = UdpDropCounts()
        for cause in UdpDropCause.allCases {
            delta[cause] = self[cause] &- earlier[cause]
        }
        return delta
    }

    /// `key=value` pairs for the given causes, in declaration order.
    func logFields(_ causes: [UdpDropCause] = UdpDropCause.allCases) -> String {
        causes.map { "\($0.logKey)=\(self[$0])" }.joined(separator: " ")
    }
}

/// Process/core-lifetime drop counters for the Swift side of the UDP bridge.
/// Recording is one relaxed atomic add: no lock and no allocation.
final class UdpDropCounters: @unchecked Sendable {
    private let atomics: [OpaquePointer]

    init() {
        atomics = UdpDropCause.allCases.map { _ in
            guard let atomic = rama_writer_budget_atomic_new(0) else {
                preconditionFailure("failed to allocate UDP drop counter")
            }
            return atomic
        }
    }

    deinit {
        for atomic in atomics { rama_writer_budget_atomic_free(atomic) }
    }

    func record(_ cause: UdpDropCause, datagrams: Int = 1) {
        guard datagrams > 0 else { return }
        _ = rama_writer_budget_atomic_fetch_add_relaxed(
            atomics[cause.rawValue], UInt64(datagrams))
    }

    func snapshot() -> UdpDropCounts {
        var counts = UdpDropCounts()
        for cause in UdpDropCause.allCases {
            counts[cause] = rama_writer_budget_atomic_load(atomics[cause.rawValue])
        }
        return counts
    }
}

/// Rust-side counterpart: `rama_transparent_proxy_engine_udp_drop_counts`.
struct RamaUdpDropCountsBridge: Sendable, Equatable {
    var ingressChannelFull: UInt64 = 0
    var ingressFlowBytes: UInt64 = 0
    var ingressGlobalBytes: UInt64 = 0
    var ingressGlobalItems: UInt64 = 0
    var ingressClosed: UInt64 = 0
    var egressClosed: UInt64 = 0

    init() {}

    init(_ counts: RamaTransparentProxyUdpDropCounts) {
        ingressChannelFull = counts.ingress_channel_full
        ingressFlowBytes = counts.ingress_flow_bytes
        ingressGlobalBytes = counts.ingress_global_bytes
        ingressGlobalItems = counts.ingress_global_items
        ingressClosed = counts.ingress_closed
        egressClosed = counts.egress_closed
    }

    func since(_ earlier: RamaUdpDropCountsBridge) -> RamaUdpDropCountsBridge {
        var delta = RamaUdpDropCountsBridge()
        delta.ingressChannelFull = ingressChannelFull &- earlier.ingressChannelFull
        delta.ingressFlowBytes = ingressFlowBytes &- earlier.ingressFlowBytes
        delta.ingressGlobalBytes = ingressGlobalBytes &- earlier.ingressGlobalBytes
        delta.ingressGlobalItems = ingressGlobalItems &- earlier.ingressGlobalItems
        delta.ingressClosed = ingressClosed &- earlier.ingressClosed
        delta.egressClosed = egressClosed &- earlier.egressClosed
        return delta
    }

    var logFields: String {
        "rustChannelFull=\(ingressChannelFull) rustFlowBytes=\(ingressFlowBytes) "
            + "rustGlobalBytes=\(ingressGlobalBytes) rustGlobalItems=\(ingressGlobalItems) "
            + "rustIngressClosed=\(ingressClosed) "
            + "rustEgressClosed=\(egressClosed)"
    }
}
