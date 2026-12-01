import Darwin
import Foundation
import NetworkExtension
import XCTest

@testable import RamaAppleNetworkExtension

/// Opt-in upload-loss attribution through the real bridge.
///
/// Production: `TransparentProxyCore.handleUdpFlow`, `UdpFlowSession`, Swift
/// ingress staging, the FFI bridge, the linked example Rust engine and its UDP
/// forwarding service, sending to a loopback sink.
/// Synthetic: the kernel side of `NEAppProxyUDPFlow`. A paced sender queues
/// QUIC-sized datagrams in bursts; each Apple read returns up to
/// `RAMA_UDP_ATTR_READ_BATCHES` of them, as the kernel returns what queued
/// while no read was outstanding. A full kernel queue drops on its own and is
/// reported apart from every Rama counter.
///
/// Every datagram is accounted for: sent = received + kernel drops + Swift
/// drops + Rust drops + unexplained.
final class UdpUploadAttributionTests: XCTestCase {
    func testUdpUploadBurstAttribution() throws {
        let env = ProcessInfo.processInfo.environment
        guard env["RAMA_UDP_ATTRIBUTION"] == "1" else {
            throw XCTSkip("opt-in UDP upload attribution harness")
        }
        setvbuf(stdout, nil, _IOLBF, 0)
        let ints = { (key: String, fallback: [Int]) -> [Int] in
            env[key].map { $0.split(separator: ",").compactMap { Int($0) } } ?? fallback
        }
        let channelCaps = ints("RAMA_UDP_ATTR_CHANNEL_CAPS", [32, 128, 512])
        let readBatches = ints("RAMA_UDP_ATTR_READ_BATCHES", [8, 32, 64, 256])
        let workload = Workload(
            datagrams: ints("RAMA_UDP_ATTR_DATAGRAMS", [20_000])[0],
            payloadBytes: ints("RAMA_UDP_ATTR_PAYLOAD_BYTES", [1_252])[0],
            burst: ints("RAMA_UDP_ATTR_BURST", [32])[0],
            packetsPerSecond: ints("RAMA_UDP_ATTR_PPS", [40_000])[0],
            kernelQueueBytes: ints("RAMA_UDP_ATTR_KERNEL_QUEUE_BYTES", [4 << 20])[0])
        let repeats = ints("RAMA_UDP_ATTR_REPEATS", [1])[0]

        TestFixtures.ensureInitialized()
        for channelCap in channelCaps {
            for readBatch in readBatches {
                for run in 0..<repeats {
                    let result = try runScenario(
                        channelCap: channelCap, readBatch: readBatch, workload: workload)
                    var fields = result.fields
                    fields["run"] = run
                    let json = try JSONSerialization.data(
                        withJSONObject: fields, options: [.sortedKeys])
                    print("UDP_ATTR \(String(decoding: json, as: UTF8.self))")
                    XCTAssertEqual(result.unexplained, 0, "unattributed loss: \(fields)")
                }
            }
        }
    }

    private struct Workload {
        let datagrams: Int
        let payloadBytes: Int
        let burst: Int
        let packetsPerSecond: Int
        let kernelQueueBytes: Int
    }

    private struct ScenarioResult {
        let fields: [String: Any]
        let unexplained: Int
    }

    private func runScenario(
        channelCap: Int, readBatch: Int, workload: Workload
    ) throws -> ScenarioResult {
        let sink = try UdpSink()
        defer { sink.close() }
        let engine = try XCTUnwrap(RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson(udpChannelCapacity: channelCap)))
        let core = TransparentProxyCore()
        core.attachEngine(
            engine,
            runtimePolicy: RamaTransparentProxyProvider.makeRuntimePolicy(
                from: try XCTUnwrap(engine.config())))
        defer { core.detachEngine(reason: 0) }
        let staging = try XCTUnwrap(core.engineLeaseForNewFlow()?.runtimePolicy.udpIngressStaging)
        XCTAssertEqual(staging.maxItemsPerFlow, channelCap)
        let swiftBefore = try XCTUnwrap(
            core.engineLeaseForNewFlow()?.udpIngressStagingBudget.dropCounters.snapshot())

        let flow = MockUdpFlow()
        let meta = RamaTransparentProxyFlowMetaBridge(
            protocolRaw: 2, remoteHost: "127.0.0.1", remotePort: sink.port,
            localHost: nil, localPort: 0, sourceAppSigningIdentifier: nil,
            sourceAppBundleIdentifier: nil, sourceAppAuditToken: nil,
            sourceAppPid: getpid())
        XCTAssertTrue(core.handleUdpFlow(flow, meta: meta))
        pollUntil("flow.open", timeout: 10) { flow.openWasInvoked }
        XCTAssertTrue(flow.completeOpen(error: nil))

        let peer = NWHostEndpoint(hostname: "127.0.0.1", port: String(sink.port))
        let payload = Data(repeating: 0xA5, count: workload.payloadBytes)
        var queued = 0
        var sent = 0
        var kernelDropped = 0
        var reads = 0
        var maxRead = 0
        let burstIntervalNs = UInt64(workload.burst) * 1_000_000_000
            / UInt64(max(1, workload.packetsPerSecond))
        let kernelQueueItems = max(1, workload.kernelQueueBytes / max(1, workload.payloadBytes))
        let start = DispatchTime.now().uptimeNanoseconds
        var nextBurst = start
        let deadline = start + 120_000_000_000
        while sent < workload.datagrams || queued > 0 {
            let now = DispatchTime.now().uptimeNanoseconds
            XCTAssertLessThan(now, deadline, "harness stalled")
            if now >= deadline { break }
            if sent < workload.datagrams, now >= nextBurst {
                let burst = min(workload.burst, workload.datagrams - sent)
                let admitted = min(burst, kernelQueueItems - queued)
                queued += admitted
                kernelDropped += burst - admitted
                sent += burst
                nextBurst += burstIntervalNs
            }
            if queued > 0, flow.pendingReadCount > 0 {
                let count = min(queued, readBatch)
                queued -= count
                reads += 1
                maxRead = max(maxRead, count)
                XCTAssertTrue(flow.completePendingRead(
                    datagrams: Array(repeating: payload, count: count),
                    endpoints: Array(repeating: peer, count: count)))
            } else {
                usleep(20)
            }
        }
        let wallNs = DispatchTime.now().uptimeNanoseconds - start
        let received = sink.waitUntilQuiet(quietMs: 500, timeoutMs: 20_000)

        let swift = try XCTUnwrap(
            core.engineLeaseForNewFlow()?.udpIngressStagingBudget.dropCounters.snapshot())
            .since(swiftBefore)
        let rust = engine.udpDropCounts()
        let swiftDrops = Int(swift.total)
        let rustDrops = Int(
            rust.ingressChannelFull + rust.ingressFlowBytes + rust.ingressGlobalBytes
                + rust.ingressClosed)
        let unexplained = sent - received - kernelDropped - swiftDrops - rustDrops
        var fields: [String: Any] = [
            "channel_cap": channelCap, "read_batch": readBatch,
            "sent": sent, "received": received, "kernel_dropped": kernelDropped,
            "reads": reads, "max_read": maxRead,
            "wall_ms": Double(wallNs) / 1e6,
            "loss_pct": Double(sent - received) * 100 / Double(max(1, sent)),
            "rust_channel_full": rust.ingressChannelFull,
            "rust_flow_bytes": rust.ingressFlowBytes,
            "rust_global_bytes": rust.ingressGlobalBytes,
            "rust_ingress_closed": rust.ingressClosed,
            "unexplained": unexplained,
        ]
        for cause in UdpDropCause.allCases where swift[cause] > 0 {
            fields["swift_\(cause.logKey)"] = swift[cause]
        }
        return ScenarioResult(fields: fields, unexplained: unexplained)
    }
}

/// Loopback UDP receiver counting datagrams on its own thread.
private final class UdpSink: @unchecked Sendable {
    let fd: Int32
    let port: UInt16
    private let count = Locked(0)
    private let stopped = Locked(false)
    private let done = DispatchSemaphore(value: 0)

    init() throws {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        self.fd = fd
        var rcvbuf: Int32 = 4 << 20
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 0, tv_usec: 50_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            Darwin.close(fd)
            throw POSIXError(.EADDRINUSE)
        }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        port = UInt16(bigEndian: addr.sin_port)
        let thread = Thread { [self] in
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while !stopped.withLock({ $0 }) {
                if recv(fd, &buffer, buffer.count, 0) >= 0 {
                    count.withLock { $0 += 1 }
                }
            }
            done.signal()
        }
        thread.start()
    }

    /// Received count once no datagram arrived for `quietMs`.
    func waitUntilQuiet(quietMs: Int, timeoutMs: Int) -> Int {
        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(timeoutMs) * 1_000_000
        var last = count.withLock { $0 }
        var quietSince = DispatchTime.now().uptimeNanoseconds
        while DispatchTime.now().uptimeNanoseconds < deadline {
            usleep(10_000)
            let current = count.withLock { $0 }
            let now = DispatchTime.now().uptimeNanoseconds
            if current != last {
                last = current
                quietSince = now
            } else if now - quietSince >= UInt64(quietMs) * 1_000_000 {
                break
            }
        }
        return last
    }

    func close() {
        stopped.withLock { $0 = true }
        _ = done.wait(timeout: .now() + 2)
        Darwin.close(fd)
    }
}
