import Foundation
import NetworkExtension
import RamaAppleNEFFI
import XCTest

@testable import RamaAppleNetworkExtension

/// Each UDP drop site rejects exactly beyond its bound, counts the datagram
/// under its own cause (per flow and process-wide), and leaves the flow open.
final class UdpDropCounterTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        TestFixtures.ensureInitialized()
    }

    // MARK: - Client write pump

    func testItemCapDropsExactlyBeyondConfiguredLimit() {
        let fx = makePump(policy: UdpWritePumpPolicy(maxPendingItems: 5, maxPendingBytes: 1 << 20))
        for n in 0..<5 { fx.pump.enqueue(tag(n), sentBy: ep()) }
        XCTAssertEqual(fx.pump.dropCounts, UdpWriterDropCounts())
        for n in 5..<8 { fx.pump.enqueue(tag(n), sentBy: ep()) }

        assertOnly(fx, writer: \.items, cause: .writerItems, count: 3)
        assertDrainsOpen(fx, expected: (0..<5).map(tag))
    }

    func testByteCapDropsExactlyBeyondConfiguredLimit() {
        let fx = makePump(policy: UdpWritePumpPolicy(maxPendingItems: 100, maxPendingBytes: 3_000))
        let payloads = (0..<4).map { payload($0, byteCount: 1_000) }
        for data in payloads { fx.pump.enqueue(data, sentBy: ep()) }
        // 3,000 bytes fit exactly; the fourth reply exceeds the cap.
        assertOnly(fx, writer: \.bytes, cause: .writerBytes, count: 1)
        // A reply that still fits the remaining headroom is admitted.
        let fx2 = makePump(policy: UdpWritePumpPolicy(maxPendingItems: 100, maxPendingBytes: 3_000))
        fx2.pump.enqueue(payload(0, byteCount: 2_999), sentBy: ep())
        fx2.pump.enqueue(payload(1, byteCount: 1), sentBy: ep())
        fx2.pump.enqueue(payload(2, byteCount: 1), sentBy: ep())
        assertOnly(fx2, writer: \.bytes, cause: .writerBytes, count: 1)
        assertDrainsOpen(fx, expected: Array(payloads.prefix(3)))
        fx2.pump.close()
        fx2.queue.sync {}
    }

    func testItemCapWinsWhenBothCapsAreFull() {
        let fx = makePump(policy: UdpWritePumpPolicy(maxPendingItems: 2, maxPendingBytes: 2_000))
        fx.pump.enqueue(payload(0, byteCount: 1_000), sentBy: ep())
        fx.pump.enqueue(payload(1, byteCount: 1_000), sentBy: ep())
        fx.pump.enqueue(payload(2, byteCount: 1_000), sentBy: ep())
        assertOnly(fx, writer: \.items, cause: .writerItems, count: 1)
        fx.pump.close()
        fx.queue.sync {}
    }

    func testOversizedEmptyAndAggregateDropsHaveTheirOwnCounters() {
        let budget = WriterMemoryBudget(policy: WriterMemoryPolicy(
            maxBytes: 2_048, maxItems: 64, udpPressureReserveBytes: 0,
            udpPressureReserveItems: 0))
        let fx = makePump(
            policy: UdpWritePumpPolicy(maxPendingItems: 100, maxPendingBytes: 1 << 20),
            budget: budget)
        fx.pump.enqueue(Data(count: udpWritePumpMaxDatagramBytes + 1), sentBy: ep())
        fx.pump.enqueue(Data(), sentBy: ep())
        fx.pump.enqueue(payload(0, byteCount: 1_024), sentBy: ep())
        fx.pump.enqueue(payload(1, byteCount: 1_024), sentBy: ep())
        fx.pump.enqueue(payload(2, byteCount: 1), sentBy: ep())

        var expected = UdpWriterDropCounts()
        expected.oversized = 1
        expected.empty = 1
        expected.aggregate = 1
        XCTAssertEqual(fx.pump.dropCounts, expected)
        var global = UdpDropCounts()
        global[.writerOversized] = 1
        global[.writerEmpty] = 1
        global[.writerAggregate] = 1
        XCTAssertEqual(fx.counters.snapshot(), global)
        assertDrainsOpen(fx, expected: [payload(0, byteCount: 1_024), payload(1, byteCount: 1_024)])
    }

    func testOrphanAndPostCloseRepliesAreCountedApart() {
        let fx = makePump(policy: .default)
        fx.pump.enqueue(tag(1))
        fx.pump.enqueue(tag(2), sentBy: ep())
        fx.pump.markOpened()
        fx.queue.sync {}
        XCTAssertEqual(fx.flow.writtenBatches.map(\.datagrams), [[tag(2)]])
        XCTAssertEqual(fx.pump.dropCounts.orphan, 1)
        XCTAssertEqual(fx.counters.snapshot()[.writerOrphan], 1)
        XCTAssertFalse(fx.pump.testAdmissionSnapshot.closed)

        fx.pump.close()
        fx.queue.sync {}
        fx.pump.enqueue(tag(3), sentBy: ep())
        fx.pump.enqueue(tag(4), sentBy: ep())
        XCTAssertEqual(fx.pump.dropCounts.closed, 2)
        XCTAssertEqual(fx.counters.snapshot()[.writerClosed], 2)
        XCTAssertEqual(fx.counters.snapshot().total, 3)
    }

    func testQueuedRepliesDiscardedAtCloseCountAsClosed() {
        let fx = makePump(policy: .default)
        for n in 0..<4 { fx.pump.enqueue(tag(n), sentBy: ep()) }
        fx.queue.sync {}
        fx.pump.close()
        fx.queue.sync {}
        XCTAssertEqual(fx.pump.dropCounts.closed, 4)
        XCTAssertEqual(fx.counters.snapshot()[.writerClosed], 4)
        XCTAssertEqual(fx.pump.testAdmissionSnapshot.waiting, 0)
    }

    // MARK: - Ingress staging

    func testStagingSuffixBeyondFlowItemCapIsCountedPerFlowAndGlobally() {
        let counters = UdpDropCounters()
        let generation = UdpIngressGenerationStagingBudget(
            policy: UdpIngressStagingPolicy(
                maxItemsPerFlow: 32, maxBytesPerFlow: 1 << 20,
                maxBytesPerGeneration: 16 << 20),
            automaticScheduling: false, dropCounters: counters)
        let staging = UdpIngressFlowStaging(generation: generation)
        let batch = (0..<40).map { payload($0, byteCount: 100) }
        do {
            let outcome = staging.stage(datagrams: batch, endpoints: nil)
            XCTAssertEqual(outcome.batch?.itemCount, 32)
            XCTAssertEqual(staging.dropCounts.flowItems, 8)
            XCTAssertEqual(staging.dropCounts.total, 8)
            XCTAssertEqual(counters.snapshot()[.stagingFlowItems], 8)
            XCTAssertEqual(counters.snapshot().total, 8)
        }
        XCTAssertEqual(staging.testSnapshot.items, 0)

        // Exactly at the cap after release: nothing is dropped.
        do {
            let full = staging.stage(datagrams: Array(batch.prefix(32)), endpoints: nil)
            XCTAssertEqual(full.batch?.itemCount, 32)
            XCTAssertEqual(staging.dropCounts.flowItems, 8)
        }
        staging.close()
    }

    func testStagingByteCapAndClosedFlowUseTheirOwnCauses() {
        let counters = UdpDropCounters()
        let generation = UdpIngressGenerationStagingBudget(
            policy: UdpIngressStagingPolicy(
                maxItemsPerFlow: 32, maxBytesPerFlow: 3_000,
                maxBytesPerGeneration: 16 << 20),
            automaticScheduling: false, dropCounters: counters)
        let staging = UdpIngressFlowStaging(generation: generation)
        do {
            let outcome = staging.stage(
                datagrams: (0..<5).map { payload($0, byteCount: 1_000) }, endpoints: nil)
            XCTAssertEqual(outcome.batch?.itemCount, 3)
            XCTAssertEqual(staging.dropCounts.flowBytes, 2)
            XCTAssertEqual(counters.snapshot()[.stagingFlowBytes], 2)
        }

        staging.close()
        _ = staging.stage(datagrams: [tag(1), tag(2)], endpoints: nil)
        XCTAssertEqual(counters.snapshot()[.stagingClosed], 2)
        XCTAssertEqual(staging.dropCounts.total, 2, "closed drops are not flow pressure")
    }

    // MARK: - Configuration through the engine

    func testEngineBuilderCapsCrossFfiIntoTheFlowPump() throws {
        let engine = try XCTUnwrap(RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson(
                udpChannelCapacity: 96,
                udpWritePumpMaxPendingItems: 7,
                udpWritePumpMaxPendingBytes: 70_000)))
        let startup = try XCTUnwrap(engine.config())
        XCTAssertEqual(startup.udpChannelCapacity, 96)
        XCTAssertEqual(startup.udpWritePumpMaxPendingItems, 7)
        XCTAssertEqual(startup.udpWritePumpMaxPendingBytes, 70_000)
        let logs = Locked([String]())
        let policy = RamaTransparentProxyProvider.makeRuntimePolicy(from: startup) { line in
            logs.withLock { $0.append(line) }
        }
        XCTAssertEqual(policy.udpWritePump, UdpWritePumpPolicy(maxPendingItems: 7, maxPendingBytes: 70_000))
        XCTAssertTrue(logs.withLock { $0 }.contains(
            "udp queue caps from engine config channel=96 writePumpItems=7 writePumpBytes=70000"))
        XCTAssertEqual(policy.udpIngressStaging.maxItemsPerFlow, 96)

        let core = TransparentProxyCore()
        core.attachEngine(engine, runtimePolicy: policy)
        defer { core.detachEngine(reason: 0) }
        let session = UdpFlowSession(
            core: core, flow: MockUdpFlow(), meta: udpMeta(port: 50_011))
        XCTAssertEqual(session.startWithDecision(), .intercept)
        XCTAssertEqual(session.ctx.writer?.policy, policy.udpWritePump)

        // The configured item cap, not the default, bounds the live pump.
        let writer = try XCTUnwrap(session.ctx.writer)
        for n in 0..<10 { writer.enqueue(tag(n), sentBy: ep()) }
        XCTAssertEqual(writer.dropCounts.items, 3)
        XCTAssertFalse(writer.testAdmissionSnapshot.closed)
    }

    func testDefaultEngineExportsDefaultQueueCaps() throws {
        let engine = try XCTUnwrap(RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson()))
        let policy = TransparentProxyRuntimePolicy(startup: try XCTUnwrap(engine.config()))
        XCTAssertEqual(policy.udpWritePump, .default)
        XCTAssertEqual(policy.udpWritePump, TransparentProxyRuntimePolicy.testDefaultsSnapshot.udpWritePump)
        XCTAssertEqual(
            policy.udpIngressStaging.maxItemsPerFlow,
            TransparentProxyRuntimePolicy.testDefaultsSnapshot.udpIngressStaging.maxItemsPerFlow)
    }

    func testOutOfRangeEngineCapsFailEngineConstruction() {
        for config in [
            TestFixtures.engineConfigJson(udpChannelCapacity: 0),
            TestFixtures.engineConfigJson(udpWritePumpMaxPendingItems: 0),
            TestFixtures.engineConfigJson(udpWritePumpMaxPendingBytes: 1_000),
        ] {
            XCTAssertNil(RamaTransparentProxyEngineHandle(engineConfigJson: config))
        }
    }

    func testRustChannelFullDropsAreReadThroughFfi() throws {
        let engine = try XCTUnwrap(RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson(udpChannelCapacity: 4)))
        let decision = engine.newUdpSession(
            meta: udpMeta(port: 50_012),
            onServerDatagram: { _, _ in },
            onClientReadDemand: { _ in },
            onServerClosed: {})
        guard case .intercept(let session) = decision else {
            return XCTFail("expected intercept")
        }
        // Not activated: the service never drains the four-slot channel.
        for n in 0..<10 { session.onClientDatagram(tag(n), peer: nil) }
        var expected = RamaUdpDropCountsBridge()
        expected.ingressChannelFull = 6
        XCTAssertEqual(engine.udpDropCounts(), expected)
        session.onClientClose()
    }

    func testMaintenanceTickReportsPerCauseDeltasFromBothSides() throws {
        let engine = try XCTUnwrap(RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson(udpChannelCapacity: 4)))
        let core = TransparentProxyCore()
        core.attachEngine(engine)
        defer { core.detachEngine(reason: 0) }
        let notices = Locked([String]())
        LifecycleLog.noticeOverride = { message in notices.withLock { $0.append(message) } }
        defer { LifecycleLog.noticeOverride = nil }
        let tick = { () -> String in
            core.testRunPeriodicMaintenance()
            return notices.withLock { $0.last { $0.contains("tproxy live-flow counts") } ?? "" }
        }
        _ = tick()

        let counters = try XCTUnwrap(core.engineLeaseForNewFlow()?.udpIngressStagingBudget.dropCounters)
        counters.record(.writerItems, datagrams: 2)
        counters.record(.stagingFlowItems, datagrams: 5)
        guard case .intercept(let session) = engine.newUdpSession(
            meta: udpMeta(port: 50_013), onServerDatagram: { _, _ in },
            onClientReadDemand: { _ in }, onServerClosed: {})
        else { return XCTFail("expected intercept") }
        for n in 0..<10 { session.onClientDatagram(tag(n), peer: nil) }
        session.onClientClose()

        let first = tick()
        for field in ["writerItems=2 ", "stagingFlowItems=5 ", "rustChannelFull=6 ", "writerBytes=0 "] {
            XCTAssertTrue(first.contains(field), "\(field) missing in \(first)")
        }
        let second = tick()
        for field in ["writerItems=0 ", "stagingFlowItems=0 ", "rustChannelFull=0 "] {
            XCTAssertTrue(second.contains(field), "\(field) missing in \(second)")
        }
        for message in [first, second] {
            print("RAMA_PRESSURE_TELEMETRY \(message)")
        }
    }

    func testDetachReportsOutgoingEngineDropsOnceAndReplacementStartsAtZero() throws {
        let core = TransparentProxyCore()
        let notices = Locked([String]())
        LifecycleLog.noticeOverride = { message in notices.withLock { $0.append(message) } }
        defer { LifecycleLog.noticeOverride = nil }
        let drops = { () -> [String] in
            notices.withLock { $0.filter { $0.contains("udpDrops[") } }
        }
        let tick = { () -> String in
            core.testRunPeriodicMaintenance()
            return drops().last ?? ""
        }

        let first = try makeEngine(channelCapacity: 4)
        core.attachEngine(first, runtimePolicy: try policy(for: first))
        _ = tick()
        overflowRustChannel(of: first, datagrams: 10)
        core.engineLeaseForNewFlow()?.udpIngressStagingBudget.dropCounters.record(.writerItems)
        core.detachEngine(reason: 0)

        let detachLines = drops().filter { $0.hasPrefix("tproxy udp drops at engine detach ") }
        XCTAssertEqual(detachLines.count, 1)
        let detach = try XCTUnwrap(detachLines.first)
        XCTAssertTrue(detach.contains("rustChannelFull=6 "), detach)
        XCTAssertTrue(detach.contains("writerItems=1 "), detach)

        let idle = tick()
        XCTAssertTrue(idle.contains("rustChannelFull=0 "), idle)
        XCTAssertTrue(idle.contains("writerItems=0 "), idle)

        let second = try makeEngine(channelCapacity: 4)
        core.attachEngine(second, runtimePolicy: try policy(for: second))
        defer { core.detachEngine(reason: 0) }
        overflowRustChannel(of: second, datagrams: 7)
        let replacement = tick()
        XCTAssertTrue(replacement.contains("rustChannelFull=3 "), replacement)
        XCTAssertTrue(replacement.contains("writerItems=0 "), replacement)
        let quiet = tick()
        XCTAssertTrue(quiet.contains("rustChannelFull=0 "), quiet)
        XCTAssertFalse(drops().contains { $0.range(of: "=-[0-9]", options: .regularExpression) != nil })
        for message in [detach, idle, replacement, quiet] {
            print("RAMA_PRESSURE_TELEMETRY \(message)")
        }
    }

    func testStagingStaysWithinTheProcessItemCeilingAtTheLargestConfiguration() {
        let policy = TransparentProxyRuntimePolicy(
            tcpWritePumpMaxPendingBytes: 1_024,
            flowPressureSoftCap: 0,
            flowPressureLowWater: 0,
            flowPressureIdleFloorMs: 1_000,
            liveFlowHardCap: 0,
            udpIdleTimeoutMs: 0,
            tcpStartInFlightHardCap: 8,
            tcpStartInFlightSoftCap: 4,
            tcpStartLatencyBreakerP95Ms: 100,
            tcpStartLatencyBreakerCloseP95Ms: 50,
            tcpPressureConnectTimeoutMs: 80,
            tcpBreakerConnectTimeoutMs: 40,
            flowRefusalPassthrough: false,
            udpChannelCapacity: 65_536)
        XCTAssertEqual(policy.udpIngressStaging.maxItemsPerGeneration, udpIngressStagingMaxItems)

        let counters = UdpDropCounters()
        let generation = UdpIngressGenerationStagingBudget(
            policy: policy.udpIngressStaging, automaticScheduling: false,
            dropCounters: counters)
        let perFlow = 20_000
        let empty = [Data](repeating: Data(), count: perFlow)
        let flows = (0..<2).map { _ in
            UdpIngressFlowStaging(generation: generation, policy: policy.udpIngressStaging)
        }
        let outcomes = flows.map { $0.stage(datagrams: empty, endpoints: nil) }
        let staged = outcomes.compactMap { $0.batch?.itemCount }.reduce(0, +)
        XCTAssertEqual(staged, udpIngressStagingMaxItems)
        XCTAssertEqual(generation.testRetainedItems, udpIngressStagingMaxItems)
        let dropped = UInt64(2 * perFlow - udpIngressStagingMaxItems)
        XCTAssertEqual(counters.snapshot()[.stagingGenerationItems], dropped)
        XCTAssertEqual(counters.snapshot().total, dropped)
        XCTAssertEqual(flows[1].dropCounts.generationItems, dropped)
        withExtendedLifetime(outcomes) {}
        flows.forEach { $0.close() }
    }

    func testDefaultPolicyStagingItemBudgetIsBelowTheCeiling() {
        let defaults = TransparentProxyRuntimePolicy.testDefaultsSnapshot.udpIngressStaging
        XCTAssertEqual(defaults.maxItemsPerGeneration, 32 * Int(defaultLiveFlowHardCap))
        XCTAssertLessThan(defaults.maxItemsPerGeneration, udpIngressStagingMaxItems)

        let counters = UdpDropCounters()
        let generation = UdpIngressGenerationStagingBudget(
            policy: defaults, automaticScheduling: false, dropCounters: counters)
        let staging = UdpIngressFlowStaging(generation: generation)
        do {
            let outcome = staging.stage(
                datagrams: (0..<32).map { payload($0, byteCount: 1_252) }, endpoints: nil)
            XCTAssertEqual(outcome.batch?.itemCount, 32)
        }
        XCTAssertEqual(counters.snapshot().total, 0)
        staging.close()
    }

    func testFlowChurnPersistsABoundedNumberOfDropLinesWithExactTotals() throws {
        let engine = try makeEngine(channelCapacity: 32)
        let core = TransparentProxyCore()
        core.attachEngine(engine, runtimePolicy: try policy(for: engine))
        defer { core.detachEngine(reason: 0) }
        let notices = Locked([String]())
        LifecycleLog.noticeOverride = { message in notices.withLock { $0.append(message) } }
        defer { LifecycleLog.noticeOverride = nil }
        core.testRunPeriodicMaintenance()
        let counters = try XCTUnwrap(core.engineLeaseForNewFlow()?.udpIngressStagingBudget.dropCounters)
        let before = counters.snapshot()

        let churn = TransparentProxyCore.persistedUdpFlowDropLinesPerTick * 4
        for index in 0..<churn {
            let session = UdpFlowSession(
                core: core, flow: MockUdpFlow(), meta: udpMeta(port: UInt16(50_100 + index)))
            XCTAssertEqual(session.startWithDecision(), .intercept)
            session.ctx.writer?.enqueue(Data(), sentBy: ep())
            session.ctx.terminate?(nil)
            session.flowQueue.sync {}
        }

        let flowLines = { notices.withLock { $0.filter { $0.hasPrefix("udp flow closed with drops") } } }
        XCTAssertEqual(flowLines().count, TransparentProxyCore.persistedUdpFlowDropLinesPerTick)
        XCTAssertEqual(counters.snapshot().since(before)[.writerEmpty], UInt64(churn))
        let tick = { () -> String in
            core.testRunPeriodicMaintenance()
            return notices.withLock { $0.last { $0.contains("udpDrops[") } ?? "" }
        }
        let summary = tick()
        XCTAssertTrue(summary.contains("writerEmpty=\(churn) "), summary)

        // A new tick window allows a fresh, still bounded, batch of lines.
        let session = UdpFlowSession(core: core, flow: MockUdpFlow(), meta: udpMeta(port: 50_099))
        XCTAssertEqual(session.startWithDecision(), .intercept)
        session.ctx.writer?.enqueue(Data(), sentBy: ep())
        session.ctx.terminate?(nil)
        session.flowQueue.sync {}
        XCTAssertEqual(flowLines().count, TransparentProxyCore.persistedUdpFlowDropLinesPerTick + 1)
    }

    func testDropCountsAreMonotonicAndDeltasSubtractPerCause() {
        let counters = UdpDropCounters()
        counters.record(.writerItems, datagrams: 3)
        let first = counters.snapshot()
        counters.record(.writerItems)
        counters.record(.stagingFlowItems, datagrams: 8)
        counters.record(.writerBytes, datagrams: 0)
        let delta = counters.snapshot().since(first)
        XCTAssertEqual(delta[.writerItems], 1)
        XCTAssertEqual(delta[.stagingFlowItems], 8)
        XCTAssertEqual(delta.total, 9)
        XCTAssertTrue(delta.logFields().hasPrefix("writerItems=1 writerBytes=0 "))
    }

    // MARK: - Fixtures

    private func makeEngine(channelCapacity: Int) throws -> RamaTransparentProxyEngineHandle {
        try XCTUnwrap(RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson(udpChannelCapacity: channelCapacity)))
    }

    private func policy(
        for engine: RamaTransparentProxyEngineHandle
    ) throws -> TransparentProxyRuntimePolicy {
        RamaTransparentProxyProvider.makeRuntimePolicy(from: try XCTUnwrap(engine.config()))
    }

    /// An inactive session never drains its channel, so every datagram beyond
    /// the channel capacity counts as `rustChannelFull`.
    private func overflowRustChannel(of engine: RamaTransparentProxyEngineHandle, datagrams: Int) {
        guard case .intercept(let session) = engine.newUdpSession(
            meta: udpMeta(port: 50_014), onServerDatagram: { _, _ in },
            onClientReadDemand: { _ in }, onServerClosed: {})
        else { return XCTFail("expected intercept") }
        for n in 0..<datagrams { session.onClientDatagram(tag(n), peer: nil) }
        session.onClientClose()
    }

    private struct PumpFixture {
        let flow: MockUdpFlow
        let queue: DispatchQueue
        let pump: UdpClientWritePump
        let counters: UdpDropCounters
    }

    private func makePump(
        policy: UdpWritePumpPolicy, budget: WriterMemoryBudget = WriterMemoryBudget()
    ) -> PumpFixture {
        let flow = MockUdpFlow()
        let queue = DispatchQueue(label: "rama.test.udp.drop-counters", qos: .utility)
        let counters = UdpDropCounters()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in },
            writerMemoryBudget: budget, policy: policy, dropCounters: counters)
        return PumpFixture(flow: flow, queue: queue, pump: pump, counters: counters)
    }

    private func assertOnly(
        _ fx: PumpFixture,
        writer: WritableKeyPath<UdpWriterDropCounts, UInt64>,
        cause: UdpDropCause,
        count: UInt64,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        var expected = UdpWriterDropCounts()
        expected[keyPath: writer] = count
        XCTAssertEqual(fx.pump.dropCounts, expected, file: file, line: line)
        var global = UdpDropCounts()
        global[cause] = count
        XCTAssertEqual(fx.counters.snapshot(), global, file: file, line: line)
        XCTAssertFalse(fx.pump.testAdmissionSnapshot.closed, file: file, line: line)
    }

    /// Open the pump, complete every write, and check the flow stayed open
    /// and delivered exactly the admitted replies.
    private func assertDrainsOpen(
        _ fx: PumpFixture, expected: [Data],
        file: StaticString = #filePath, line: UInt = #line
    ) {
        fx.pump.markOpened()
        fx.queue.sync {}
        var written: [Data] = []
        var completed = 0
        while completed < fx.flow.writtenBatches.count {
            written += fx.flow.writtenBatches[completed].datagrams
            XCTAssertTrue(fx.flow.completePendingWrite(), file: file, line: line)
            completed += 1
            fx.queue.sync {}
        }
        XCTAssertEqual(written, expected, file: file, line: line)
        XCTAssertFalse(fx.pump.testAdmissionSnapshot.closed, file: file, line: line)
        XCTAssertEqual(fx.flow.closeWriteCallCount, 0, file: file, line: line)
        fx.pump.close()
        fx.queue.sync {}
    }

    private func udpMeta(port: UInt16) -> RamaTransparentProxyFlowMetaBridge {
        RamaTransparentProxyFlowMetaBridge(
            protocolRaw: 2, remoteHost: "127.0.0.1", remotePort: port,
            localHost: nil, localPort: 0, sourceAppSigningIdentifier: nil,
            sourceAppBundleIdentifier: nil, sourceAppAuditToken: nil,
            sourceAppPid: 4242)
    }

    private func ep() -> NWHostEndpoint { NWHostEndpoint(hostname: "127.0.0.1", port: "5353") }
    private func tag(_ n: Int) -> Data { Data([UInt8(n >> 8), UInt8(n & 0xff)]) }
    private func payload(_ n: Int, byteCount: Int) -> Data {
        Data(repeating: UInt8(truncatingIfNeeded: n), count: byteCount)
    }
}
