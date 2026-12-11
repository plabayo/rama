import Darwin
import Foundation
import NetworkExtension
import RamaAppleNEFFI
import func RamaAppleNetwork.rama_nw_legacy_ipv6_address
import func RamaAppleNetwork.rama_nw_legacy_ipv6_endpoint
import XCTest

@testable import RamaAppleNetworkExtension

/// Drives `UdpClientWritePump`'s `flow.writeDatagrams` completion path —
/// the success-drain (write done → flush the next queued reply) and the
/// write-error terminate (close + onTerminalError) — plus the drop-on-full
/// lossy bound. `MockUdpFlow.completePendingWrite` exists but had no callers,
/// so these branches were entirely uncovered.
final class UdpClientWritePumpDrainTests: XCTestCase {

    private final class CompletionDiscardingUdpFlow: UdpFlowWritable,
        @unchecked Sendable
    {
        private let writes = Locked(0)

        func writeDatagrams(
            _ datagrams: [Data],
            sentBy remoteEndpoints: [NWEndpoint],
            completionHandler: @escaping @Sendable (Error?) -> Void
        ) {
            XCTAssertEqual(datagrams.count, remoteEndpoints.count)
            writes.withLock { $0 += 1 }
            // Deliberately retain neither payload arrays nor completion.
        }

        var writeCount: Int { writes.withLock { $0 } }
    }

    private final class BlockingSubmissionUdpFlow: UdpFlowWritable, @unchecked Sendable {
        let entered = DispatchSemaphore(value: 0)
        let proceed = DispatchSemaphore(value: 0)

        func writeDatagrams(
            _ datagrams: [Data], sentBy remoteEndpoints: [NWEndpoint],
            completionHandler: @escaping @Sendable (Error?) -> Void
        ) {
            entered.signal()
            XCTAssertEqual(proceed.wait(timeout: .now() + 30), .success)
        }
    }

    func testSlowKernelSubmissionDoesNotBlockReplyAdmission() {
        let flow = BlockingSubmissionUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()
        pump.enqueue(tag(1), sentBy: ep())
        XCTAssertEqual(flow.entered.wait(timeout: .now() + 5), .success)

        let admitted = expectation(description: "reply admitted during kernel submission")
        DispatchQueue.global().async {
            pump.enqueue(Data([0, 2]), sentBy: NWHostEndpoint(hostname: "127.0.0.1", port: "5353"))
            admitted.fulfill()
        }
        wait(for: [admitted], timeout: 5)
        flow.proceed.signal()
        pump.close()
        queue.sync {}
        XCTAssertEqual(pump.testAdmissionSnapshot.acceptedDispatches, 2)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
    }

    func testCapacityDropsEmitSampledReleaseTelemetry() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let logs = Locked<[FlowLogMessage]>([])
        let pump = UdpClientWritePump(
            flow: flow, queue: queue,
            logger: { message in logs.withLock { $0.append(message) } },
            onTerminalError: { _ in })
        for _ in 0..<(udpWritePumpMaxPending + 9) { pump.enqueue(tag(1), sentBy: ep()) }
        let samples = logs.withLock { $0 }
        XCTAssertEqual(samples.count, 4)
        XCTAssertTrue(samples.allSatisfy { $0.level == .info && $0.publicText == $0.text })
        XCTAssertTrue(samples.last?.text.contains("cumulative_dropped_items=8 ") == true)
        XCTAssertTrue(samples.last?.text.contains("cumulative_dropped_bytes=16 ") == true)
        XCTAssertEqual(pump.testAdmissionSnapshot.droppedFull, 9)
        pump.close()
        queue.sync {}
    }

    func testEmptyDatagramIsDroppedBetweenWritesAndPumpStaysOpen() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let logs = Locked<[FlowLogMessage]>([])
        let terminal = Locked(0)
        let pump = UdpClientWritePump(
            flow: flow, queue: queue,
            logger: { message in logs.withLock { $0.append(message) } },
            onTerminalError: { _ in terminal.withLock { $0 += 1 } })
        pump.enqueue(tag(1), sentBy: ep())
        pump.enqueue(Data(), sentBy: ep())
        pump.enqueue(tag(2), sentBy: ep())
        pump.markOpened()
        queue.sync {}

        XCTAssertEqual(flow.writtenBatches.count, 1)
        XCTAssertEqual(flow.writtenBatches.first?.datagrams, [tag(1), tag(2)])
        XCTAssertTrue(flow.completePendingWrite())
        queue.sync {}
        XCTAssertEqual(pump.testAdmissionSnapshot.droppedEmpty, 1)
        XCTAssertEqual(pump.testAdmissionSnapshot.droppedFull, 0)
        XCTAssertFalse(pump.testAdmissionSnapshot.closed)
        XCTAssertEqual(terminal.withLock { $0 }, 0)
        let texts = logs.withLock { $0.map(\.text) }
        XCTAssertEqual(texts.filter { $0.contains("reason=empty_datagram") }.count, 1)

        pump.enqueue(tag(3), sentBy: ep())
        queue.sync {}
        XCTAssertEqual(flow.writtenBatches.first?.datagrams, [tag(3)])
        pump.close()
        queue.sync {}
    }

    func testLoneEmptyDatagramWritesNothingAndPumpStaysOpen() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let logs = Locked<[FlowLogMessage]>([])
        let terminal = Locked(0)
        let pump = UdpClientWritePump(
            flow: flow, queue: queue,
            logger: { message in logs.withLock { $0.append(message) } },
            onTerminalError: { _ in terminal.withLock { $0 += 1 } })
        pump.markOpened()
        // Borrowed admission uses try-lock and must not contend with startup here.
        queue.sync {}
        pump.enqueue(Data(), sentBy: ep())
        // Borrowed Rust replies take the same admission path and
        // must be dropped before materializing.
        pump.enqueueBorrowed(
            RamaBytesView(ptr: nil, len: 0),
            peerView: RamaUdpPeerView(
                present: false, host_utf8: nil, host_utf8_len: 0, port: 0, scope_id: 0))
        for _ in 0..<6 { pump.enqueue(Data(), sentBy: ep()) }
        queue.sync {}

        XCTAssertTrue(flow.writtenBatches.isEmpty)
        let snapshot = pump.testAdmissionSnapshot
        XCTAssertEqual(snapshot.droppedEmpty, 8)
        XCTAssertEqual(snapshot.acceptedDispatches, 0)
        XCTAssertEqual(snapshot.borrowedMaterializations, 0)
        XCTAssertEqual(snapshot.retainedItems, 0)
        XCTAssertFalse(snapshot.closed)
        XCTAssertEqual(terminal.withLock { $0 }, 0)
        // Sampled at 1, 2, 4 and 8 drops.
        let texts = logs.withLock { $0.map(\.text) }
        XCTAssertEqual(texts.filter { $0.contains("reason=empty_datagram") }.count, 4)

        pump.enqueue(tag(1), sentBy: ep())
        queue.sync {}
        XCTAssertEqual(flow.writtenBatches.first?.datagrams, [tag(1)])
        pump.close()
        queue.sync {}
    }

    private func makeQueue() -> DispatchQueue {
        DispatchQueue(label: "rama.tproxy.udp.write.drain.test", qos: .utility)
    }
    private func ep(_ port: UInt16 = 5353) -> NWHostEndpoint {
        NWHostEndpoint(hostname: "127.0.0.1", port: "\(port)")
    }
    private func tag(_ n: Int) -> Data { Data([UInt8(n >> 8), UInt8(n & 0xff)]) }
    private func tagOf(_ d: Data) -> Int { Int(d[0]) << 8 | Int(d[1]) }
    private func taggedPayload(_ n: Int, byteCount: Int) -> Data {
        precondition(byteCount >= 2)
        var data = tag(n)
        data.append(Data(repeating: UInt8(truncatingIfNeeded: n), count: byteCount - 2))
        return data
    }

    // MARK: - success drain

    /// `writeDatagrams` is caller-serial: the pump holds one batch in flight
    /// and queues the rest. When the in-flight write completes successfully,
    /// the pump must flush the NEXT queued reply (phase .writing → .idle →
    /// flush). The completion success path had zero coverage.
    func testSuccessfulWriteDrainsNextQueued() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()

        pump.enqueue(tag(1), sentBy: ep())
        queue.sync {}
        pump.enqueue(tag(2), sentBy: ep())
        queue.sync {}
        XCTAssertEqual(flow.writtenBatches.count, 1, "only the first write is in flight")
        XCTAssertEqual(flow.writtenBatches.first.map { tagOf($0.datagrams[0]) }, 1)

        XCTAssertTrue(flow.completePendingWrite(error: nil), "complete the in-flight write")
        queue.sync {}
        XCTAssertEqual(flow.writtenBatches.count, 1, "second reply now flushed after the first drained")
        XCTAssertEqual(flow.writtenBatches.first.map { tagOf($0.datagrams[0]) }, 2)
    }

    func testBacklogUsesBoundedBatchesAndPreservesFIFO() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()

        // Keep one call in flight so the following arrivals form a
        // deterministic backlog rather than racing the serial flow queue.
        pump.enqueue(tag(0), sentBy: ep(5_000))
        queue.sync {}
        for n in 1...70 {
            pump.enqueue(tag(n), sentBy: ep(UInt16(5_000 + n)))
        }
        queue.sync {}

        var batchSizes: [Int] = []
        var drainedTags: [Int] = []
        while let batch = flow.writtenBatches.first {
            batchSizes.append(batch.datagrams.count)
            XCTAssertEqual(batch.datagrams.count, batch.sentBy.count)
            XCTAssertLessThanOrEqual(batch.datagrams.count, udpWritePumpMaxBatchItems)
            XCTAssertLessThanOrEqual(
                batch.datagrams.reduce(0) { $0 + $1.count },
                udpWritePumpMaxBatchBytes)

            for (datagram, endpoint) in zip(batch.datagrams, batch.sentBy) {
                let n = tagOf(datagram)
                drainedTags.append(n)
                XCTAssertEqual(
                    String(describing: endpoint),
                    String(describing: ep(UInt16(5_000 + n))),
                    "payload and peer must remain paired at every batch index")
            }
            XCTAssertTrue(flow.completePendingWrite(error: nil))
            queue.sync {}
        }

        XCTAssertEqual(batchSizes, [1, 32, 32, 6])
        XCTAssertEqual(drainedTags, Array(0...70))
        XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 0)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
    }

    func testBatchByteCeilingPreservesPairingAndReservationAccounting() throws {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()
        pump.enqueue(tag(0), sentBy: ep(5_000))
        queue.sync {}

        let itemBytes = udpWritePumpMaxBatchBytes / 2
        for n in 1...3 {
            pump.enqueue(
                taggedPayload(n, byteCount: itemBytes),
                sentBy: ep(UInt16(5_000 + n)))
        }
        queue.sync {}
        XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 3)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 2 + 3 * itemBytes)

        XCTAssertTrue(flow.completePendingWrite(error: nil))
        queue.sync {}
        var batch = flow.writtenBatches.first
        XCTAssertEqual(try XCTUnwrap(batch).datagrams.map(tagOf), [1, 2])
        XCTAssertEqual(
            try XCTUnwrap(batch).datagrams.reduce(0) { $0 + $1.count },
            udpWritePumpMaxBatchBytes)
        XCTAssertEqual(
            try XCTUnwrap(batch).sentBy.map(String.init(describing:)),
            [ep(5_001), ep(5_002)].map(String.init(describing:)))
        // The in-flight batch remains charged; only its waiting count moved.
        XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 1)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 3 * itemBytes)

        XCTAssertTrue(flow.completePendingWrite(error: nil))
        queue.sync {}
        XCTAssertEqual(
            pump.testAdmissionSnapshot.retainedBytes,
            3 * itemBytes,
            "an inspection alias of the completed write keeps its payload charged")
        batch = nil
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, itemBytes)
        batch = flow.writtenBatches.first
        XCTAssertEqual(try XCTUnwrap(batch).datagrams.map(tagOf), [3])
        XCTAssertEqual(
            try XCTUnwrap(batch).sentBy.map(String.init(describing:)),
            [String(describing: ep(5_003))])
        XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 0)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, itemBytes)

        XCTAssertTrue(flow.completePendingWrite(error: nil))
        queue.sync {}
        XCTAssertEqual(
            pump.testAdmissionSnapshot.retainedBytes,
            itemBytes,
            "the final inspection alias still owns the completed payload")
        batch = nil
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
    }

    func testGracefulCloseStopsAdmissionAndDrainsAcceptedRepliesInFIFOOrder() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()
        // Enqueue together so the inbox produces one batch.
        queue.sync {
            pump.enqueue(tag(1), sentBy: ep())
            pump.enqueue(tag(2), sentBy: ep())
        }
        queue.sync {}

        var drainResult: Bool?
        let drained = expectation(description: "accepted replies drained")
        pump.closeWhenDrained(timeoutMs: 1_000) { result in
            drainResult = result
            drained.fulfill()
        }
        // Admission closes before the queue handles the drain.
        pump.enqueue(tag(3), sentBy: ep())
        XCTAssertEqual(pump.testAdmissionSnapshot.acceptedDispatches, 2)
        XCTAssertEqual(pump.dropCounts.closed, 1)

        queue.sync { XCTAssertNil(drainResult) }
        XCTAssertEqual(flow.writtenBatches.map(\.datagrams), [[tag(1), tag(2)]])
        XCTAssertTrue(flow.completePendingWrite(error: nil))

        wait(for: [drained], timeout: 2)
        queue.sync {}
        XCTAssertEqual(drainResult, true)
        XCTAssertTrue(flow.writtenBatches.isEmpty)
        XCTAssertTrue(pump.testAdmissionSnapshot.closed)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
    }

    func testGracefulCloseBackstopForcesClosedWhenKernelWriteNeverCompletes() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()
        pump.enqueue(tag(1), sentBy: ep())
        queue.sync {}
        // Admitted after the first write is in flight, so it waits.
        pump.enqueue(tag(2), sentBy: ep())
        queue.sync {}

        var drainResult: Bool?
        let forced = expectation(description: "drain backstop")
        pump.closeWhenDrained(timeoutMs: 20) { result in
            drainResult = result
            forced.fulfill()
        }

        wait(for: [forced], timeout: 2)
        queue.sync {}
        XCTAssertEqual(drainResult, false)
        XCTAssertEqual(pump.testDrainBackstopScheduleCount, 1)
        XCTAssertTrue(pump.testAdmissionSnapshot.closed)
        XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 0)
        XCTAssertEqual(
            pump.testAdmissionSnapshot.retainedBytes, 2,
            "the in-flight payload remains physically retained after forced close")

        // A late kernel completion is ignored and cannot restart the pump.
        XCTAssertTrue(flow.completePendingWrite(error: nil))
        queue.sync {}
        XCTAssertTrue(flow.writtenBatches.isEmpty)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
    }

    func testGracefulCloseBeforeOpenCompletesWhenNothingWasAccepted() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })

        var drainResult: Bool?
        let drained = expectation(description: "unopened empty pump drained")
        pump.closeWhenDrained(timeoutMs: 1_000) { result in
            drainResult = result
            drained.fulfill()
        }

        wait(for: [drained], timeout: 2)
        XCTAssertEqual(drainResult, true)
        XCTAssertEqual(
            pump.testDrainBackstopScheduleCount, 0,
            "an empty drain must not leave a canceled delayed work item")
        XCTAssertTrue(pump.testAdmissionSnapshot.closed)
        XCTAssertTrue(flow.writtenBatches.isEmpty)
    }

    func testOnQueueGracefulCloseWaitsForAcceptedDispatchBacklog() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()
        queue.sync {}

        var drainResult: Bool?
        let drained = expectation(description: "accepted dispatch backlog drained")
        queue.sync {
            // Reserve from another thread while the flow queue is occupied.
            // Its accepted dispatch must land behind this block.
            let enqueued = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                pump.enqueue(self.tag(1), sentBy: self.ep())
                enqueued.signal()
            }
            XCTAssertEqual(enqueued.wait(timeout: .now() + 1), .success)
            XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 1)

            pump.closeWhenDrained(timeoutMs: 1_000) { result in
                drainResult = result
                drained.fulfill()
            }
            XCTAssertNil(
                drainResult,
                "an accepted dispatch behind the active queue block is not drained yet")
        }

        queue.sync {}
        XCTAssertEqual(flow.writtenBatches.first.map { tagOf($0.datagrams[0]) }, 1)
        XCTAssertTrue(flow.completePendingWrite(error: nil))
        wait(for: [drained], timeout: 2)
        XCTAssertEqual(drainResult, true)
        XCTAssertTrue(pump.testAdmissionSnapshot.closed)
    }

    // MARK: - write-error terminate

    /// A non-nil `writeDatagrams` completion error must terminate the pump:
    /// close it, clear the queue, and fire `onTerminalError`. Further
    /// enqueues are then dropped (no new writes).
    func testWriteErrorTerminatesPumpAndFiresCallback() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        var terminalError: Error?
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { terminalError = $0 })
        pump.markOpened()

        pump.enqueue(tag(0), sentBy: ep())
        queue.sync {}
        for n in 1...40 { pump.enqueue(tag(n), sentBy: ep()) }
        queue.sync {}

        // Move the backlog into one full in-flight batch plus an eight-item
        // tail, then fail the batched call.
        XCTAssertTrue(flow.completePendingWrite(error: nil))
        queue.sync {}
        XCTAssertEqual(flow.writtenBatches.first?.datagrams.count, udpWritePumpMaxBatchItems)
        XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 8)

        XCTAssertTrue(
            flow.completePendingWrite(error: NSError(domain: NSPOSIXErrorDomain, code: Int(EPIPE))))
        queue.sync {}

        XCTAssertEqual(
            (terminalError as NSError?)?.code, Int(EPIPE), "write error must fire onTerminalError")
        XCTAssertTrue(pump.testAdmissionSnapshot.closed)
        XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 0)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)

        // Pump is closed: the queued tail was dropped and further enqueues
        // produce no writes.
        pump.enqueue(tag(41), sentBy: ep())
        queue.sync {}
        XCTAssertTrue(
            flow.writtenBatches.isEmpty, "a terminated pump must not issue further writes")
    }

    func testCloseWhileWritingIgnoresLateCompletion() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        var terminalCount = 0
        let pump = UdpClientWritePump(
            flow: flow,
            queue: queue,
            logger: { _ in },
            onTerminalError: { _ in terminalCount += 1 })
        pump.markOpened()
        pump.enqueue(tag(0), sentBy: ep())
        queue.sync {}
        for n in 1...3 { pump.enqueue(tag(n), sentBy: ep()) }
        queue.sync {}

        XCTAssertTrue(flow.completePendingWrite(error: nil))
        queue.sync {}
        XCTAssertEqual(flow.writtenBatches.first?.datagrams.map(tagOf), [1, 2, 3])
        pump.close()
        queue.sync {}
        XCTAssertTrue(flow.completePendingWrite(error: nil))
        queue.sync {}

        pump.enqueue(tag(4), sentBy: ep())
        queue.sync {}
        XCTAssertTrue(flow.writtenBatches.isEmpty)
        XCTAssertEqual(terminalCount, 0)
        XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 0)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
    }

    func testOnQueueClosePrecedesAlreadyQueuedWriteCompletion() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()
        pump.enqueue(tag(1), sentBy: ep())
        queue.sync {}
        pump.enqueue(tag(2), sentBy: ep())
        queue.sync {}
        XCTAssertEqual(pump.testAdmissionSnapshot.waiting, 1)

        let blockerStarted = DispatchSemaphore(value: 0)
        let releaseBlocker = DispatchSemaphore(value: 0)
        queue.async {
            blockerStarted.signal()
            releaseBlocker.wait()
        }
        XCTAssertEqual(blockerStarted.wait(timeout: .now() + 1), .success)

        // Termination is ahead of the in-flight completion on the same queue.
        // Closing the pump must be immediate in that block; otherwise the
        // completion flushes tag 2 after the kernel write half is closed.
        queue.async {
            pump.close()
            flow.closeWriteWithError(nil)
        }
        XCTAssertTrue(flow.completePendingWrite(error: nil))
        releaseBlocker.signal()
        queue.sync {}

        XCTAssertTrue(flow.writtenBatches.isEmpty)
        XCTAssertEqual(flow.writeAfterCloseCount, 0)
    }

    // MARK: - drop-on-full lossy bound

    /// UDP is lossy: once `pending.count >= udpWritePumpMaxPending` (256) the
    /// pump drops the NEWEST datagram rather than buffer without bound. With
    /// one batch in flight + 256 queued, enqueueing past that drops the
    /// latest arrivals; the older 257 (1 in flight + 256 queued) are retained
    /// in FIFO order.
    func testDropsNewestWhenQueueFull() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        var activityCount = 0
        let pump = UdpClientWritePump(
            flow: flow,
            queue: queue,
            logger: { _ in },
            onTerminalError: { _ in },
            onActivity: { activityCount += 1 }
        )
        pump.markOpened()

        // Establish the first write in flight before filling the waiting-work
        // budget. Otherwise the producer loop races the flow queue: a starved
        // queue accepts only 256 waiting datagrams, while a scheduled queue
        // moves tag 0 in flight soon enough to accept 257 total.
        pump.enqueue(tag(0), sentBy: ep())
        queue.sync {}
        XCTAssertEqual(flow.writtenBatches.count, 1)

        // 260 attributed datagrams; never complete the in-flight write so the
        // queue backs up to the cap. Retained = 1 in-flight + 256 queued =
        // tags 0...256; tags 257,258,259 are dropped (newest-first).
        let total = 260
        for n in 1..<total { pump.enqueue(tag(n), sentBy: ep()) }
        queue.sync {}
        XCTAssertEqual(
            activityCount, total,
            "received datagrams remain activity even when the lossy queue drops them"
        )

        var drained: [Int] = []
        var batchSizes: [Int] = []
        while let batch = flow.writtenBatches.first {
            batchSizes.append(batch.datagrams.count)
            drained.append(contentsOf: batch.datagrams.map(tagOf))
            XCTAssertTrue(flow.completePendingWrite(error: nil))
            queue.sync {}
        }

        XCTAssertEqual(
            drained, Array(0...256),
            "the oldest 257 datagrams are retained in FIFO order; the newest are dropped on overflow")
        XCTAssertEqual(
            batchSizes, [1] + Array(repeating: udpWritePumpMaxBatchItems, count: 8),
            "257 retained datagrams require nine callbacks rather than one callback per datagram")
    }

    func testDispatchBacklogIsBoundedBeforeFlowQueueRuns() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        var activityCount = 0
        let pump = UdpClientWritePump(
            flow: flow,
            queue: queue,
            logger: { _ in },
            onTerminalError: { _ in },
            onActivity: { activityCount += 1 }
        )
        pump.markOpened()
        pump.enqueue(tag(0), sentBy: ep())
        queue.sync {}

        let blockerStarted = DispatchSemaphore(value: 0)
        let releaseBlocker = DispatchSemaphore(value: 0)
        queue.async {
            blockerStarted.signal()
            releaseBlocker.wait()
        }
        XCTAssertEqual(blockerStarted.wait(timeout: .now() + 1), .success)

        for n in 1...10_000 { pump.enqueue(tag(n), sentBy: ep()) }
        let saturated = pump.testAdmissionSnapshot
        XCTAssertEqual(saturated.waiting, udpWritePumpMaxPending)
        XCTAssertEqual(saturated.acceptedDispatches, 257)
        XCTAssertEqual(saturated.droppedFull, 9_744)
        XCTAssertEqual(saturated.fullLogCount, 14)
        XCTAssertEqual(activityCount, 10_001)

        pump.close()
        for n in 10_001...10_100 { pump.enqueue(tag(n), sentBy: ep()) }
        XCTAssertEqual(pump.testAdmissionSnapshot.acceptedDispatches, 257)
        XCTAssertEqual(activityCount, 10_001)

        releaseBlocker.signal()
        queue.sync {}
        let closed = pump.testAdmissionSnapshot
        XCTAssertTrue(closed.closed)
        XCTAssertEqual(closed.waiting, 0)
        XCTAssertEqual(
            closed.retainedBytes, 2,
            "close retires queued work but not the kernel-retained in-flight datagram")
        XCTAssertTrue(flow.completePendingWrite(error: nil))
        queue.sync {}
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
    }

    func testHighWaterLogCountIsBoundedToConstantBuckets() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })

        // While unopened, accepted entries accumulate to every HWM bucket.
        for n in 0..<udpWritePumpMaxPending {
            pump.enqueue(tag(n), sentBy: ep())
        }
        pump.markOpened()
        queue.sync {}

        XCTAssertEqual(pump.testPendingHwmLogCount, 3)
        pump.close()
        queue.sync {}
    }

    func testRetainedByteBudgetIncludesInFlightWrite() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()

        let packet = Data(repeating: 0x5a, count: udpWritePumpMaxDatagramBytes)
        for _ in 0..<4 { pump.enqueue(packet, sentBy: ep()) }
        pump.enqueue(Data(repeating: 0x5a, count: 4), sentBy: ep())
        queue.sync {}
        pump.enqueue(Data([0xff]), sentBy: ep())
        queue.sync {}

        var snapshot = pump.testAdmissionSnapshot
        XCTAssertEqual(snapshot.retainedBytes, udpWritePumpMaxRetainedBytes)
        XCTAssertEqual(snapshot.droppedFull, 1)
        let retainedAfterCompletion = [
            3 * packet.count + 4,
            2 * packet.count + 4,
            packet.count + 4,
            4,
            0,
        ]
        for expectedRetainedBytes in retainedAfterCompletion {
            XCTAssertTrue(flow.completePendingWrite(error: nil))
            queue.sync {}
            snapshot = pump.testAdmissionSnapshot
            XCTAssertEqual(snapshot.retainedBytes, expectedRetainedBytes)
        }
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
    }

    func testDatagramAdmissionMatchesExactRustU16Boundary() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()
        pump.enqueue(
            Data(repeating: 0, count: udpWritePumpMaxDatagramBytes),
            sentBy: ep())
        pump.enqueue(
            Data(repeating: 0, count: udpWritePumpMaxDatagramBytes + 1),
            sentBy: ep())
        queue.sync {}

        XCTAssertEqual(
            flow.writtenBatches.first?.datagrams.first?.count,
            udpWritePumpMaxDatagramBytes)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, udpWritePumpMaxDatagramBytes)
        XCTAssertEqual(pump.testAdmissionSnapshot.droppedFull, 1)
        XCTAssertTrue(flow.completePendingWrite(error: nil))
        queue.sync {}
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
    }

    func testOffQueueCloseWinsFinalWriteGate() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        for n in 1...5 { pump.enqueue(tag(n), sentBy: ep(UInt16(5_000 + n))) }
        queue.sync {}

        let atGate = DispatchSemaphore(value: 0)
        let releaseGate = DispatchSemaphore(value: 0)
        pump.testBeforeWriteGate = {
            atGate.signal()
            releaseGate.wait()
        }
        pump.markOpened()
        XCTAssertEqual(atGate.wait(timeout: .now() + 1), .success)
        pump.close()
        releaseGate.signal()
        queue.sync {}

        XCTAssertTrue(flow.writtenBatches.isEmpty)
        XCTAssertEqual(flow.writeAfterCloseCount, 0)
    }

    func testBorrowedViewsAreCopiedOnlyAfterAdmission() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()
        // Borrowed admission uses try-lock and must not contend with startup here.
        queue.sync {}

        var payload = Array("hello".utf8)
        var host = Array("127.0.0.1".utf8)
        payload.withUnsafeMutableBufferPointer { payloadBuffer in
            host.withUnsafeMutableBufferPointer { hostBuffer in
                pump.enqueueBorrowed(
                    RamaBytesView(ptr: payloadBuffer.baseAddress, len: payloadBuffer.count),
                    peerView: RamaUdpPeerView(
                        present: true,
                        host_utf8: UnsafePointer(hostBuffer.baseAddress),
                        host_utf8_len: hostBuffer.count,
                        port: 5353,
                        scope_id: 0))
            }
        }
        payload = Array(repeating: 0, count: payload.count)
        host = Array(repeating: 0, count: host.count)
        queue.sync {}

        XCTAssertEqual(flow.writtenBatches.first?.datagrams, [Data("hello".utf8)])
        XCTAssertEqual(
            flow.writtenBatches.first?.sentBy.first.map(String.init(describing:)),
            String(describing: ep()))
        XCTAssertEqual(pump.testAdmissionSnapshot.borrowedMaterializations, 1)

        // Fill the remaining retained-byte budget with individually valid
        // datagrams; the rejected borrowed callback must not materialize.
        for _ in 0..<3 {
            pump.enqueue(Data(repeating: 0, count: udpWritePumpMaxDatagramBytes), sentBy: ep())
        }
        pump.enqueue(
            Data(repeating: 0, count: udpWritePumpMaxDatagramBytes - 1), sentBy: ep())
        queue.sync {}
        var dropped = [UInt8](repeating: 1, count: 1)
        dropped.withUnsafeMutableBufferPointer { buffer in
            pump.enqueueBorrowed(
                RamaBytesView(ptr: buffer.baseAddress, len: buffer.count),
                peerView: RamaUdpPeerView(
                    present: false,
                    host_utf8: nil,
                    host_utf8_len: 0,
                    port: 0,
                    scope_id: 0))
        }
        XCTAssertEqual(pump.testAdmissionSnapshot.borrowedMaterializations, 1)
    }

    func testBorrowedEndpointsRetainDistinctIPv6FlowLabels() throws {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()

        let payload = [UInt8(1)]
        var nativeLabels: [UInt32] = []
        let labels = [UInt32(0x00010203), UInt32(0x00040506)]
        for (host, zone) in [("::1", UInt32(0)), ("fe80::1", UInt32(1))] {
            for label in labels {
                let peer = RamaUdpPeer(host: host, port: 5353, scopeId: zone, flowInfo: label)
                var address = try XCTUnwrap(peer.ipv6SocketAddress())
                XCTAssertEqual(address.sin6_flowinfo, label.bigEndian)
                XCTAssertEqual(ramaUdpPeer(from: address)?.flowInfo, label)
                let native = try XCTUnwrap(rama_nw_legacy_ipv6_endpoint(&address) as? NWEndpoint)
                var reported = sockaddr_in6()
                XCTAssertTrue(rama_nw_legacy_ipv6_address(native, &reported))
                nativeLabels.append(UInt32(bigEndian: reported.sin6_flowinfo))
            }
            // Keep the drain from contending with borrowed admission in this test.
            queue.sync {
                Array(host.utf8).withUnsafeBufferPointer { hostBytes in
                    payload.withUnsafeBufferPointer { bytes in
                        for label in labels {
                            pump.enqueueBorrowed(
                                RamaBytesView(ptr: bytes.baseAddress, len: bytes.count),
                                peerView: RamaUdpPeerViewV2(
                                    peer: RamaUdpPeerView(
                                        present: true, host_utf8: hostBytes.baseAddress,
                                        host_utf8_len: hostBytes.count, port: 5353, scope_id: zone),
                                    flow_info: label))
                        }
                    }
                }
            }
        }
        queue.sync {}

        var endpoints: [NWEndpoint] = []
        while let batch = flow.writtenBatches.first {
            endpoints += batch.sentBy
            XCTAssertTrue(flow.completePendingWrite(error: nil))
            queue.sync {}
        }
        XCTAssertEqual(endpoints.count, 4)
        guard endpoints.count == 4 else { return }
        XCTAssertFalse(endpoints[0] === endpoints[1])
        XCTAssertFalse(endpoints[2] === endpoints[3])
        let emitted = endpoints.map { endpoint -> UInt32 in
            var reported = sockaddr_in6()
            XCTAssertTrue(rama_nw_legacy_ipv6_address(endpoint, &reported))
            return UInt32(bigEndian: reported.sin6_flowinfo)
        }
        XCTAssertEqual(emitted, nativeLabels)
        let peers = try endpoints.map { try XCTUnwrap(ramaUdpPeer(from: $0)) }
        XCTAssertEqual(peers.map(\.scopeId), [0, 0, 1, 1])
        XCTAssertEqual(peers.map(\.flowInfo), nativeLabels)
        let requestedLabels = labels + labels
        if nativeLabels.contains(0) {
            for (native, requested) in zip(nativeLabels, requestedLabels) where native != 0 {
                XCTAssertEqual(native, requested)
            }
            throw XCTSkip("The platform endpoint constructor cleared one or more flow labels")
        }
        XCTAssertEqual(peers.map(\.flowInfo), requestedLabels)
    }

    func testBorrowedAdmissionBenchmark() throws {
        guard ProcessInfo.processInfo.environment["RAMA_UDP_WRITER_BENCH"] == "1" else {
            throw XCTSkip("opt-in UDP writer benchmark")
        }

        let burst = 128
        let repetitions = 64
        let host = Array("127.0.0.1".utf8)
        for size in [64, 1_200] {
            let payload = [UInt8](repeating: 0x5a, count: size)
            var samples = [UInt64](repeating: 0, count: burst * repetitions)
            var blocks = 0
            var bytes = 0
            for repetition in 0..<repetitions {
                let queue = makeQueue()
                let pump = UdpClientWritePump(
                    flow: MockUdpFlow(),
                    queue: queue,
                    logger: { _ in },
                    onTerminalError: { _ in },
                    policy: UdpWritePumpPolicy(
                        maxPendingItems: burst + 1, maxPendingBytes: (burst + 1) * size))
                queue.suspend()
                host.withUnsafeBufferPointer { hostBytes in
                    payload.withUnsafeBufferPointer { payloadBytes in
                        let peer = RamaUdpPeerView(
                            present: true, host_utf8: hostBytes.baseAddress,
                            host_utf8_len: hostBytes.count, port: 53, scope_id: 0)
                        let view = RamaBytesView(ptr: payloadBytes.baseAddress, len: payloadBytes.count)
                        pump.enqueueBorrowed(view, peerView: peer)
                        var before = malloc_statistics_t()
                        var after = malloc_statistics_t()
                        malloc_zone_statistics(nil, &before)
                        for offset in 0..<burst {
                            let started = DispatchTime.now().uptimeNanoseconds
                            pump.enqueueBorrowed(view, peerView: peer)
                            samples[repetition * burst + offset] =
                                DispatchTime.now().uptimeNanoseconds - started
                        }
                        malloc_zone_statistics(nil, &after)
                        blocks += Int(after.blocks_in_use) - Int(before.blocks_in_use)
                        bytes += after.size_in_use - before.size_in_use
                    }
                }
                XCTAssertEqual(pump.testAdmissionSnapshot.borrowedMaterializations, UInt64(burst + 1))
                queue.resume()
                pump.close()
                queue.sync {}
            }
            samples.sort()
            print(
                "udp_writer bytes=\(size) p50=\(samples[samples.count / 2])ns "
                    + "p99=\(samples[samples.count * 99 / 100])ns "
                    + "live_blocks_per_packet=\(Double(blocks) / Double(samples.count)) "
                    + "live_bytes_per_packet=\(Double(bytes) / Double(samples.count))")
        }
    }

    func testBorrowedReplyDropsBeforeCopyWhenInboxIsBusy() {
        let drops = UdpDropCounters()
        let pump = UdpClientWritePump(
            flow: MockUdpFlow(),
            queue: makeQueue(),
            logger: { _ in },
            onTerminalError: { _ in },
            dropCounters: drops)
        let payload = Array("hello".utf8)
        let peer = RamaUdpPeerView(
            present: false, host_utf8: nil, host_utf8_len: 0, port: 0, scope_id: 0)
        payload.withUnsafeBufferPointer { bytes in
            let view = RamaBytesView(ptr: bytes.baseAddress, len: bytes.count)
            pump.testWithAdmissionLock {
                pump.enqueueBorrowed(view, peerView: peer)
            }
        }
        XCTAssertEqual(pump.testAdmissionSnapshot.borrowedMaterializations, 0)
        XCTAssertEqual(drops.snapshot()[.writerContention], 1)
    }

    func testBorrowedActivityIsRecordedBeforeMaterialization() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        var activityCount = 0
        let pump = UdpClientWritePump(
            flow: flow,
            queue: queue,
            logger: { _ in },
            onTerminalError: { _ in },
            onActivity: { activityCount += 1 })
        pump.testBeforeBorrowedMaterialize = {
            XCTAssertEqual(
                activityCount, 1,
                "idle activity must be visible before borrowed pointers are copied")
        }

        var payload = Array("hello".utf8)
        payload.withUnsafeMutableBufferPointer { buffer in
            pump.enqueueBorrowed(
                RamaBytesView(ptr: buffer.baseAddress, len: buffer.count),
                peerView: RamaUdpPeerView(
                    present: false,
                    host_utf8: nil,
                    host_utf8_len: 0,
                    port: 0,
                    scope_id: 0))
        }
        XCTAssertEqual(activityCount, 1)
        XCTAssertEqual(pump.testAdmissionSnapshot.borrowedMaterializations, 1)
    }

    func testBorrowedAbsentPeerRemainsOrphanDespiteCachedFallback() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let logs = Locked<[FlowLogMessage]>([])
        let pump = UdpClientWritePump(
            flow: flow,
            queue: queue,
            logger: { message in logs.withLock { $0.append(message) } },
            onTerminalError: { _ in })
        pump.markOpened()
        pump.setSentByEndpoint(ep())
        queue.sync {}

        var payload = Array("orphan".utf8)
        payload.withUnsafeMutableBufferPointer { buffer in
            pump.enqueueBorrowed(
                RamaBytesView(ptr: buffer.baseAddress, len: buffer.count),
                peerView: RamaUdpPeerView(
                    present: false,
                    host_utf8: nil,
                    host_utf8_len: 0,
                    port: 0,
                    scope_id: 0))
        }
        queue.sync {}

        XCTAssertTrue(flow.writtenBatches.isEmpty)
        XCTAssertEqual(pump.testAdmissionSnapshot.borrowedMaterializations, 1)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
        XCTAssertEqual(pump.aggregateBudget.snapshot().retainedBytes, 0)
        let orphanLogs = logs.withLock {
            $0.filter { $0.text.contains("udp write pump dropped") }
        }
        XCTAssertEqual(orphanLogs.count, 1)
        XCTAssertTrue(orphanLogs.first?.text.contains("no usable sentBy endpoint") == true)
        XCTAssertFalse(orphanLogs.first?.text.contains("no cached endpoint") == true)

        // Native nil retains the documented cached-fallback behavior.
        pump.enqueue(Data("native".utf8), sentBy: nil)
        queue.sync {}
        XCTAssertEqual(flow.writtenBatches.first?.datagrams, [Data("native".utf8)])
    }

    func testPendingDatagramDestroysPayloadBeforeWriterBudgetRefund() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let budget = WriterMemoryBudget(
            policy: WriterMemoryPolicy(maxBytes: 8_192, maxItems: 8))
        let retainedBytesSeenByDeallocator = Locked<[Int]>([])
        let pump = UdpClientWritePump(
            flow: flow,
            queue: queue,
            logger: { _ in },
            onTerminalError: { _ in },
            writerMemoryBudget: budget)
        pump.markOpened()
        queue.sync {}

        func enqueueNoCopyOrphan() {
            let count = 4_096
            let bytes = UnsafeMutableRawPointer.allocate(
                byteCount: count, alignment: MemoryLayout<UInt8>.alignment)
            bytes.initializeMemory(as: UInt8.self, repeating: 0x5A, count: count)
            let data = Data(
                bytesNoCopy: bytes,
                count: count,
                deallocator: .custom { pointer, _ in
                    retainedBytesSeenByDeallocator.withLock {
                        $0.append(budget.snapshot().retainedBytes)
                    }
                    pointer.deallocate()
                })
            pump.enqueue(data, sentBy: nil)
        }

        // Enqueue from the serial pump queue so the native call's input alias
        // is destroyed before the queued `PendingDatagram` can be accepted.
        // Any later owner is therefore necessarily inside the lease.
        queue.sync { enqueueNoCopyOrphan() }
        queue.sync {}

        XCTAssertTrue(flow.writtenBatches.isEmpty)
        XCTAssertEqual(retainedBytesSeenByDeallocator.withLock { $0 }, [4_096])
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
        XCTAssertEqual(budget.snapshot().retainedBytes, 0)
    }

    func testSynchronousCompletionDiscardReturnsAndRefundsOutsideSharedLock() {
        let flow = CompletionDiscardingUdpFlow()
        let queue = makeQueue()
        let budget = WriterMemoryBudget(
            policy: WriterMemoryPolicy(maxBytes: 8_192, maxItems: 8))
        let pump = UdpClientWritePump(
            flow: flow,
            queue: queue,
            logger: { _ in },
            onTerminalError: { _ in },
            writerMemoryBudget: budget)
        pump.markOpened()
        queue.sync {}

        let queueReturned = expectation(description: "write call returned without lock reentry")
        pump.enqueue(Data(count: 4_096), sentBy: ep())
        queue.async { queueReturned.fulfill() }
        wait(for: [queueReturned], timeout: 2)

        XCTAssertEqual(flow.writeCount, 1)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedBytes, 0)
        XCTAssertEqual(pump.testAdmissionSnapshot.retainedItems, 0)
        XCTAssertEqual(budget.snapshot().retainedBytes, 0)
        XCTAssertEqual(budget.snapshot().retainedItems, 0)
    }

    func testInlineEndpointUpdatesAreCapturedInOrder() {
        let flow = MockUdpFlow()
        let queue = makeQueue()
        let pump = UdpClientWritePump(
            flow: flow, queue: queue, logger: { _ in }, onTerminalError: { _ in })
        pump.markOpened()
        queue.sync {}

        let first = ep(5353)
        let second = ep(5354)
        queue.sync {
            pump.setSentByEndpoint(first)
            XCTAssertEqual(pump.testSentByEndpointSetCount, 1)
            pump.enqueue(tag(1))
            pump.setSentByEndpoint(second)
            XCTAssertEqual(pump.testSentByEndpointSetCount, 2)
            pump.enqueue(tag(2))
        }
        queue.sync {}

        // One coalesced write keeps each datagram's own endpoint.
        XCTAssertEqual(
            flow.writtenBatches[0].sentBy.map { String(describing: $0) },
            [String(describing: first), String(describing: second)])
    }
}
