import Foundation
import Network
import XCTest

@testable import RamaAppleNetworkExtension

/// Transport double which parks every write until the test completes it.
private final class ParkedWriteTransport: @unchecked Sendable {
    private let lock = NSLock()
    private var inFlight: [(data: Data, completion: @Sendable (Error?) -> Void)] = []
    private var _attempts: [Data] = []
    private var _delivered = Data()

    func write(_ data: Data, completion: @escaping @Sendable (Error?) -> Void) {
        let copy = data.withUnsafeBytes { Data($0) }
        lock.lock()
        _attempts.append(copy)
        inFlight.append((copy, completion))
        lock.unlock()
    }

    var attempts: [Data] {
        lock.lock(); defer { lock.unlock() }
        return _attempts
    }

    /// Bytes of every write completed without error, in completion order.
    var delivered: Data {
        lock.lock(); defer { lock.unlock() }
        return _delivered
    }

    var inFlightCount: Int {
        lock.lock(); defer { lock.unlock() }
        return inFlight.count
    }

    /// Completes the oldest parked write. A failed write delivers nothing.
    @discardableResult
    func completeNext(error: Error? = nil) -> Bool {
        lock.lock()
        guard !inFlight.isEmpty else {
            lock.unlock()
            return false
        }
        let (data, completion) = inFlight.removeFirst()
        if error == nil { _delivered.append(data) }
        lock.unlock()
        completion(error)
        return true
    }
}

/// Transport double which holds the exact `Data` it was handed, and optionally
/// the completion closure, after reporting the write complete.
private final class RetainingWriteTransport: @unchecked Sendable {
    private let lock = NSLock()
    private var inFlight: [(data: Data, completion: @Sendable (Error?) -> Void)] = []
    private var retainedData: [Data] = []
    private var retainedCompletions: [@Sendable (Error?) -> Void] = []
    private var _attempts: [Int] = []
    private var _delivered = Data()

    func write(_ data: Data, completion: @escaping @Sendable (Error?) -> Void) {
        lock.lock()
        _attempts.append(data.count)
        inFlight.append((data, completion))
        lock.unlock()
    }

    var attempts: [Int] {
        lock.lock(); defer { lock.unlock() }
        return _attempts
    }

    var delivered: Data {
        lock.lock(); defer { lock.unlock() }
        return _delivered
    }

    @discardableResult
    func completeNext(retainingData: Bool = false, retainingCompletion: Bool = false) -> Bool {
        lock.lock()
        guard !inFlight.isEmpty else {
            lock.unlock()
            return false
        }
        let (data, completion) = inFlight.removeFirst()
        _delivered.append(data)
        if retainingData { retainedData.append(data) }
        if retainingCompletion { retainedCompletions.append(completion) }
        lock.unlock()
        completion(nil)
        return true
    }

    func dropRetained() {
        lock.lock()
        let data = retainedData
        let completions = retainedCompletions
        retainedData = []
        retainedCompletions = []
        lock.unlock()
        withExtendedLifetime((data, completions)) {}
    }
}

/// Transport double which completes writes synchronously on the pump queue,
/// as the NWConnection pump does, and checks on every write that the budget
/// covers each payload and merged copy still referenced from the stack.
private final class InlineWriteTransport: @unchecked Sendable {
    private struct Frame {
        let bytes: Int
        let merged: Bool
    }

    let chunkSize: Int
    let budget: WriterMemoryBudget
    var pendingBytes: () -> Int = { 0 }
    var completesInline = false
    private(set) var attempts: [Int] = []
    private(set) var delivered = Data()
    private(set) var uncovered: [String] = []
    private(set) var peakRetainedBytes = 0
    private var parked: [(data: Data, completion: @Sendable (Error?) -> Void)] = []
    private var frames: [Frame] = []

    init(chunkSize: Int, budget: WriterMemoryBudget) {
        self.chunkSize = chunkSize
        self.budget = budget
    }

    func write(_ data: Data, completion: @escaping @Sendable (Error?) -> Void) {
        attempts.append(data.count)
        let merged = data.count > chunkSize
        // Originals of enclosing merged writes stay alive beside their copy.
        let enclosing = frames.reduce(0) { $0 + ($1.merged ? 2 * $1.bytes : $1.bytes) }
        let live = pendingBytes() + enclosing + (merged ? data.count : 0)
        let retained = budget.snapshot().retainedBytes
        peakRetainedBytes = max(peakRetainedBytes, retained)
        if retained < live {
            uncovered.append("write \(attempts.count): retained \(retained) < live \(live)")
        }
        guard completesInline else {
            parked.append((data, completion))
            return
        }
        complete(data, completion: completion, merged: merged)
    }

    /// Completes the parked writes from the pump queue.
    func completeParked() {
        let writes = parked
        parked = []
        for (data, completion) in writes {
            complete(data, completion: completion, merged: data.count > chunkSize)
        }
    }

    private func complete(
        _ data: Data, completion: @Sendable (Error?) -> Void, merged: Bool
    ) {
        delivered.append(data)
        frames.append(Frame(bytes: data.count, merged: merged))
        completion(nil)
        frames.removeLast()
    }
}

private final class RecordingPumpDelegate: TcpWritePumpCoreDelegate, @unchecked Sendable {
    let terminations = TestValue(0)
    let drains = TestValue(0)

    func pumpCore(_ core: TcpWritePumpCore, didTerminateWith error: Error) {
        terminations.update { $0 += 1 }
    }

    func pumpCoreDidFinishDraining(_ core: TcpWritePumpCore) {
        drains.update { $0 += 1 }
    }
}

/// Deterministic position-dependent bytes, so reordering or duplication of
/// any chunk changes the delivered stream.
private struct StreamBytes {
    var offset = 0

    mutating func next(_ count: Int) -> Data {
        let start = offset
        offset += count
        return Data((start..<offset).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ ($0 >> 8)) })
    }
}

private func transientENOBUFS() -> Error {
    NSError(domain: NSPOSIXErrorDomain, code: Int(ENOBUFS))
}

private func terminalEPIPE() -> Error {
    NSError(domain: NSPOSIXErrorDomain, code: Int(EPIPE))
}

final class TcpWritePumpMergeTests: XCTestCase {
    private struct Harness {
        let core: TcpWritePumpCore
        let queue: DispatchQueue
        let transport: ParkedWriteTransport
        let budget: WriterMemoryBudget
        let delegate: RecordingPumpDelegate
        let retries: TestValue<[@Sendable () -> Void]>
    }

    private func makeHarness(
        retriesTransientWriteErrors: Bool = true,
        budget: WriterMemoryBudget = WriterMemoryBudget(),
        onDrained: @escaping @Sendable () -> Void = {}
    ) -> Harness {
        let queue = DispatchQueue(label: "rama.tproxy.test.write-merge", qos: .userInitiated)
        let transport = ParkedWriteTransport()
        let retries = TestValue<[@Sendable () -> Void]>([])
        let core = TcpWritePumpCore(
            queue: queue,
            onDrained: onDrained,
            doWrite: { data, completion in transport.write(data, completion: completion) },
            logHwm: { _ in },
            retriesTransientWriteErrors: retriesTransientWriteErrors,
            retryScheduler: { _, work in retries.update { $0.append(work) } },
            writerMemoryBudget: budget)
        let delegate = RecordingPumpDelegate()
        core.delegate = delegate
        queue.sync { core.markOpen() }
        return Harness(
            core: core, queue: queue, transport: transport, budget: budget,
            delegate: delegate, retries: retries)
    }

    private func accounting(_ h: Harness) -> (bytes: Int, items: Int) {
        h.core.state.withLock { ($0.pendingBytes, $0.pendingItems) }
    }

    private func assertAllChargesReleased(
        _ h: Harness, file: StaticString = #filePath, line: UInt = #line
    ) {
        h.queue.sync {}
        let pump = accounting(h)
        XCTAssertEqual(pump.bytes, 0, "pump pendingBytes", file: file, line: line)
        XCTAssertEqual(pump.items, 0, "pump pendingItems", file: file, line: line)
        pollUntil("aggregate budget returns to zero", timeout: 5, {
            let snapshot = h.budget.snapshot()
            return snapshot.retainedBytes == 0 && snapshot.retainedItems == 0
        }, file: file, line: line)
    }

    func testQueuedChunksMergeIntoOneWriteInOrder() {
        let h = makeHarness()
        var stream = StreamBytes()
        let head = stream.next(1_000)
        XCTAssertEqual(h.core.enqueue(head), .accepted)
        h.queue.sync {}
        let tail = (0..<4).map { _ in stream.next(3_000) }
        for chunk in tail { XCTAssertEqual(h.core.enqueue(chunk), .accepted) }
        h.queue.sync {}
        XCTAssertEqual(h.transport.attempts.count, 1, "one write in flight at a time")

        XCTAssertTrue(h.transport.completeNext())
        h.queue.sync {}

        XCTAssertEqual(h.transport.attempts.count, 2)
        XCTAssertEqual(h.transport.attempts[1], tail.reduce(Data(), +))
        XCTAssertEqual(accounting(h).items, tail.count, "each merged chunk stays charged")

        XCTAssertTrue(h.transport.completeNext())
        XCTAssertEqual(h.transport.delivered, ([head] + tail).reduce(Data(), +))
        assertAllChargesReleased(h)
    }

    func testMergedCopyIsChargedAndLoneChunkIsNot() {
        let h = makeHarness()
        var stream = StreamBytes()
        let head = stream.next(2_000)
        XCTAssertEqual(h.core.enqueue(head), .accepted)
        h.queue.sync {}
        XCTAssertEqual(
            h.budget.snapshot().retainedBytes, head.count,
            "a lone chunk is written from its own view, without a charged copy")

        let tail = [stream.next(1_500), stream.next(2_500)]
        for chunk in tail { XCTAssertEqual(h.core.enqueue(chunk), .accepted) }
        XCTAssertTrue(h.transport.completeNext())
        h.queue.sync {}
        let tailBytes = tail.reduce(0) { $0 + $1.count }
        pollUntil("head charge released") { h.budget.snapshot().retainedBytes == 2 * tailBytes }
        XCTAssertEqual(
            h.budget.snapshot().retainedItems, tail.count + 1,
            "originals plus one merged copy")

        XCTAssertTrue(h.transport.completeNext())
        assertAllChargesReleased(h)
    }

    func testMergeRespectsByteCapAndNeverSplitsAChunk() {
        let h = makeHarness()
        let cap = h.core.mergedWriteMaxBytes
        XCTAssertGreaterThan(cap, 0)
        var stream = StreamBytes()
        var input = [stream.next(10)]
        XCTAssertEqual(h.core.enqueue(input[0]), .accepted)
        h.queue.sync {}
        let chunkSize = cap / 3 + 7
        for _ in 0..<7 {
            let chunk = stream.next(chunkSize)
            input.append(chunk)
            XCTAssertEqual(h.core.enqueue(chunk), .accepted)
        }
        h.queue.sync {}
        while h.transport.completeNext() { h.queue.sync {} }

        let attempts = h.transport.attempts
        XCTAssertTrue(attempts.allSatisfy { $0.count <= cap })
        XCTAssertTrue(
            attempts.dropFirst().allSatisfy { $0.count % chunkSize == 0 },
            "a merged write carries whole chunks only")
        XCTAssertLessThan(attempts.count, input.count)
        XCTAssertEqual(h.transport.delivered, input.reduce(Data(), +))
        assertAllChargesReleased(h)
    }

    func testTransientErrorRetriesTheSameBytesInOrder() {
        let h = makeHarness()
        var stream = StreamBytes()
        let head = stream.next(100)
        XCTAssertEqual(h.core.enqueue(head), .accepted)
        h.queue.sync {}
        let merged = [stream.next(200), stream.next(300)]
        for chunk in merged { XCTAssertEqual(h.core.enqueue(chunk), .accepted) }
        XCTAssertTrue(h.transport.completeNext())
        h.queue.sync {}
        XCTAssertEqual(h.transport.attempts.last, merged.reduce(Data(), +))

        XCTAssertTrue(h.transport.completeNext(error: transientENOBUFS()))
        h.queue.sync {}
        XCTAssertEqual(accounting(h).items, merged.count, "retried chunks stay charged")
        let late = stream.next(50)
        XCTAssertEqual(h.core.enqueue(late), .accepted)
        h.queue.sync {}
        XCTAssertEqual(h.transport.inFlightCount, 0, "backoff gates the retry")

        let retry = h.retries.update { $0.removeFirst() }
        retry()
        h.queue.sync {}
        XCTAssertEqual(
            h.transport.attempts.last?.prefix(merged.reduce(0) { $0 + $1.count }), merged.reduce(Data(), +),
            "the retry starts with exactly the bytes that failed")

        while h.transport.completeNext() { h.queue.sync {} }
        XCTAssertEqual(h.transport.delivered, ([head] + merged + [late]).reduce(Data(), +))
        assertAllChargesReleased(h)
    }

    func testTerminalErrorOnMergedWriteReleasesEveryCharge() {
        let h = makeHarness()
        var stream = StreamBytes()
        XCTAssertEqual(h.core.enqueue(stream.next(100)), .accepted)
        h.queue.sync {}
        for _ in 0..<3 { XCTAssertEqual(h.core.enqueue(stream.next(400)), .accepted) }
        XCTAssertTrue(h.transport.completeNext())
        h.queue.sync {}
        XCTAssertEqual(h.transport.inFlightCount, 1)
        XCTAssertEqual(h.core.enqueue(stream.next(10)), .accepted)
        h.queue.sync {}

        XCTAssertTrue(h.transport.completeNext(error: terminalEPIPE()))
        h.queue.sync {}

        XCTAssertTrue(h.core.isClosed())
        XCTAssertEqual(h.delegate.terminations.get(), 1)
        let snapshot = h.queue.sync { h.core.testInvariantSnapshot() }
        XCTAssertTrue(snapshot.pendingEmpty)
        XCTAssertTrue(snapshot.retryingNil)
        assertAllChargesReleased(h)
    }

    func testCancelWithMergedWriteInFlightKeepsPostCancelInvariant() {
        for lateError in [nil, transientENOBUFS(), terminalEPIPE()] as [Error?] {
            let h = makeHarness()
            var stream = StreamBytes()
            XCTAssertEqual(h.core.enqueue(stream.next(100)), .accepted)
            h.queue.sync {}
            for _ in 0..<3 { XCTAssertEqual(h.core.enqueue(stream.next(400)), .accepted) }
            XCTAssertTrue(h.transport.completeNext())
            h.queue.sync {}
            XCTAssertEqual(h.transport.inFlightCount, 1)
            XCTAssertEqual(h.core.enqueue(stream.next(10)), .accepted)

            let cleanup = h.core.prepareCancel()
            h.queue.sync { cleanup() }
            XCTAssertGreaterThan(accounting(h).items, 0, "the in-flight batch owns its charges")

            XCTAssertTrue(h.transport.completeNext(error: lateError))
            h.queue.sync {}

            let snapshot = h.queue.sync { h.core.testInvariantSnapshot() }
            XCTAssertTrue(snapshot.pendingEmpty)
            XCTAssertTrue(snapshot.retryingNil)
            XCTAssertFalse(snapshot.retryDelayPending)
            XCTAssertEqual(h.delegate.terminations.get(), 0)
            assertAllChargesReleased(h)
        }
    }

    func testDrainFinishesExactlyOnceAfterMergedWrites() {
        let h = makeHarness()
        var stream = StreamBytes()
        var input: [Data] = []
        for _ in 0..<9 {
            let chunk = stream.next(5_000)
            input.append(chunk)
            XCTAssertEqual(h.core.enqueue(chunk), .accepted)
        }
        h.queue.sync { h.core.beginDraining() }
        XCTAssertEqual(h.delegate.drains.get(), 0)
        while h.transport.completeNext() { h.queue.sync {} }

        XCTAssertEqual(h.delegate.drains.get(), 1)
        XCTAssertTrue(h.core.isClosed())
        XCTAssertLessThan(h.transport.attempts.count, input.count)
        XCTAssertEqual(h.transport.delivered, input.reduce(Data(), +))
        assertAllChargesReleased(h)
    }

    func testMergeFallsBackToSingleWritesWhenTheCopyCannotBeCharged() {
        let budget = WriterMemoryBudget(
            policy: WriterMemoryPolicy(maxBytes: 4_096, maxItems: 1_024))
        let h = makeHarness(budget: budget)
        var stream = StreamBytes()
        var input: [Data] = []
        for _ in 0..<3 {
            let chunk = stream.next(1_000)
            input.append(chunk)
            XCTAssertEqual(h.core.enqueue(chunk), .accepted)
        }
        h.queue.sync {}
        while h.transport.completeNext() { h.queue.sync {} }

        XCTAssertEqual(
            h.transport.attempts.map(\.count), input.map(\.count),
            "an uncharged copy is never made")
        XCTAssertEqual(h.transport.delivered, input.reduce(Data(), +))
        assertAllChargesReleased(h)
    }

    func testMergedCopyRetainedByTheTransportStaysCharged() {
        let maxBytes = 5_000
        let budget = WriterMemoryBudget(
            policy: WriterMemoryPolicy(maxBytes: maxBytes, maxItems: 1_024))
        let queue = DispatchQueue(label: "rama.tproxy.test.write-merge-retain")
        let transport = RetainingWriteTransport()
        let core = TcpWritePumpCore(
            queue: queue,
            onDrained: {},
            doWrite: { data, completion in transport.write(data, completion: completion) },
            logHwm: { _ in },
            writerMemoryBudget: budget)
        queue.sync { core.markOpen() }
        var stream = StreamBytes()
        var input: [Data] = []
        func enqueue() {
            let chunk = stream.next(1_000)
            input.append(chunk)
            XCTAssertEqual(core.enqueue(chunk), .accepted)
            queue.sync {}
        }
        func retainedBytes(settlingAt expected: Int) -> Int {
            pollUntil("retained bytes settle at \(expected)", timeout: 5) {
                budget.snapshot().retainedBytes == expected
            }
            return budget.snapshot().retainedBytes
        }

        enqueue()
        enqueue()
        enqueue()
        XCTAssertTrue(transport.completeNext())
        queue.sync {}
        XCTAssertEqual(transport.attempts, [1_000, 2_000])
        XCTAssertEqual(retainedBytes(settlingAt: 4_000), 4_000, "originals plus merged copy")

        XCTAssertTrue(transport.completeNext(retainingData: true))
        queue.sync {}
        XCTAssertEqual(
            retainedBytes(settlingAt: 2_000), 2_000,
            "the copy stays charged while the transport holds its Data")
        XCTAssertEqual(budget.snapshot().retainedItems, 1)

        enqueue()
        enqueue()
        enqueue()
        XCTAssertTrue(transport.completeNext())
        queue.sync {}
        XCTAssertEqual(
            transport.attempts.last, 1_000,
            "no second copy fits beside the retained one, so the head goes alone")
        XCTAssertLessThanOrEqual(budget.snapshot().retainedBytes, maxBytes)

        transport.dropRetained()
        XCTAssertEqual(retainedBytes(settlingAt: 2_000), 2_000, "the retained copy is refunded")
        enqueue()
        XCTAssertTrue(transport.completeNext())
        queue.sync {}
        XCTAssertEqual(transport.attempts.last, 2_000, "merging resumes once the copy is gone")

        while transport.completeNext() { queue.sync {} }
        XCTAssertEqual(transport.delivered, input.reduce(Data(), +))
        XCTAssertEqual(retainedBytes(settlingAt: 0), 0)
        XCTAssertEqual(budget.snapshot().retainedItems, 0)
    }

    func testMergedCopyRetainedThroughItsCompletionStaysCharged() {
        let budget = WriterMemoryBudget()
        let queue = DispatchQueue(label: "rama.tproxy.test.write-merge-retain-completion")
        let transport = RetainingWriteTransport()
        let core = TcpWritePumpCore(
            queue: queue,
            onDrained: {},
            doWrite: { data, completion in transport.write(data, completion: completion) },
            logHwm: { _ in },
            writerMemoryBudget: budget)
        queue.sync { core.markOpen() }
        var stream = StreamBytes()
        var input: [Data] = []
        for _ in 0..<3 {
            let chunk = stream.next(1_000)
            input.append(chunk)
            XCTAssertEqual(core.enqueue(chunk), .accepted)
            queue.sync {}
        }
        XCTAssertTrue(transport.completeNext())
        queue.sync {}
        XCTAssertEqual(transport.attempts, [1_000, 2_000])

        XCTAssertTrue(transport.completeNext(retainingCompletion: true))
        queue.sync {}
        XCTAssertEqual(core.state.withLock { $0.pendingBytes }, 0)
        XCTAssertEqual(
            budget.snapshot().retainedBytes, 4_000,
            "a kept completion keeps its originals and merged copy charged")

        transport.dropRetained()
        XCTAssertEqual(transport.delivered, input.reduce(Data(), +))
        pollUntil("aggregate budget returns to zero", timeout: 5) {
            let snapshot = budget.snapshot()
            return snapshot.retainedBytes == 0 && snapshot.retainedItems == 0
        }
    }

    func testInlineCompletionsKeepEveryLiveCopyChargedWithinTheCap() {
        let chunkSize = 1_000
        let maxBytes = 20_000
        let budget = WriterMemoryBudget(
            policy: WriterMemoryPolicy(
                maxBytes: maxBytes, maxItems: 1_024, tcpPayloadViewMaxBytes: 2 * chunkSize))
        let queue = DispatchQueue(label: "rama.tproxy.test.write-merge-inline")
        let transport = InlineWriteTransport(chunkSize: chunkSize, budget: budget)
        let core = TcpWritePumpCore(
            queue: queue,
            onDrained: {},
            doWrite: { data, completion in transport.write(data, completion: completion) },
            logHwm: { _ in },
            inlineWriteCompletionWhenOnQueue: true,
            writerMemoryBudget: budget)
        transport.pendingBytes = { [weak core] in core?.state.withLock { $0.pendingBytes } ?? 0 }
        queue.sync { core.markOpen() }
        XCTAssertEqual(core.mergedWriteMaxBytes, 2 * chunkSize)

        var stream = StreamBytes()
        var input: [Data] = []
        for _ in 0..<13 {
            let chunk = stream.next(chunkSize)
            input.append(chunk)
            XCTAssertEqual(core.enqueue(chunk), .accepted)
            queue.sync {}
        }
        queue.sync {
            transport.completesInline = true
            transport.completeParked()
        }

        let attempts = queue.sync { transport.attempts }
        let firstLone = attempts.dropFirst().firstIndex(of: chunkSize)
        XCTAssertGreaterThanOrEqual(
            attempts.filter { $0 > chunkSize }.count, 2, "nested completions still merge")
        XCTAssertNotNil(firstLone, "a copy that does not fit beside the live ones is skipped")
        XCTAssertEqual(queue.sync { transport.uncovered }, [])
        XCTAssertLessThanOrEqual(queue.sync { transport.peakRetainedBytes }, maxBytes)
        XCTAssertEqual(queue.sync { transport.delivered }, input.reduce(Data(), +))
        pollUntil("aggregate budget returns to zero", timeout: 5) {
            let snapshot = budget.snapshot()
            return snapshot.retainedBytes == 0 && snapshot.retainedItems == 0
        }
    }

    func testPausedProducerIsWokenByMergedCompletion() {
        let wakes = TestValue(0)
        let h = makeHarness(onDrained: { wakes.update { $0 += 1 } })
        let cap = h.core.writePolicy.maxPendingBytes
        var stream = StreamBytes()
        var accepted = Data()
        let chunkSize = cap / 8
        var status = RamaTcpDeliverStatusBridge.accepted
        while status == .accepted {
            let chunk = stream.next(chunkSize)
            status = h.core.enqueue(chunk)
            if status == .accepted { accepted.append(chunk) }
        }
        XCTAssertEqual(status, .paused)
        h.queue.sync {}
        XCTAssertTrue(h.transport.completeNext())
        h.queue.sync {}
        XCTAssertEqual(wakes.get(), 1, "the first completion with headroom wakes the producer")
        while h.transport.completeNext() { h.queue.sync {} }
        XCTAssertEqual(wakes.get(), 1, "wake stays edge-triggered")
        XCTAssertEqual(h.transport.delivered, accepted)
        assertAllChargesReleased(h)
    }

    /// Random chunk sizes, completion timing, transient and terminal errors,
    /// cancels and drains. Delivered bytes must be a prefix of the accepted
    /// stream, all of it after a clean drain, and every charge must return.
    func testRandomCompletionTimingPreservesTheByteStream() {
        let envSeed = ProcessInfo.processInfo.environment["RAMA_FUZZ_SEED"]
        let baseSeed = envSeed.flatMap(UInt64.init) ?? UInt64.random(in: 0..<UInt64.max)
        let count = ProcessInfo.processInfo.environment["RAMA_FUZZ_DEEP"] != nil ? 2_000 : 150
        print("TcpWritePumpMergeTests: baseSeed=\(baseSeed) count=\(count)")
        for i in 0..<UInt64(count) {
            runRandomSequence(seed: baseSeed &+ i)
        }
    }

    private func runRandomSequence(seed: UInt64) {
        var rng = SplitMix64(seed: seed)
        let retriesTransient = Bool.random(using: &rng)
        let h = makeHarness(retriesTransientWriteErrors: retriesTransient)
        let cap = h.core.mergedWriteMaxBytes
        var stream = StreamBytes()
        var accepted = Data()
        var ended = false
        var draining = false
        let steps = Int.random(in: 20...120, using: &rng)
        for _ in 0..<steps {
            switch Int.random(in: 0..<100, using: &rng) {
            case 0..<45:
                let size = Bool.random(using: &rng)
                    ? Int.random(in: 1...64, using: &rng)
                    : Int.random(in: 1...(cap + cap / 2), using: &rng)
                let chunk = stream.next(size)
                if h.core.enqueue(chunk) == .accepted {
                    accepted.append(chunk)
                } else {
                    stream.offset -= size
                }
            case 45..<80:
                h.transport.completeNext()
            case 80..<88:
                h.transport.completeNext(error: transientENOBUFS())
            case 88..<93:
                if let retry = h.retries.update({ $0.isEmpty ? nil : $0.removeFirst() }) { retry() }
            case 93..<96:
                draining = true
                h.queue.sync { h.core.beginDraining() }
            case 96..<98:
                ended = h.transport.completeNext(error: terminalEPIPE())
            default:
                let cleanup = h.core.prepareCancel()
                h.queue.async(execute: cleanup)
                ended = true
            }
            h.queue.sync {}
            if ended { break }
        }
        if !ended {
            if !draining { h.queue.sync { h.core.beginDraining() } }
            var spins = 0
            while !h.core.isClosed() && spins < 10_000 {
                spins += 1
                if !h.transport.completeNext(),
                    let retry = h.retries.update({ $0.isEmpty ? nil : $0.removeFirst() })
                {
                    retry()
                }
                h.queue.sync {}
            }
        } else {
            while h.transport.completeNext() { h.queue.sync {} }
        }

        let delivered = h.transport.delivered
        XCTAssertTrue(
            accepted.starts(with: delivered),
            "seed=\(seed) delivered bytes are not a prefix of the accepted stream")
        if h.delegate.terminations.get() == 0 && h.delegate.drains.get() == 1 {
            XCTAssertEqual(delivered, accepted, "seed=\(seed) clean drain lost bytes")
        }
        XCTAssertLessThanOrEqual(h.delegate.drains.get(), 1, "seed=\(seed)")
        XCTAssertTrue(h.core.isClosed(), "seed=\(seed) pump must end closed")
        assertAllChargesReleased(h)
    }
}

private struct SplitMix64: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
