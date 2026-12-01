import Darwin
import Foundation
import Network
import NetworkExtension
import XCTest

@testable import RamaAppleNetworkExtension

/// Opt-in component benchmark for the via-Rust TCP path.
///
/// Production: `TransparentProxyCore.handleTcpFlow`, `TcpFlowSession`, all
/// four pumps, the promote cutover + `TcpDirectForwarder`, the FFI bridge,
/// the linked example Rust engine (TLS MITM + HTTP relay) and the native
/// `NativeTcpConnection` egress to a loopback origin.
/// Synthetic: the NE kernel flow, replaced by an accepted loopback socket
/// (`recv` per `readData`, blocking `send` per `write`), and a counting
/// wrapper around the egress connection.
///
/// One engine serves both scenarios, selected by SNI: `RAMA_VRLB_PASS_HOST`
/// is in `exclude_domains` (promoted to the Swift forwarder), every other
/// SNI (`RAMA_VRLB_MITM_HOST`) is intercepted by the Rust MITM relay.
final class ViaRustLoopbackBenchmarkTests: XCTestCase {
    func testViaRustLoopbackServe() throws {
        let env = ProcessInfo.processInfo.environment
        guard env["RAMA_VRLB_BENCH"] == "1" else { throw XCTSkip("opt-in via-Rust loopback benchmark") }
        setvbuf(stdout, nil, _IOLBF, 0)

        let origin = try XCTUnwrap(env["RAMA_VRLB_ORIGIN"], "RAMA_VRLB_ORIGIN=host:port")
        let separator = try XCTUnwrap(origin.lastIndex(of: ":"))
        let originHost = String(origin[..<separator])
        let originPort = try XCTUnwrap(UInt16(origin[origin.index(after: separator)...]))
        let passHost = env["RAMA_VRLB_PASS_HOST"] ?? "pass.vrlb.test"
        // One listener per read size, so read sizes interleave in one process.
        let readKibs = (env["RAMA_VRLB_READ_KIBS"] ?? env["RAMA_VRLB_READ_KIB"] ?? "64")
            .split(separator: ",").compactMap { Int($0) }
        let duration = env["RAMA_VRLB_DURATION_S"].flatMap(Double.init) ?? 1800
        let stopFile = env["RAMA_VRLB_STOP_FILE"]
        let wrapEgress = env["RAMA_VRLB_WRAP_EGRESS"] != "0"

        let caCertPem = try env["RAMA_VRLB_CA_CERT_IN"].map { try String(contentsOfFile: $0, encoding: .utf8) }
            ?? TestFixtures.caCertPem
        let caKeyPem = try env["RAMA_VRLB_CA_KEY_IN"].map { try String(contentsOfFile: $0, encoding: .utf8) }
            ?? TestFixtures.caKeyPem
        if let out = env["RAMA_VRLB_CA_PEM_OUT"] {
            try caCertPem.write(toFile: out, atomically: true, encoding: .utf8)
        }

        TestFixtures.ensureInitialized()
        var config: [String: Any] = [
            "html_badge_enabled": false,
            "html_badge_label": "rama-vrlb-bench",
            "exclude_domains": [passHost],
            "ca_cert_pem": caCertPem,
            "ca_key_pem": caKeyPem,
        ]
        if let kib = env["RAMA_VRLB_PAYLOAD_VIEW_KIB"].flatMap(Int.init) {
            config["tcp_payload_view_max_bytes"] = kib * 1024
        }
        if let kib = env["RAMA_VRLB_WRITE_PUMP_KIB"].flatMap(Int.init) {
            config["tcp_write_pump_max_pending_bytes"] = kib * 1024
        }
        let engine = try XCTUnwrap(
            RamaTransparentProxyEngineHandle(
                engineConfigJson: try JSONSerialization.data(withJSONObject: config)),
            "engine init")
        let core = TransparentProxyCore()
        core.attachEngine(engine)
        defer { core.detachEngine(reason: 0) }
        if wrapEgress {
            let inner = core.nwConnectionFactory
            core.nwConnectionFactory = { host, port, params in
                inner(host, port, params).map { CountingEgressConnection(inner: $0) }
            }
        }

        let listeners = try readKibs.map { _ in try LoopbackListener(port: 0) }
        defer { for l in listeners { l.close() } }
        let ports = Dictionary(uniqueKeysWithValues: zip(readKibs.map(String.init), listeners.map { Int($0.port) }))
        let cpuStart = VrlbCpu.seconds()
        let wallStart = DispatchTime.now().uptimeNanoseconds
        VrlbLog.emit("VRLB_START", [
            "ports_by_read_kib": ports, "origin": origin, "pass_host": passHost,
            "wrap_egress": wrapEgress, "cpu_seconds": cpuStart,
            "pid": Int(getpid()),
        ])
        if let portFile = env["RAMA_VRLB_PORT_FILE"] {
            try JSONSerialization.data(withJSONObject: ports).write(to: URL(fileURLWithPath: portFile))
        }

        var flows: [SocketTcpFlow] = []
        var accepted = 0
        let deadline = Date(timeIntervalSinceNow: duration)
        while Date() < deadline {
            if let stopFile, FileManager.default.fileExists(atPath: stopFile) { break }
            guard let (index, fd) = LoopbackListener.accept(any: listeners, timeoutMs: 200) else { continue }
            accepted += 1
            let flow = SocketTcpFlow(fd: fd, id: accepted, readBytes: readKibs[index] * 1024)
            flows.removeAll { $0.finished }
            flows.append(flow)
            let meta = RamaTransparentProxyFlowMetaBridge(
                protocolRaw: 1, remoteHost: originHost, remotePort: originPort,
                localHost: nil, localPort: 0, sourceAppSigningIdentifier: nil,
                sourceAppBundleIdentifier: nil, sourceAppAuditToken: nil,
                sourceAppPid: getpid())
            if !core.handleTcpFlow(flow, meta: meta) {
                VrlbLog.emit("VRLB_DECLINED", ["flow": accepted])
                flow.abort()
            }
        }
        let cpuEnd = VrlbCpu.seconds()
        VrlbLog.emit("VRLB_END", [
            "accepted": accepted, "cpu_seconds": cpuEnd, "cpu_delta_seconds": cpuEnd - cpuStart,
            "wall_seconds": Double(DispatchTime.now().uptimeNanoseconds - wallStart) / 1e9,
            "flow_totals": VrlbTotals.flow.snapshot(), "egress_totals": VrlbTotals.egress.snapshot(),
        ])
    }
}

// MARK: - Counters

/// Count and log2 size histogram of one call site. Bucket `k` holds sizes in
/// `[2^(k-1), 2^k)`; bucket 0 holds empty calls.
private struct SizeHistogram {
    private(set) var calls = 0
    private(set) var bytes = 0
    private var buckets = [Int](repeating: 0, count: 33)
    private var exact: [Int: Int] = [:]

    mutating func record(_ size: Int) {
        calls += 1
        bytes += size
        if exact.count < 4096 || exact[size] != nil { exact[size, default: 0] += 1 }
        buckets[min(32, size == 0 ? 0 : Int.bitWidth - size.leadingZeroBitCount)] += 1
    }

    mutating func merge(_ other: SizeHistogram) {
        calls += other.calls
        bytes += other.bytes
        for i in buckets.indices { buckets[i] += other.buckets[i] }
        for (k, v) in other.exact where exact.count < 4096 || exact[k] != nil { exact[k, default: 0] += v }
    }

    var json: [String: Any] {
        var hist: [String: Int] = [:]
        for (k, n) in buckets.enumerated() where n > 0 {
            hist[k == 0 ? "0" : "<\(1 << k)"] = n
        }
        let top = exact.sorted { $0.value > $1.value }.prefix(6).map { "\($0.key)x\($0.value)" }
        return ["calls": calls, "bytes": bytes, "hist": hist, "top_sizes": top]
    }
}

private final class CounterSet: @unchecked Sendable {
    private let lock = NSLock()
    private var sets: [String: SizeHistogram] = [:]
    private var maxes: [String: Int] = [:]

    func record(_ name: String, _ size: Int) {
        lock.lock()
        sets[name, default: SizeHistogram()].record(size)
        lock.unlock()
    }

    func max(_ name: String, _ value: Int) {
        lock.lock()
        maxes[name] = Swift.max(maxes[name] ?? 0, value)
        lock.unlock()
    }

    func merge(into other: CounterSet) {
        let (s, m) = lock.withLock { (sets, maxes) }
        other.lock.withLock {
            for (k, v) in s { other.sets[k, default: SizeHistogram()].merge(v) }
            for (k, v) in m { other.maxes[k] = Swift.max(other.maxes[k] ?? 0, v) }
        }
    }

    func snapshot() -> [String: Any] {
        lock.withLock {
            var out: [String: Any] = sets.mapValues { $0.json }
            for (k, v) in maxes { out[k] = v }
            return out
        }
    }
}

private enum VrlbTotals {
    static let flow = CounterSet()
    static let egress = CounterSet()
}

private enum VrlbCpu {
    static func seconds() -> Double {
        var usage = rusage()
        getrusage(RUSAGE_SELF, &usage)
        return Double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec)
            + Double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6
    }
}

private enum VrlbLog {
    static func emit(_ tag: String, _ object: [String: Any]) {
        guard let json = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        else { return }
        print(tag + " " + String(decoding: json, as: UTF8.self))
        fflush(stdout)
    }
}

// MARK: - Loopback listener

private final class LoopbackListener {
    let fd: Int32
    let port: UInt16

    init(port requested: UInt16) throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        self.fd = fd
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = requested.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 64) == 0 else { throw POSIXError(.EADDRINUSE) }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        port = UInt16(bigEndian: addr.sin_port)
    }

    static func accept(any listeners: [LoopbackListener], timeoutMs: Int32) -> (Int, Int32)? {
        var pfds = listeners.map { pollfd(fd: $0.fd, events: Int16(POLLIN), revents: 0) }
        guard poll(&pfds, nfds_t(pfds.count), timeoutMs) > 0,
            let index = pfds.firstIndex(where: { $0.revents & Int16(POLLIN) != 0 })
        else { return nil }
        let client = Darwin.accept(listeners[index].fd, nil, nil)
        guard client >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        return (index, client)
    }

    func close() { Darwin.close(fd) }
}

// MARK: - Synthetic NE flow backed by a socket

/// Stands in for `NEAppProxyTCPFlow`: `readData` delivers one `recv` of at
/// most `readBytes`; `write` performs a blocking full `send` on a serial queue
/// and then completes, so the pump sees socket backpressure as a slow write.
private final class SocketTcpFlow: TcpFlowLike, @unchecked Sendable {
    private let fd: Int32
    private let id: Int
    private let readBytes: Int
    private let readQueue: DispatchQueue
    private let writeQueue: DispatchQueue
    private let counters = CounterSet()
    private let lock = NSLock()
    private var readClosed = false
    private var writeClosed = false
    private var released = false
    private var inFlightWrites = 0
    /// Touched only on `readQueue`.
    private var recvBuffer: UnsafeMutableRawPointer
    private let openedAt = DispatchTime.now().uptimeNanoseconds
    private let cpuAtOpen = VrlbCpu.seconds()

    init(fd: Int32, id: Int, readBytes: Int) {
        self.fd = fd
        self.id = id
        self.readBytes = readBytes
        recvBuffer = UnsafeMutableRawPointer.allocate(byteCount: readBytes, alignment: 16)
        readQueue = DispatchQueue(label: "rama.vrlb.flow.read.\(id)")
        writeQueue = DispatchQueue(label: "rama.vrlb.flow.write.\(id)")
    }

    var finished: Bool { lock.withLock { released } }

    func open(
        withLocalEndpoint localEndpoint: NWHostEndpoint?,
        completionHandler: @escaping @Sendable (Error?) -> Void
    ) {
        DispatchQueue.global().async { completionHandler(nil) }
    }

    func readData(completionHandler: @escaping @Sendable (Data?, Error?) -> Void) {
        readQueue.async { [self] in
            if lock.withLock({ released }) {
                completionHandler(nil, nil)
                return
            }
            let n = recv(fd, recvBuffer, readBytes, 0)
            if n < 0 {
                counters.record("read_error", 0)
                completionHandler(nil, POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO))
            } else if n == 0 {
                counters.record("read_eof", 0)
                completionHandler(nil, nil)
            } else {
                counters.record("read", n)
                completionHandler(Data(bytes: recvBuffer, count: n), nil)
            }
        }
    }

    func write(_ data: Data, withCompletionHandler completion: @escaping @Sendable (Error?) -> Void) {
        let inFlight = lock.withLock { () -> Int in
            inFlightWrites += 1
            return inFlightWrites
        }
        counters.max("write_max_in_flight", inFlight)
        counters.record("write", data.count)
        writeQueue.async { [self] in
            var failure: Error?
            data.withUnsafeBytes { raw in
                var offset = 0
                while offset < raw.count {
                    let n = send(fd, raw.baseAddress! + offset, raw.count - offset, 0)
                    if n < 0 {
                        if errno == EINTR { continue }
                        failure = POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                        return
                    }
                    counters.record("send_syscall", n)
                    offset += n
                }
            }
            lock.withLock { inFlightWrites -= 1 }
            completion(failure)
        }
    }

    func closeReadWithError(_ error: Error?) {
        let release = lock.withLock { () -> Bool in
            readClosed = true
            return writeClosed
        }
        if release { releaseSocket(reason: error) }
    }

    func closeWriteWithError(_ error: Error?) {
        writeQueue.async { [self] in
            if error == nil { shutdown(fd, SHUT_WR) }
            let release = lock.withLock { () -> Bool in
                writeClosed = true
                return readClosed
            }
            if release { releaseSocket(reason: error) }
        }
    }

    func abort() { releaseSocket(reason: nil) }

    func applyMetadata(to params: nw_parameters_t) {}

    var boundInterface: nw_interface_t? { nil }

    private func releaseSocket(reason: Error?) {
        let first = lock.withLock { () -> Bool in
            guard !released else { return false }
            released = true
            return true
        }
        guard first else { return }
        shutdown(fd, SHUT_RDWR)
        let ms = Double(DispatchTime.now().uptimeNanoseconds - openedAt) / 1e6
        let cpu = VrlbCpu.seconds() - cpuAtOpen
        // Close only once a blocked `recv` has returned and queued sends ran.
        writeQueue.async { [self] in
            readQueue.async { [self] in
                Darwin.close(fd)
                recvBuffer.deallocate()
                counters.merge(into: VrlbTotals.flow)
                VrlbLog.emit("VRLB_FLOW", [
                    "flow": id, "read_bytes": readBytes, "ms": ms, "cpu_seconds": cpu,
                    "error": reason.map { String(describing: $0) } ?? "",
                    "counters": counters.snapshot(),
                ])
            }
        }
    }
}

// MARK: - Counting egress wrapper

/// Forwards every `NwConnectionLike` call to the production connection and
/// counts the payload sizes crossing it.
private final class CountingEgressConnection: NwConnectionLike, @unchecked Sendable {
    private static let ids = Locked(0)
    private let inner: any NwConnectionLike
    private let counters = CounterSet()
    private let id: Int
    private let reported = Locked(false)

    init(inner: any NwConnectionLike) {
        self.inner = inner
        id = Self.ids.withLock { $0 += 1; return $0 }
    }

    func requestTcpEstablishmentReport(
        queue: DispatchQueue, completion: @escaping @Sendable (TcpEstablishmentReport?) -> Void
    ) {
        inner.requestTcpEstablishmentReport(queue: queue, completion: completion)
    }

    var state: NWConnection.State { inner.state }

    var stateUpdateHandler: (@Sendable (NWConnection.State) -> Void)? {
        get { inner.stateUpdateHandler }
        set { inner.stateUpdateHandler = newValue }
    }

    var viabilityUpdateHandler: (@Sendable (Bool) -> Void)? {
        get { inner.viabilityUpdateHandler }
        set { inner.viabilityUpdateHandler = newValue }
    }

    func start(queue: DispatchQueue) { inner.start(queue: queue) }

    func cancel() {
        report()
        inner.cancel()
    }

    func forceCancel() {
        report()
        inner.forceCancel()
    }

    func send(
        content: Data?, contentContext: NWConnection.ContentContext, isComplete: Bool,
        completion: NWConnection.SendCompletion
    ) {
        counters.record("send", content?.count ?? 0)
        inner.send(
            content: content, contentContext: contentContext, isComplete: isComplete,
            completion: completion)
    }

    func receive(
        minimumIncompleteLength: Int, maximumLength: Int,
        completion: @escaping @Sendable (Data?, NWConnection.ContentContext?, Bool, NWError?) -> Void
    ) {
        counters.record("receive_request_max", maximumLength)
        inner.receive(minimumIncompleteLength: minimumIncompleteLength, maximumLength: maximumLength) {
            [counters] data, context, complete, error in
            counters.record("receive", data?.count ?? 0)
            completion(data, context, complete, error)
        }
    }

    private func report() {
        let first = reported.withLock { done -> Bool in
            defer { done = true }
            return !done
        }
        guard first else { return }
        counters.merge(into: VrlbTotals.egress)
        VrlbLog.emit("VRLB_EGRESS", ["egress": id, "counters": counters.snapshot()])
    }
}
