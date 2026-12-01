import Darwin
import Foundation
import Network
import NetworkExtension
import XCTest

@testable import RamaAppleNetworkExtension

/// Opt-in measurement of process memory across engine start/stop cycles.
///
/// Production: `TransparentProxyCore` attach/detach, the FFI engine handle,
/// the linked example Rust engine (TLS MITM + HTTP relay, UDP forwarding),
/// `NativeTcpConnection` egress and the Rust-owned UDP egress socket.
/// Synthetic: the NE kernel flows (an accepted loopback socket for TCP and
/// `MockUdpFlow` for UDP). The TLS client (`curl`) and TLS origin
/// (`openssl s_server`) run out of process so they do not add to the numbers.
///
/// Environment:
/// - `RAMA_RESTART_RSS=1` enables the test.
/// - `RAMA_RESTART_RSS_CYCLES` (default 30) engine start/stop cycles.
/// - `RAMA_RESTART_RSS_TCP` / `RAMA_RESTART_RSS_UDP` (default 4 each) flows per cycle;
///   0 for both measures the per-engine cost alone.
/// - `RAMA_RESTART_RSS_ORIGIN_PORT` (default 48443) loopback TLS origin port.
/// - `RAMA_RESTART_RSS_BODY_KIB` (default 0: a small status page) response body per TCP flow.
/// - `RAMA_RESTART_RSS_THREAD_SLACK` (default 8) threads allowed above the
///   count after the warm-up cycle; a thread kept per engine exceeds it
///   within ten cycles.
/// - `RAMA_RESTART_RSS_SNAPSHOT_AT` comma-separated cycles after which
///   `vmmap --summary`, `heap`, `leaks` and `sample` are captured into
///   `RAMA_RESTART_RSS_OUT` (default: the temporary directory).
final class EngineRestartMemoryTests: XCTestCase {
    func testEngineRestartMemory() throws {
        let env = ProcessInfo.processInfo.environment
        guard env["RAMA_RESTART_RSS"] == "1" else { throw XCTSkip("opt-in restart memory measurement") }
        setvbuf(stdout, nil, _IOLBF, 0)

        let cycles = env["RAMA_RESTART_RSS_CYCLES"].flatMap(Int.init) ?? 30
        let tcpFlows = env["RAMA_RESTART_RSS_TCP"].flatMap(Int.init) ?? 4
        let udpFlows = env["RAMA_RESTART_RSS_UDP"].flatMap(Int.init) ?? 4
        let originPort = env["RAMA_RESTART_RSS_ORIGIN_PORT"].flatMap(UInt16.init) ?? 48443
        let bodyKib = env["RAMA_RESTART_RSS_BODY_KIB"].flatMap(Int.init) ?? 0
        let snapshotAt = Set(
            (env["RAMA_RESTART_RSS_SNAPSHOT_AT"] ?? "").split(separator: ",").compactMap { Int($0) })
        let outDir = env["RAMA_RESTART_RSS_OUT"] ?? NSTemporaryDirectory()
        let threadSlack = env["RAMA_RESTART_RSS_THREAD_SLACK"].flatMap(Int.init) ?? 8
        let label = tcpFlows + udpFlows > 0 ? "traffic" : "idle"

        TestFixtures.ensureInitialized()
        let origin = tcpFlows > 0 ? try TlsOrigin(port: originPort, bodyKib: bodyKib) : nil
        defer { origin?.stop() }
        let echo = udpFlows > 0 ? try UdpEcho() : nil
        defer { echo?.stop() }
        let listener = tcpFlows > 0 ? try RestartLoopbackListener() : nil
        defer { listener?.close() }

        RestartLog.emit("RESTART_RSS", ["cycle": 0, "label": label].merging(RestartProbe.sample()) { $1 })
        var warmThreads: Int?
        for cycle in 1...cycles {
            // Drain harness autoreleases (subprocess pipes, flow reads) every cycle.
            let (tcpOk, udpOk, settled) = try autoreleasepool { () throws -> (Int, Int, Bool) in
                let engine = try XCTUnwrap(
                    RamaTransparentProxyEngineHandle(engineConfigJson: TestFixtures.engineConfigJson()),
                    "engine init")
                let core = TransparentProxyCore()
                core.attachEngine(engine)

                var tcpOk = 0
                if let listener {
                    for _ in 0..<tcpFlows where try runTlsFlow(
                        core, listener, originPort: originPort, path: bodyKib > 0 ? "/body.bin" : "/") {
                        tcpOk += 1
                    }
                }
                var udpOk = 0
                if let echo {
                    for _ in 0..<udpFlows where runUdpFlow(core, echoPort: echo.port) { udpOk += 1 }
                }
                let settled = waitUntil(timeout: 10) { core.tcpFlowCount == 0 && core.udpFlowCount == 0 }

                core.detachEngine(reason: 0)
                // Let flow queues run their detach teardown before sampling.
                Thread.sleep(forTimeInterval: 0.2)
                return (tcpOk, udpOk, settled)
            }

            let sample = RestartProbe.sample()
            RestartLog.emit("RESTART_RSS", ["cycle": cycle, "label": label, "tcp_ok": tcpOk, "udp_ok": udpOk]
                .merging(sample) { $1 })
            if snapshotAt.contains(cycle) {
                RestartProbe.capture(into: outDir, tag: "\(label)_cycle\(cycle)")
            }
            XCTAssertEqual(tcpOk, tcpFlows, "cycle \(cycle): TLS flows answered through the MITM path")
            XCTAssertEqual(udpOk, udpFlows, "cycle \(cycle): UDP datagrams echoed through the engine")
            XCTAssertTrue(settled, "cycle \(cycle): flow registries settled before stop")
            // The first engine creates process-wide state; later engines must not add threads.
            let threads = try XCTUnwrap(sample["threads"] as? Int)
            XCTAssertGreaterThan(threads, 0, "cycle \(cycle): thread probe failed")
            if cycle == 1 {
                warmThreads = threads
            } else if let warmThreads {
                XCTAssertLessThanOrEqual(
                    threads, warmThreads + threadSlack,
                    "cycle \(cycle): threads grew from \(warmThreads) across engine restarts")
            }
        }
    }

    @discardableResult
    private func waitUntil(timeout: TimeInterval, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition() && Date() < deadline { Thread.sleep(forTimeInterval: 0.01) }
        return condition()
    }

    /// One `curl` HTTPS request through the MITM path; true on HTTP 200.
    private func runTlsFlow(
        _ core: TransparentProxyCore, _ listener: RestartLoopbackListener, originPort: UInt16,
        path: String
    ) throws -> Bool {
        let curl = Process()
        curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        curl.arguments = [
            "-sk", "--http1.1", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code}",
            "--resolve", "rss.test:\(listener.port):127.0.0.1", "https://rss.test:\(listener.port)\(path)",
        ]
        let out = Pipe()
        curl.standardOutput = out
        curl.standardError = FileHandle.nullDevice
        try curl.run()
        guard let fd = listener.accept(timeoutMs: 5_000) else {
            curl.terminate()
            curl.waitUntilExit()
            return false
        }
        let flow = RestartSocketTcpFlow(fd: fd)
        let meta = RamaTransparentProxyFlowMetaBridge(
            protocolRaw: 1, remoteHost: "127.0.0.1", remotePort: originPort,
            localHost: nil, localPort: 0, sourceAppSigningIdentifier: nil,
            sourceAppBundleIdentifier: nil, sourceAppAuditToken: nil, sourceAppPid: getpid())
        if !core.handleTcpFlow(flow, meta: meta) { flow.abort() }
        curl.waitUntilExit()
        let code = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        return code == "200"
    }

    /// One datagram echoed through the engine; true once the reply reached the flow.
    private func runUdpFlow(_ core: TransparentProxyCore, echoPort: UInt16) -> Bool {
        let flow = MockUdpFlow()
        let meta = RamaTransparentProxyFlowMetaBridge(
            protocolRaw: 2, remoteHost: "127.0.0.1", remotePort: echoPort,
            localHost: nil, localPort: 0, sourceAppSigningIdentifier: nil,
            sourceAppBundleIdentifier: nil, sourceAppAuditToken: nil, sourceAppPid: getpid())
        guard core.handleUdpFlow(flow, meta: meta) else { return false }
        waitUntil(timeout: 5) { flow.openWasInvoked }
        flow.completeOpen(error: nil)
        waitUntil(timeout: 5) { flow.pendingReadCount > 0 }
        let peer = NWHostEndpoint(hostname: "127.0.0.1", port: String(echoPort))
        let sent = Data(repeating: 0x5A, count: 1200)
        flow.completePendingRead(datagrams: [sent], endpoints: [peer], error: nil)
        waitUntil(timeout: 5) { !flow.writtenBatches.isEmpty }
        let batches = flow.writtenBatches
        let echoed = batches.count == 1 && batches[0].datagrams == [sent]
        while flow.completePendingWrite() {}
        waitUntil(timeout: 5) { flow.pendingReadCount > 0 }
        flow.completePendingRead(datagrams: [], endpoints: nil, error: nil)
        return echoed
    }
}

// MARK: - Process probes

private enum RestartProbe {
    private typealias Mallctl = @convention(c) (
        UnsafePointer<CChar>?, UnsafeMutableRawPointer?, UnsafeMutablePointer<Int>?,
        UnsafeMutableRawPointer?, Int
    ) -> Int32

    /// The example's jemalloc is built with the `_rjem_` symbol prefix.
    private static let mallctl: Mallctl? = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "_rjem_mallctl")
        .map { unsafeBitCast($0, to: Mallctl.self) }

    static func sample() -> [String: Any] {
        var out: [String: Any] = ["threads": threadCount()]
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        if kr == KERN_SUCCESS {
            out["rss_mib"] = mib(info.resident_size)
            out["footprint_mib"] = mib(info.phys_footprint)
        }
        var zone = malloc_statistics_t()
        malloc_zone_statistics(nil, &zone)
        out["sys_malloc_in_use_mib"] = mib(UInt64(zone.size_in_use))
        out["sys_malloc_allocated_mib"] = mib(UInt64(zone.size_allocated))
        if let mallctl {
            var epoch: UInt64 = 0
            var nextEpoch: UInt64 = 1
            var epochLen = MemoryLayout<UInt64>.size
            _ = mallctl("epoch", &epoch, &epochLen, &nextEpoch, MemoryLayout<UInt64>.size)
            for name in ["allocated", "active", "resident", "mapped", "retained", "metadata"] {
                var value = 0
                var len = MemoryLayout<Int>.size
                if mallctl("stats.\(name)", &value, &len, nil, 0) == 0 {
                    out["je_\(name)_mib"] = mib(UInt64(value))
                }
            }
            // 4096 is jemalloc's MALLCTL_ARENAS_ALL.
            for name in ["pdirty", "pmuzzy"] {
                var pages = 0
                var len = MemoryLayout<Int>.size
                if mallctl("stats.arenas.4096.\(name)", &pages, &len, nil, 0) == 0 {
                    out["je_\(name)_mib"] = mib(UInt64(pages) * UInt64(getpagesize()))
                }
            }
            var narenas: UInt32 = 0
            var len = MemoryLayout<UInt32>.size
            if mallctl("arenas.narenas", &narenas, &len, nil, 0) == 0 { out["je_narenas"] = narenas }
        }
        return out
    }

    private static func mib(_ bytes: UInt64) -> Double {
        (Double(bytes) / 1_048_576 * 100).rounded() / 100
    }

    private static func threadCount() -> Int {
        var threads: thread_act_array_t?
        var count = mach_msg_type_number_t(0)
        guard task_threads(mach_task_self_, &threads, &count) == KERN_SUCCESS, let threads else { return -1 }
        for i in 0..<Int(count) { mach_port_deallocate(mach_task_self_, threads[i]) }
        vm_deallocate(
            mach_task_self_, vm_address_t(UInt(bitPattern: threads)),
            vm_size_t(Int(count) * MemoryLayout<thread_act_t>.stride))
        return Int(count)
    }

    static func capture(into dir: String, tag: String) {
        let pid = String(getpid())
        for (tool, args) in [
            ("vmmap", ["--summary", pid]), ("heap", ["-s", pid]), ("leaks", [pid]), ("sample", [pid, "1"]),
        ] {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/\(tool)")
            process.arguments = args
            let path = (dir as NSString).appendingPathComponent("\(tag)_\(tool).txt")
            FileManager.default.createFile(atPath: path, contents: nil)
            guard let handle = FileHandle(forWritingAtPath: path) else { continue }
            process.standardOutput = handle
            process.standardError = handle
            do {
                try process.run()
                process.waitUntilExit()
            } catch {
                handle.write(Data("failed to run \(tool): \(error)\n".utf8))
            }
            try? handle.close()
        }
    }
}

private enum RestartLog {
    static func emit(_ tag: String, _ object: [String: Any]) {
        guard let json = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        else { return }
        print(tag + " " + String(decoding: json, as: UTF8.self))
        fflush(stdout)
    }
}

// MARK: - Out-of-process TLS origin

private final class TlsOrigin {
    private let process = Process()
    private let dir: String

    init(port: UInt16, bodyKib: Int) throws {
        dir = (NSTemporaryDirectory() as NSString).appendingPathComponent("rama-restart-rss-\(getpid())")
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let cert = (dir as NSString).appendingPathComponent("cert.pem")
        let key = (dir as NSString).appendingPathComponent("key.pem")
        try TestFixtures.caCertPem.write(toFile: cert, atomically: true, encoding: .utf8)
        try TestFixtures.caKeyPem.write(toFile: key, atomically: true, encoding: .utf8)
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = [
            "s_server", "-quiet", bodyKib > 0 ? "-WWW" : "-www", "-accept", String(port),
            "-cert", cert, "-key", key,
        ]
        if bodyKib > 0 {
            // `-WWW` serves files relative to its working directory.
            let body = Data((0..<bodyKib * 1024).map { UInt8(truncatingIfNeeded: $0 % 251) })
            try body.write(to: URL(fileURLWithPath: (dir as NSString).appendingPathComponent("body.bin")))
            process.currentDirectoryURL = URL(fileURLWithPath: dir)
        }
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        // Wait for the listener before the first flow dials it.
        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline, !Self.canConnect(port: port) { Thread.sleep(forTimeInterval: 0.05) }
    }

    private static func canConnect(port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        var addr = loopback(port: port)
        return withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
    }

    func stop() {
        process.terminate()
        process.waitUntilExit()
        try? FileManager.default.removeItem(atPath: dir)
    }
}

private func loopback(port: UInt16) -> sockaddr_in {
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    return addr
}

// MARK: - UDP echo origin

private final class UdpEcho: @unchecked Sendable {
    let port: UInt16
    private let fd: Int32
    private let stopped = Locked(false)
    private let done = DispatchSemaphore(value: 0)

    init() throws {
        let sock = socket(AF_INET, SOCK_DGRAM, 0)
        guard sock >= 0 else { throw POSIXError(.EIO) }
        var addr = loopback(port: 0)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else { throw POSIXError(.EADDRINUSE) }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(sock, $0, &len) }
        }
        port = UInt16(bigEndian: addr.sin_port)
        fd = sock
        var timeout = timeval(tv_sec: 0, tv_usec: 100_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        let thread = Thread { [self] in serve() }
        thread.start()
    }

    private func serve() {
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while !stopped.withLock({ $0 }) {
            var peer = sockaddr_storage()
            var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let n = withUnsafeMutablePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(fd, &buffer, buffer.count, 0, $0, &peerLen)
                }
            }
            guard n > 0 else { continue }
            _ = withUnsafePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, buffer, n, 0, $0, peerLen)
                }
            }
        }
        done.signal()
    }

    func stop() {
        stopped.withLock { $0 = true }
        done.wait()
        Darwin.close(fd)
    }
}

// MARK: - Loopback ingress

private final class RestartLoopbackListener {
    let fd: Int32
    let port: UInt16

    init() throws {
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { throw POSIXError(.EIO) }
        var addr = loopback(port: 0)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(sock, 16) == 0 else { throw POSIXError(.EADDRINUSE) }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(sock, $0, &len) }
        }
        port = UInt16(bigEndian: addr.sin_port)
        fd = sock
    }

    func accept(timeoutMs: Int32) -> Int32? {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&pfd, 1, timeoutMs) > 0 else { return nil }
        let client = Darwin.accept(fd, nil, nil)
        guard client >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        return client
    }

    func close() { Darwin.close(fd) }
}

/// Stands in for `NEAppProxyTCPFlow` on an accepted loopback socket.
private final class RestartSocketTcpFlow: TcpFlowLike, @unchecked Sendable {
    private let fd: Int32
    private let readQueue = DispatchQueue(label: "rama.restart-rss.flow.read")
    private let writeQueue = DispatchQueue(label: "rama.restart-rss.flow.write")
    private let lock = NSLock()
    private var readClosed = false
    private var writeClosed = false
    private var released = false

    init(fd: Int32) { self.fd = fd }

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
            var buffer = [UInt8](repeating: 0, count: 64 * 1024)
            let n = recv(fd, &buffer, buffer.count, 0)
            if n < 0 {
                completionHandler(nil, POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO))
            } else if n == 0 {
                completionHandler(nil, nil)
            } else {
                completionHandler(Data(buffer[0..<n]), nil)
            }
        }
    }

    func write(_ data: Data, withCompletionHandler completion: @escaping @Sendable (Error?) -> Void) {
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
                    offset += n
                }
            }
            completion(failure)
        }
    }

    func closeReadWithError(_ error: Error?) {
        let release = lock.withLock { () -> Bool in
            readClosed = true
            return writeClosed
        }
        if release { releaseSocket() }
    }

    func closeWriteWithError(_ error: Error?) {
        writeQueue.async { [self] in
            if error == nil { shutdown(fd, SHUT_WR) }
            let release = lock.withLock { () -> Bool in
                writeClosed = true
                return readClosed
            }
            if release { releaseSocket() }
        }
    }

    func abort() { releaseSocket() }

    func applyMetadata(to params: nw_parameters_t) {}

    var boundInterface: nw_interface_t? { nil }

    private func releaseSocket() {
        let first = lock.withLock { () -> Bool in
            guard !released else { return false }
            released = true
            return true
        }
        guard first else { return }
        shutdown(fd, SHUT_RDWR)
        // Close only once a blocked `recv` has returned and queued sends ran.
        writeQueue.async { [self] in
            readQueue.async { [self] in Darwin.close(fd) }
        }
    }
}
