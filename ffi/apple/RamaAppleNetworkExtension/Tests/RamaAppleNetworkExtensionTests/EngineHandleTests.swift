// Swift FFI engine-handle integration tests. Drive these via
// `just test-e2e-ffi-swift` (or the asan/tsan variants). The Rust
// counterpart is the `tproxy_rs` demo staticlib — same build pipeline
// the cargo `tproxy_ffi_e2e` tests use.

import Foundation
import XCTest

@testable import RamaAppleNetworkExtension

final class EngineHandleTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        TestFixtures.ensureInitialized()
    }

    /// Plain alloc → drop sanity. Catches a broken FFI link or a
    /// regressed `RamaTransparentProxyEngineHandle.deinit` (e.g. a
    /// double-free that ASan would surface here).
    func testInitAndDropDoesNotCrash() {
        let handle = RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson())
        XCTAssertNotNil(handle, "engine should construct with the test CA config")
    }

    func testProviderDeliversMessageWithoutReplyHandler() throws {
        let core = TransparentProxyCore()
        let handle = try XCTUnwrap(RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson()))
        core.attachEngine(handle)
        defer { core.detachEngine(reason: 0) }
        let applied = expectation(description: "fire-and-forget rule update reached the writer")
        handle.installRuleWriter(NetworkRuleWriter { rules, done in
            XCTAssertEqual(rules.count, 1)
            XCTAssertEqual(rules.first?.remotePort, 8443)
            done.finish()
            applied.fulfill()
        })
        let update = try JSONSerialization.data(withJSONObject: [
            "op": "replace-rules",
            "rules": [["network": "*", "port": "8443", "transport": "TCP", "exclude": false]],
        ])
        core.handleAppMessage(update, completionHandler: nil)
        wait(for: [applied], timeout: 2)
    }

    func testStopReleasesPendingRuleMessageBeforeDrainingReaders() throws {
        let handle = try XCTUnwrap(RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson()))
        let submitted = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let completed = DispatchSemaphore(value: 0)
        handle.installRuleWriter(NetworkRuleWriter { _, done in
            DispatchQueue.global().async {
                submitted.signal()
                _ = release.wait(timeout: .now() + 5)
                done.finish()
                completed.signal()
            }
        })
        let request = try XCTUnwrap(handle.handleAppMessage(Data(#"{"op":"get-rules"}"#.utf8)))
        let snapshot = try XCTUnwrap(JSONSerialization.jsonObject(with: request) as? [String: Any])
        let update = try JSONSerialization.data(withJSONObject: [
            "op": "replace-rules", "rules": try XCTUnwrap(snapshot["rules"])
        ])
        let replied = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            let reply = handle.handleAppMessage(update)
            XCTAssertEqual(reply, Data(#"{"error":"rule provider unavailable"}"#.utf8))
            replied.signal()
        }
        XCTAssertEqual(submitted.wait(timeout: .now() + 2), .success)
        handle.stop(reason: 0)
        XCTAssertEqual(replied.wait(timeout: .now() + 1), .success)
        release.signal()
        XCTAssertEqual(completed.wait(timeout: .now() + 2), .success)
    }

    func testLiveNetworkRuleRoundTripAndFailure() throws {
        let handle = try XCTUnwrap(RamaTransparentProxyEngineHandle(
            engineConfigJson: TestFixtures.engineConfigJson()))
        defer { handle.stop(reason: 0) }
        let count = try XCTUnwrap(handle.config()).rules.count
        func message(_ op: String, rules: [[String: Any]]? = nil) throws -> [String: Any] {
            var object: [String: Any] = ["op": op]
            object["rules"] = rules
            let data = try JSONSerialization.data(withJSONObject: object)
            let reply = try XCTUnwrap(handle.handleAppMessage(data))
            return try XCTUnwrap(JSONSerialization.jsonObject(with: reply) as? [String: Any])
        }
        let original = try XCTUnwrap(message("get-rules")["rules"] as? [[String: Any]])
        XCTAssertEqual(original.count, count)
        let edited = original + [
            ["network": "192.0.2.0/24", "port": "8443", "transport": "UDP", "exclude": true]
        ]
        XCTAssertNotNil(try message("replace-rules", rules: edited)["error"])
        handle.installRuleWriter(NetworkRuleWriter { rules, done in
            if rules.count == count + 1 {
                XCTAssertEqual(rules.last?.remoteNetwork, "192.0.2.0")
                XCTAssertEqual(rules.last?.remotePort, 8443)
                XCTAssertEqual(rules.last?.remotePrefix, 24)
                XCTAssertEqual(rules.last?.protocolRaw, 2)
                XCTAssertEqual(rules.last?.exclude, true)
                DispatchQueue.global().async { done.finish() }
            } else {
                XCTAssertEqual(rules.count, count)
                done.finish("test rejection")
                done.finish()  // A repeated callback must not consume the token twice.
            }
        })
        XCTAssertNotNil(try message("replace-rules", rules: [])["error"])
        XCTAssertNil(try message("replace-rules", rules: edited)["error"])
        XCTAssertEqual(try message("replace-rules", rules: original)["error"] as? String, "test rejection")
        let current = try message("get-rules")
        XCTAssertEqual(current["rules"] as? NSArray, edited as NSArray)
        XCTAssertEqual(current["startup"] as? NSArray, original as NSArray)
        XCTAssertEqual(handle.config()?.rules.count, count)
    }

    func testConfigMapsPressureFieldsAcrossFfi() {
        guard
            let handle = RamaTransparentProxyEngineHandle(
                engineConfigJson: TestFixtures.engineConfigJson()),
            let config = handle.config()
        else {
            return XCTFail("engine config round-trip")
        }
        defer { handle.stop(reason: 0) }

        XCTAssertEqual(config.flowPressureSoftCap, 450)
        XCTAssertEqual(config.flowPressureLowWater, 350)
        XCTAssertEqual(config.flowPressureIdleFloorMs, 120_000)
        XCTAssertEqual(config.udpChannelCapacity, 32)
        XCTAssertEqual(config.udpIngressPerFlowMaxBytes, 262_144)
        XCTAssertEqual(config.udpIngressGlobalMaxBytes, 16_777_216)
        XCTAssertEqual(config.writerMemoryMaxBytes, 64 * 1024 * 1024)
        XCTAssertEqual(config.writerMemoryMaxItems, 65_536)
    }

    /// Malformed / wrong-shape engine config must fail the FALLIBLE init
    /// (return nil), not crash and not silently produce a half-built engine.
    /// Every other test feeds a valid config, so the rejection path — the
    /// one a misconfigured container app actually hits — was untested.
    func testInitWithMalformedConfigReturnsNil() {
        // Not valid JSON at all.
        XCTAssertNil(
            RamaTransparentProxyEngineHandle(engineConfigJson: Data("{ not valid json".utf8)),
            "unparseable config JSON must fail init")
        // Valid JSON, wrong shape (array, not the config object).
        XCTAssertNil(
            RamaTransparentProxyEngineHandle(engineConfigJson: Data("[1,2,3]".utf8)),
            "wrong-shaped config JSON must fail init")
    }

    /// `stop()` swaps `enginePtr` to nil under the lock. Subsequent
    /// methods short-circuit (return nil / passthrough), they do not
    /// dereference the freed pointer.
    func testStopMakesSubsequentMethodCallsSafe() {
        guard
            let handle = RamaTransparentProxyEngineHandle(
                engineConfigJson: TestFixtures.engineConfigJson())
        else {
            XCTFail("engine init")
            return
        }
        handle.stop(reason: 0)
        // After stop, every entry point is allowed and must be safe.
        XCTAssertNil(handle.config())
        XCTAssertNil(handle.handleAppMessage(Data("ping".utf8)))
    }

    /// Double-stop is idempotent: the second call sees `enginePtr =
    /// nil` and is a no-op. Future regression that omits the swap
    /// would re-enter `_engine_stop` and double-free.
    func testStopIsIdempotent() {
        guard
            let handle = RamaTransparentProxyEngineHandle(
                engineConfigJson: TestFixtures.engineConfigJson())
        else {
            XCTFail("engine init")
            return
        }
        handle.stop(reason: 0)
        handle.stop(reason: 0)
    }

    /// `handleAppMessage` holds the lock across the FFI call. While
    /// many threads spam messages and one stops the engine, every
    /// thread must return cleanly — no UAF on the freed engine, no
    /// deadlock.
    func testConcurrentHandleAppMessageWithStopIsSafe() {
        guard
            let handle = RamaTransparentProxyEngineHandle(
                engineConfigJson: TestFixtures.engineConfigJson())
        else {
            XCTFail("engine init")
            return
        }

        let group = DispatchGroup()
        let workers = 8
        let perWorker = 200
        for w in 0..<workers {
            DispatchQueue.global(qos: .userInitiated).async(group: group) {
                for i in 0..<perWorker {
                    let msg = Data("worker=\(w) seq=\(i)".utf8)
                    _ = handle.handleAppMessage(msg)
                }
            }
        }
        // Stop arrives mid-flight. The lock guarantees no in-flight
        // FFI call observes the engine being freed.
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            Thread.sleep(forTimeInterval: 0.001)
            handle.stop(reason: 0)
        }
        XCTAssertEqual(group.wait(timeout: .now() + 10), .success)
    }
}
