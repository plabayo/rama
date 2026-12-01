import XCTest

@testable import RamaAppleNetworkExtension

/// The provider-side fail-open/closed decision for flows it declines for its own
/// reasons (start cap / breaker, or a missing session over FFI). The full
/// admission-cap integration runs through `TcpFlowSession.start()`, which needs
/// a real engine session and so is only reachable in the FFI e2e suite; this
/// pins the decision logic + the `defaultFlowRefusalPassthrough` and
/// `defaultUdpFlowRefusalPassthrough` wiring.
final class FlowRefusalActionTests: XCTestCase {
    private var saved = false
    private var savedUdp = false

    override class func setUp() {
        super.setUp()
        TestFixtures.ensureInitialized()
    }

    override func setUp() {
        super.setUp()
        saved = defaultFlowRefusalPassthrough
        savedUdp = defaultUdpFlowRefusalPassthrough
    }

    override func tearDown() {
        defaultFlowRefusalPassthrough = saved
        defaultUdpFlowRefusalPassthrough = savedUdp
        super.tearDown()
    }

    /// Rust's `TransparentProxyConfig` is authoritative at runtime; the Swift
    /// global is the fallback for tests and startup-failure paths, and must
    /// agree with the Rust default so the two can never disagree on a path
    /// that skipped `applyRuntimeConfig`.
    func testSwiftFallbackDefaultIsFailOpenLikeRust() {
        XCTAssertTrue(saved, "Swift fallback must mirror FlowRefusalAction's Passthrough default")
    }

    func testFailsOpenWhenPassthrough() {
        defaultFlowRefusalPassthrough = true
        XCTAssertTrue(failOpenOnFlowRefusal("unit reason"), "Passthrough fails open")
    }

    func testBlocksWhenConfiguredClosed() {
        defaultFlowRefusalPassthrough = false
        XCTAssertFalse(failOpenOnFlowRefusal("unit reason"), "Block opts into fail closed")
    }

    /// Engine-less UDP refusals block unless UDP passthrough is chosen
    /// explicitly; the TCP setting never reaches them.
    func testUdpFallbackBlocksIndependentlyOfTcp() {
        for tcpPassthrough in [true, false] {
            defaultFlowRefusalPassthrough = tcpPassthrough
            let policy = TransparentProxyRuntimePolicy.testDefaultsSnapshot
            XCTAssertEqual(policy.udpFlowRefusal, .block)
            XCTAssertEqual(policy.flowRefusal, FlowRefusalPolicy(passthrough: tcpPassthrough))
        }

        defaultFlowRefusalPassthrough = false
        defaultUdpFlowRefusalPassthrough = true
        let policy = TransparentProxyRuntimePolicy.testDefaultsSnapshot
        XCTAssertEqual(policy.udpFlowRefusal, .passthrough)
        XCTAssertEqual(policy.flowRefusal, .block)
    }

    /// A flow that reaches an engine already stopping gets the protocol's own
    /// default: TCP passes through, UDP is blocked.
    func testStoppedEngineBlocksUdpAndPassesTcpThroughByDefault() throws {
        let engine = try XCTUnwrap(
            RamaTransparentProxyEngineHandle(engineConfigJson: TestFixtures.engineConfigJson()))
        engine.stop(reason: 0)
        let meta = { (protocolRaw: UInt32) in
            RamaTransparentProxyFlowMetaBridge(
                protocolRaw: protocolRaw,
                remoteHost: "example.com",
                remotePort: 5000,
                localHost: nil,
                localPort: 0,
                sourceAppSigningIdentifier: nil,
                sourceAppBundleIdentifier: nil,
                sourceAppAuditToken: nil,
                sourceAppPid: 4242)
        }

        let udp = engine.newUdpSession(
            meta: meta(2), onServerDatagram: { _, _ in }, onClientReadDemand: { _ in },
            onServerClosed: {})
        guard case .blocked = udp else { return XCTFail("udp refusal must block by default") }

        let tcp = engine.newTcpSession(
            meta: meta(1), onServerBytes: { _ in .accepted }, onClientReadDemand: {},
            onServerClosed: {})
        guard case .passthrough = tcp else { return XCTFail("tcp refusal must pass through") }
    }
}
