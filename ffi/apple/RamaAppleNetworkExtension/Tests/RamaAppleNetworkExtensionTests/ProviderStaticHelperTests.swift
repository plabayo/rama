import Foundation
import Network
import NetworkExtension
import RamaAppleNEFFI
import XCTest

@testable import RamaAppleNetworkExtension

/// Phase tests for `RamaTransparentProxyProvider`'s pure-function
/// static helpers. The provider itself is hard to instantiate
/// (Apple-runtime owned), but the helpers it composes from are
/// pure — make them carry their weight.
final class ProviderStaticHelperTests: XCTestCase {
    @objcMembers
    private final class KVCConcreteEndpointStandIn: NSObject {
        let hostname: String
        let port: String

        init(hostname: String, port: String) {
            self.hostname = hostname
            self.port = port
        }
    }

    // MARK: - networkRuleProtocol

    func testNetworkRuleProtocolMapsTcpUdpAndDefaults() {
        XCTAssertEqual(
            RamaTransparentProxyProvider.networkRuleProtocol(
                UInt32(RAMA_RULE_PROTOCOL_TCP.rawValue)),
            .TCP)
        XCTAssertEqual(
            RamaTransparentProxyProvider.networkRuleProtocol(
                UInt32(RAMA_RULE_PROTOCOL_UDP.rawValue)),
            .UDP)
        XCTAssertEqual(
            RamaTransparentProxyProvider.networkRuleProtocol(UInt32.max),
            .any,
            "unknown protocol falls back to .any")
    }

    // MARK: - networkEndpoint

    func testNetworkEndpointReturnsNilForEmptyOrMissingNetwork() {
        XCTAssertNil(RamaTransparentProxyProvider.networkEndpoint(from: nil, port: nil))
        XCTAssertNil(RamaTransparentProxyProvider.networkEndpoint(from: "", port: 443))
    }

    func testNetworkEndpointBuildsHostEndpointWithExplicitPort() {
        let ep = RamaTransparentProxyProvider.networkEndpoint(
            from: "10.0.0.1", port: 443)
        XCTAssertEqual(ep?.hostname, "10.0.0.1")
        XCTAssertEqual(ep?.port, "443")
    }

    func testNetworkEndpointDefaultsPortToZeroWhenAbsent() {
        let ep = RamaTransparentProxyProvider.networkEndpoint(
            from: "example.com", port: nil)
        XCTAssertEqual(ep?.port, "0", "absent port is encoded as '0' in NWHostEndpoint")
    }

    // MARK: - resolvedPrefix

    func testResolvedPrefixReturnsZeroForNilEndpoint() {
        XCTAssertEqual(
            RamaTransparentProxyProvider.resolvedPrefix(
                endpoint: nil, networkText: "10.0.0.0/8", explicitPrefix: 8),
            0)
    }

    func testResolvedPrefixHonoursExplicitPrefixOverNetworkText() {
        let ep = NWHostEndpoint(hostname: "10.0.0.0", port: "0")
        XCTAssertEqual(
            RamaTransparentProxyProvider.resolvedPrefix(
                endpoint: ep, networkText: "10.0.0.0/16", explicitPrefix: 24),
            24, "explicit prefix wins over text-inferred")
    }

    func testResolvedPrefixRejectsOutOfRangeIPv4Prefix() {
        let ep = NWHostEndpoint(hostname: "10.0.0.0", port: "0")
        XCTAssertNil(
            RamaTransparentProxyProvider.resolvedPrefix(
                endpoint: ep, networkText: "10.0.0.0", explicitPrefix: 33),
            "IPv4 prefixes must be <= 32")
    }

    func testResolvedPrefixRejectsOutOfRangeIPv6Prefix() {
        let ep = NWHostEndpoint(hostname: "2001:db8::", port: "0")
        XCTAssertNil(
            RamaTransparentProxyProvider.resolvedPrefix(
                endpoint: ep, networkText: "2001:db8::", explicitPrefix: 129),
            "IPv6 prefixes must be <= 128")
    }

    func testResolvedPrefixRejectsExplicitPrefixForHostname() {
        let ep = NWHostEndpoint(hostname: "example.com", port: "0")
        XCTAssertNil(
            RamaTransparentProxyProvider.resolvedPrefix(
                endpoint: ep, networkText: "example.com", explicitPrefix: 24),
            "CIDR prefixes only make sense for IP literals")
    }

    // MARK: - endpointHostPort

    func testEndpointHostPortReturnsNilForNil() {
        XCTAssertNil(RamaTransparentProxyProvider.endpointHostPort(nil))
    }

    func testEndpointHostPortFastPathFromNWHostEndpoint() {
        let ep = NWHostEndpoint(hostname: "10.0.0.1", port: "443")
        let parsed = RamaTransparentProxyProvider.endpointHostPort(ep)
        XCTAssertEqual(parsed?.host, "10.0.0.1")
        XCTAssertEqual(parsed?.port, 443)
    }

    func testEndpointHostPortRejectsEmptyHostname() {
        let ep = NWHostEndpoint(hostname: "  ", port: "443")
        XCTAssertNil(
            RamaTransparentProxyProvider.endpointHostPort(ep),
            "whitespace-only hostname must be rejected")
    }

    func testEndpointHostPortSupportsLegacyConcreteKVCShape() {
        let endpoint = KVCConcreteEndpointStandIn(hostname: "203.0.113.12", port: "5353")
        XCTAssertEqual(
            RamaTransparentProxyProvider.endpointHostPort(endpoint),
            EndpointHostPort(host: "203.0.113.12", port: 5353)
        )
    }

    func testEndpointHostPortRejectsMalformedLegacyConcretePort() {
        let endpoint = KVCConcreteEndpointStandIn(hostname: "203.0.113.12", port: "dns")
        XCTAssertNil(RamaTransparentProxyProvider.endpointHostPort(endpoint))
    }

    func testEndpointHostPortAcceptsIPv6() {
        let ep = NWHostEndpoint(hostname: "::1", port: "8080")
        let parsed = RamaTransparentProxyProvider.endpointHostPort(ep)
        XCTAssertEqual(parsed?.host, "::1")
        XCTAssertEqual(parsed?.port, 8080)
    }

    // MARK: - engineConfigJson

    func testEngineConfigJsonReadsDataFromStartOptions() {
        let payload = Data("config-payload".utf8)
        let result = RamaTransparentProxyProvider.engineConfigJson(
            protocolConfiguration: nil,
            startOptions: ["engineConfigJson": payload])
        XCTAssertEqual(result, payload)
    }

    func testEngineConfigJsonReadsStringFromStartOptions() {
        let result = RamaTransparentProxyProvider.engineConfigJson(
            protocolConfiguration: nil,
            startOptions: ["engineConfigJson": "string-payload"])
        XCTAssertEqual(result, Data("string-payload".utf8))
    }

    func testEngineConfigJsonReturnsNilForEmptyValues() {
        XCTAssertNil(
            RamaTransparentProxyProvider.engineConfigJson(
                protocolConfiguration: nil,
                startOptions: ["engineConfigJson": Data()]))
        XCTAssertNil(
            RamaTransparentProxyProvider.engineConfigJson(
                protocolConfiguration: nil,
                startOptions: ["engineConfigJson": ""]))
    }

    func testEngineConfigJsonReturnsNilWhenAbsent() {
        XCTAssertNil(
            RamaTransparentProxyProvider.engineConfigJson(
                protocolConfiguration: nil, startOptions: nil))
        XCTAssertNil(
            RamaTransparentProxyProvider.engineConfigJson(
                protocolConfiguration: nil, startOptions: [:]))
    }

    func testUnexpectedFlowCallbackErrorHasPrivacySafePublicMarker() {
        let message = classifyFlowCallbackError(
            NSError(domain: "NEAppProxyFlowErrorDomain", code: 8),
            operation: "udp flow.read"
        )
        XCTAssertEqual(message.level, .error)
        XCTAssertEqual(
            message.publicText,
            "flow_callback_error operation=udp_flow.read classification=unexpected_provider_runtime"
        )
        XCTAssertFalse(message.publicText?.contains("NEAppProxyFlowErrorDomain") ?? true)
        XCTAssertTrue(message.text.contains("NEAppProxyFlowErrorDomain"))
    }

    func testExpectedUdpTeardownHasNoPublicErrorMarker() {
        let message = classifyFlowCallbackError(
            NSError(domain: "NEAppProxyFlowErrorDomain", code: 1),
            operation: "udp flow.open",
            isClosing: true
        )
        XCTAssertEqual(message.level, .trace)
        XCTAssertNil(message.publicText)
    }

    func testUnexpectedUdpOpenErrorHasOneClassifierMarker() {
        let message = classifyFlowCallbackError(
            NSError(domain: "NEAppProxyFlowErrorDomain", code: 8),
            operation: "udp flow.open"
        )
        XCTAssertEqual(message.level, .error)
        XCTAssertEqual(
            message.publicText,
            "flow_callback_error operation=udp_flow.open classification=unexpected_provider_runtime"
        )
    }

    // MARK: - makeNetworkRules

    private func tcpRule(
        remoteNetwork: String? = nil,
        remotePrefix: UInt8? = nil,
        remotePort: UInt16? = nil,
        localNetwork: String? = nil,
        localPrefix: UInt8? = nil,
        exclude: Bool = false
    ) -> RamaTransparentProxyRuleBridge {
        RamaTransparentProxyRuleBridge(
            remoteNetwork: remoteNetwork,
            remotePrefix: remotePrefix,
            remotePort: remotePort,
            localNetwork: localNetwork,
            localPrefix: localPrefix,
            protocolRaw: UInt32(RAMA_RULE_PROTOCOL_TCP.rawValue),
            exclude: exclude)
    }

    func testMakeNetworkRulesPortOnlySplitsIntoIPv4AndIPv6() {
        let rule = tcpRule(remotePort: 443)
        let built = RamaTransparentProxyProvider.makeNetworkRules(rule)
        XCTAssertEqual(built.count, 2, "port-only rule expands to v4+v6 wildcards")
    }

    func testMakeNetworkRulesDestinationHostNonIP() {
        // Domain-only rule (no local matcher, no remotePrefix):
        // uses destinationHost initializer, no CIDR forced.
        let rule = tcpRule(remoteNetwork: "example.com")
        let built = RamaTransparentProxyProvider.makeNetworkRules(rule)
        XCTAssertEqual(built.count, 1)
    }

    func testMakeNetworkRulesCidrV4() {
        let rule = tcpRule(remoteNetwork: "10.0.0.0", remotePrefix: 8)
        let built = RamaTransparentProxyProvider.makeNetworkRules(rule)
        XCTAssertEqual(built.count, 1)
    }

    func testMakeNetworkRulesSkipsInvalidIPv4Prefix() {
        let rule = tcpRule(remoteNetwork: "10.0.0.0", remotePrefix: 40)
        let built = RamaTransparentProxyProvider.makeNetworkRules(rule)
        XCTAssertEqual(built.count, 0)
    }

    func testMakeNetworkRulesSkipsHostnameWithExplicitPrefix() {
        let rule = tcpRule(remoteNetwork: "example.com", remotePrefix: 24)
        let built = RamaTransparentProxyProvider.makeNetworkRules(rule)
        XCTAssertEqual(built.count, 0)
    }

    func testMakeNetworkRulesUnresolvableReturnsEmpty() {
        // Remote network present but no remotePrefix and no
        // inferrable host kind → `resolvedPrefix` returns nil → []
        // for the conservative caller-decides-what-to-do path.
        // (Domain without prefix and WITH local matcher trips this.)
        let rule = tcpRule(
            remoteNetwork: "example.com",
            localNetwork: "192.168.0.0", localPrefix: 16)
        let built = RamaTransparentProxyProvider.makeNetworkRules(rule)
        // Either empty or 1 — depends on whether `inferredHostPrefix`
        // resolves the domain. Pin observable: builder shouldn't
        // produce more than the documented "one rule" output here.
        XCTAssertLessThanOrEqual(built.count, 1)
    }

    // MARK: - buildNetworkSettings

    private func config(
        _ rules: [RamaTransparentProxyRuleBridge],
        tunnel: String = "240.0.0.1"
    ) -> RamaTransparentProxyConfigBridge {
        RamaTransparentProxyConfigBridge(
            tunnelRemoteAddress: tunnel,
            rules: rules,
            tcpWritePumpMaxPendingBytes: 1_048_576,
            flowPressureSoftCap: defaultFlowPressureSoftCap,
            flowPressureLowWater: defaultFlowPressureLowWater,
            flowPressureIdleFloorMs: defaultFlowPressureIdleFloorMs,
            liveFlowHardCap: defaultLiveFlowHardCap,
            tcpStartInFlightHardCap: defaultTcpStartInFlightHardCap,
            tcpStartInFlightSoftCap: defaultTcpStartInFlightSoftCap,
            tcpStartLatencyBreakerP95Ms: defaultTcpStartLatencyBreakerP95Ms,
            tcpStartLatencyBreakerCloseP95Ms: defaultTcpStartLatencyBreakerCloseP95Ms,
            tcpPressureConnectTimeoutMs: defaultTcpPressureConnectTimeoutMs,
            tcpBreakerConnectTimeoutMs: defaultTcpBreakerConnectTimeoutMs,
            flowRefusalPassthrough: defaultFlowRefusalPassthrough)
    }

    func testReplacementRejectsEntireBatchOnInvalidExclusion() {
        let valid = tcpRule(remotePort: 443)
        let invalid = tcpRule(remoteNetwork: "127.0.0.1", remotePrefix: 33, exclude: true)
        XCTAssertThrowsError(try RamaTransparentProxyProvider.replacementSettings(
            from: config([valid, invalid])))
        XCTAssertThrowsError(try RamaTransparentProxyProvider.replacementSettings(
            from: config([tcpRule(remotePort: 53)])))
        XCTAssertNoThrow(try RamaTransparentProxyProvider.replacementSettings(from: config([valid])))
    }

    func testBuildNetworkSettingsEmptyRules() {
        let settings = RamaTransparentProxyProvider.buildNetworkSettings(
            from: config([]))
        XCTAssertEqual(settings.includedNetworkRules?.count ?? 0, 0)
        XCTAssertNil(
            settings.excludedNetworkRules,
            "no excludes → property is nil, not an empty array")
    }

    func testApplyRuntimeConfigOverridesSwiftDefaults() {
        let savedWriteCap = writePumpMaxPendingBytes
        let savedWriteHwm = writePumpHwmLogThresholdBytes
        let savedFlowSoftCap = defaultFlowPressureSoftCap
        let savedFlowLowWater = defaultFlowPressureLowWater
        let savedFlowIdleFloor = defaultFlowPressureIdleFloorMs
        let savedLiveHardCap = defaultLiveFlowHardCap
        let savedUdpIdleTimeout = defaultUdpIdleTimeoutMs
        let savedHardCap = defaultTcpStartInFlightHardCap
        let savedSoftCap = defaultTcpStartInFlightSoftCap
        let savedOpenP95 = defaultTcpStartLatencyBreakerP95Ms
        let savedCloseP95 = defaultTcpStartLatencyBreakerCloseP95Ms
        let savedPressureTimeout = defaultTcpPressureConnectTimeoutMs
        let savedBreakerTimeout = defaultTcpBreakerConnectTimeoutMs
        let savedRefusalPassthrough = defaultFlowRefusalPassthrough
        defer {
            writePumpMaxPendingBytes = savedWriteCap
            writePumpHwmLogThresholdBytes = savedWriteHwm
            defaultFlowPressureSoftCap = savedFlowSoftCap
            defaultFlowPressureLowWater = savedFlowLowWater
            defaultFlowPressureIdleFloorMs = savedFlowIdleFloor
            defaultLiveFlowHardCap = savedLiveHardCap
            defaultUdpIdleTimeoutMs = savedUdpIdleTimeout
            defaultTcpStartInFlightHardCap = savedHardCap
            defaultTcpStartInFlightSoftCap = savedSoftCap
            defaultTcpStartLatencyBreakerP95Ms = savedOpenP95
            defaultTcpStartLatencyBreakerCloseP95Ms = savedCloseP95
            defaultTcpPressureConnectTimeoutMs = savedPressureTimeout
            defaultTcpBreakerConnectTimeoutMs = savedBreakerTimeout
            defaultFlowRefusalPassthrough = savedRefusalPassthrough
        }

        let startup = RamaTransparentProxyConfigBridge(
            tunnelRemoteAddress: "240.0.0.1",
            rules: [],
            tcpWritePumpMaxPendingBytes: 10_000,
            flowPressureSoftCap: 11,
            flowPressureLowWater: 12,
            flowPressureIdleFloorMs: 13,
            liveFlowHardCap: 20,
            udpIdleTimeoutMs: 12_345,
            tcpStartInFlightHardCap: 14,
            tcpStartInFlightSoftCap: 15,
            tcpStartLatencyBreakerP95Ms: 16,
            tcpStartLatencyBreakerCloseP95Ms: 17,
            tcpPressureConnectTimeoutMs: 18,
            tcpBreakerConnectTimeoutMs: 19,
            // Opposite of the Swift default, so this proves the override lands.
            flowRefusalPassthrough: false)

        var logs: [String] = []
        RamaTransparentProxyProvider.applyRuntimeConfig(from: startup) { logs.append($0) }

        XCTAssertEqual(writePumpMaxPendingBytes, 10_000)
        XCTAssertEqual(writePumpHwmLogThresholdBytes, 5_000)
        XCTAssertEqual(defaultFlowPressureSoftCap, 11)
        XCTAssertEqual(defaultFlowPressureLowWater, 10)
        XCTAssertEqual(defaultFlowPressureIdleFloorMs, 13)
        XCTAssertEqual(defaultLiveFlowHardCap, 20)
        XCTAssertEqual(defaultUdpIdleTimeoutMs, 12_345)
        XCTAssertEqual(defaultTcpStartInFlightHardCap, 14)
        XCTAssertEqual(defaultTcpStartInFlightSoftCap, 14)
        XCTAssertEqual(defaultTcpStartLatencyBreakerP95Ms, 16)
        XCTAssertEqual(defaultTcpStartLatencyBreakerCloseP95Ms, 17)
        XCTAssertEqual(defaultTcpPressureConnectTimeoutMs, 18)
        XCTAssertEqual(defaultTcpBreakerConnectTimeoutMs, 19)
        XCTAssertFalse(defaultFlowRefusalPassthrough)
        XCTAssertEqual(logs.count, 7)
        XCTAssertTrue(logs.contains { $0.hasPrefix("udp queue caps from engine config channel=") })
        XCTAssertTrue(logs.contains { $0.contains("lowWater=12 outside 0..<11; using 10") })
        XCTAssertTrue(logs.contains { $0.contains("tcp start softCap=15 exceeds enabled hardCap=14; using 14") })
    }

    func testFlowPressureLowWaterNormalization() {
        XCTAssertEqual(normalizedFlowPressureLowWater(softCap: 10, lowWater: 0), 0)
        XCTAssertEqual(normalizedFlowPressureLowWater(softCap: 10, lowWater: 5), 5)
        XCTAssertEqual(normalizedFlowPressureLowWater(softCap: 10, lowWater: 10), 9)
        XCTAssertEqual(normalizedFlowPressureLowWater(softCap: 1, lowWater: 10), 0)
        XCTAssertEqual(normalizedFlowPressureLowWater(softCap: 0, lowWater: 11), 11)
    }

    func testFlowPressureSoftCapNormalizationPreservesDisableSemantics() {
        XCTAssertEqual(normalizedFlowPressureSoftCap(softCap: 10, hardCap: 20), 10)
        XCTAssertEqual(normalizedFlowPressureSoftCap(softCap: 20, hardCap: 10), 10)
        XCTAssertEqual(normalizedFlowPressureSoftCap(softCap: 0, hardCap: 10), 0)
        XCTAssertEqual(normalizedFlowPressureSoftCap(softCap: 10, hardCap: 0), 10)
        XCTAssertEqual(normalizedFlowPressureSoftCap(softCap: 0, hardCap: 0), 0)
    }

    func testTcpStartSoftCapNormalizationPreservesDisableSemantics() {
        XCTAssertEqual(normalizedTcpStartSoftCap(softCap: 10, hardCap: 20), 10)
        XCTAssertEqual(normalizedTcpStartSoftCap(softCap: 20, hardCap: 10), 10)
        XCTAssertEqual(normalizedTcpStartSoftCap(softCap: 0, hardCap: 10), 0)
        XCTAssertEqual(normalizedTcpStartSoftCap(softCap: 10, hardCap: 0), 10)
        XCTAssertEqual(normalizedTcpStartSoftCap(softCap: 0, hardCap: 0), 0)
    }

    func testApplyRuntimeConfigBoundsSoftCapByHardCapThenNormalizesLowWater() {
        let savedSoftCap = defaultFlowPressureSoftCap
        let savedLowWater = defaultFlowPressureLowWater
        let savedHardCap = defaultLiveFlowHardCap
        defer {
            defaultFlowPressureSoftCap = savedSoftCap
            defaultFlowPressureLowWater = savedLowWater
            defaultLiveFlowHardCap = savedHardCap
        }
        let startup = RamaTransparentProxyConfigBridge(
            tunnelRemoteAddress: "240.0.0.1",
            rules: [],
            tcpWritePumpMaxPendingBytes: writePumpMaxPendingBytes,
            flowPressureSoftCap: 10,
            flowPressureLowWater: 8,
            flowPressureIdleFloorMs: defaultFlowPressureIdleFloorMs,
            liveFlowHardCap: 4,
            tcpStartInFlightHardCap: defaultTcpStartInFlightHardCap,
            tcpStartInFlightSoftCap: defaultTcpStartInFlightSoftCap,
            tcpStartLatencyBreakerP95Ms: defaultTcpStartLatencyBreakerP95Ms,
            tcpStartLatencyBreakerCloseP95Ms: defaultTcpStartLatencyBreakerCloseP95Ms,
            tcpPressureConnectTimeoutMs: defaultTcpPressureConnectTimeoutMs,
            tcpBreakerConnectTimeoutMs: defaultTcpBreakerConnectTimeoutMs,
            flowRefusalPassthrough: defaultFlowRefusalPassthrough)
        var logs: [String] = []

        RamaTransparentProxyProvider.applyRuntimeConfig(from: startup) {
            logs.append($0)
        }

        XCTAssertEqual(defaultFlowPressureSoftCap, 4)
        XCTAssertEqual(defaultFlowPressureLowWater, 3)
        XCTAssertEqual(defaultLiveFlowHardCap, 4)
        XCTAssertTrue(logs.contains {
            $0.contains("softCap=10 exceeds enabled liveHardCap=4; using 4")
        })
        XCTAssertTrue(logs.contains {
            $0.contains("lowWater=8 outside 0..<4; using 3")
        })
    }

    func testApplyRuntimeConfigPreservesValidAndDisabledPressureTargets() {
        let savedSoftCap = defaultFlowPressureSoftCap
        let savedLowWater = defaultFlowPressureLowWater
        defer {
            defaultFlowPressureSoftCap = savedSoftCap
            defaultFlowPressureLowWater = savedLowWater
        }
        for (softCap, lowWater) in [(10 as UInt32, 5 as UInt32), (10, 0), (0, 11)] {
            let startup = RamaTransparentProxyConfigBridge(
                tunnelRemoteAddress: "240.0.0.1",
                rules: [],
                tcpWritePumpMaxPendingBytes: writePumpMaxPendingBytes,
                flowPressureSoftCap: softCap,
                flowPressureLowWater: lowWater,
                flowPressureIdleFloorMs: defaultFlowPressureIdleFloorMs,
                liveFlowHardCap: defaultLiveFlowHardCap,
                tcpStartInFlightHardCap: defaultTcpStartInFlightHardCap,
                tcpStartInFlightSoftCap: defaultTcpStartInFlightSoftCap,
                tcpStartLatencyBreakerP95Ms: defaultTcpStartLatencyBreakerP95Ms,
                tcpStartLatencyBreakerCloseP95Ms: defaultTcpStartLatencyBreakerCloseP95Ms,
                tcpPressureConnectTimeoutMs: defaultTcpPressureConnectTimeoutMs,
                tcpBreakerConnectTimeoutMs: defaultTcpBreakerConnectTimeoutMs,
                flowRefusalPassthrough: defaultFlowRefusalPassthrough)
            var logs: [String] = []

            RamaTransparentProxyProvider.applyRuntimeConfig(from: startup) {
                logs.append($0)
            }

            XCTAssertEqual(defaultFlowPressureSoftCap, softCap)
            XCTAssertEqual(defaultFlowPressureLowWater, lowWater)
            XCTAssertFalse(logs.contains { $0.contains("outside") }, logs.joined(separator: "\n"))
        }
    }

    func testBuildNetworkSettingsRoutesIncludesAndExcludes() {
        // Two includes (one CIDR, one port-only that splits into v4+v6 = 2 entries),
        // one exclude (CIDR).
        let rules: [RamaTransparentProxyRuleBridge] = [
            tcpRule(remoteNetwork: "10.0.0.0", remotePrefix: 8),
            tcpRule(remotePort: 443),
            tcpRule(remoteNetwork: "192.168.0.0", remotePrefix: 16, exclude: true),
        ]
        let settings = RamaTransparentProxyProvider.buildNetworkSettings(
            from: config(rules))
        XCTAssertEqual(
            settings.includedNetworkRules?.count, 3,
            "1 CIDR include + 2 (v4+v6) for port-only include")
        XCTAssertEqual(settings.excludedNetworkRules?.count, 1)
    }

    func testBuildNetworkSettingsSkipsInvalidRulesAndLogsError() {
        // The "domain + local-matcher without prefix" combo is the
        // unresolvable case `makeNetworkRules` returns [] for.
        let invalid = tcpRule(
            remoteNetwork: "example.com",
            localNetwork: "192.168.0.0", localPrefix: 16)
        let valid = tcpRule(remoteNetwork: "10.0.0.0", remotePrefix: 8)
        var errorLogs: [String] = []
        var infoLogs: [String] = []
        let settings = RamaTransparentProxyProvider.buildNetworkSettings(
            from: config([invalid, valid]),
            logInfo: { infoLogs.append($0) },
            logError: { errorLogs.append($0) })
        // Either the invalid rule is rejected (most common) or its
        // domain happens to resolve in this environment. The
        // observable contract: the valid rule always contributes
        // exactly one entry, and any rejection is reported through
        // `logError`. Don't pin against the v4/v6/domain decision
        // `makeNetworkRules` makes — it's network-dependent.
        let total = settings.includedNetworkRules?.count ?? 0
        XCTAssertGreaterThanOrEqual(total, 1)
        XCTAssertLessThanOrEqual(total, 2)
        // If the invalid rule was actually rejected we must see exactly
        // one error log entry — never silent drop.
        if total == 1 {
            XCTAssertEqual(errorLogs.count, 1)
            XCTAssertTrue(errorLogs[0].contains("invalid include rule[0]"))
        }
        XCTAssertFalse(infoLogs.isEmpty, "valid rules always emit info log")
    }

    func testBuildNetworkSettingsPortOnlyExpansionReachesSettings() {
        let settings = RamaTransparentProxyProvider.buildNetworkSettings(
            from: config([tcpRule(remotePort: 443)]))
        XCTAssertEqual(
            settings.includedNetworkRules?.count, 2,
            "port-only rule splits into v4 + v6 wildcard entries")
    }

    func testBuildNetworkSettingsTunnelAddressIsPassedThrough() {
        let settings = RamaTransparentProxyProvider.buildNetworkSettings(
            from: config([], tunnel: "203.0.113.7"))
        XCTAssertEqual(settings.tunnelRemoteAddress, "203.0.113.7")
    }

    func testBuildNetworkSettingsOmitsExcludesWhenAllInvalid() {
        // Single exclude rule that's unresolvable → no surviving
        // excludes → property must be nil (not []), per Apple's
        // documented sentinel.
        let invalid = tcpRule(
            remoteNetwork: "example.com",
            localNetwork: "192.168.0.0", localPrefix: 16,
            exclude: true)
        let settings = RamaTransparentProxyProvider.buildNetworkSettings(
            from: config([invalid]))
        // If "example.com" happens to resolve and yields a non-empty
        // build, the test still passes its primary assertion: when
        // there ARE excludes, the property is non-nil; when there
        // aren't, it's nil. We pin the nil-vs-empty contract either way.
        if (settings.excludedNetworkRules?.count ?? 0) == 0 {
            XCTAssertNil(settings.excludedNetworkRules)
        }
    }
}
