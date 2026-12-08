import RamaAppleNEFFI
import XCTest

/// Tripwires for the C ABI Swift consumes. The C header and Rust
/// tests pin the same numbers, so accidental field drift fails close
/// to the boundary where it was introduced.
final class FFIAbiLayoutTests: XCTestCase {
    func testCoreByteStructLayouts() {
        XCTAssertEqual(MemoryLayout<RamaBytesView>.size, 16)
        XCTAssertEqual(MemoryLayout<RamaBytesView>.alignment, 8)
        XCTAssertEqual(MemoryLayout<RamaBytesOwned>.size, 24)
        XCTAssertEqual(MemoryLayout<RamaBytesOwned>.alignment, 8)
        XCTAssertEqual(MemoryLayout<RamaBytesOwnedView>.size, 32)
        XCTAssertEqual(MemoryLayout<RamaBytesOwnedView>.alignment, 8)
    }

    func testTransparentProxyMetadataLayouts() {
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyFlowEndpoint>.size, 24)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyFlowEndpoint>.alignment, 8)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyFlowMeta>.size, 160)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyFlowMeta>.alignment, 8)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyNetworkRule>.size, 56)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyNetworkRule>.alignment, 8)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyConfig>.size, 88)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyConfig>.alignment, 8)
        XCTAssertEqual(
            MemoryLayout<RamaTransparentProxyConfig>.offset(of: \.live_flow_hard_cap), 80)
        XCTAssertEqual(
            MemoryLayout<RamaTransparentProxyConfig>.offset(of: \.udp_flow_refusal_action), 84)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyInitConfig>.size, 48)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyInitConfig>.alignment, 8)
    }

    func testUdpDropCountsLayout() {
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyUdpDropCounts>.size, 48)
        XCTAssertEqual(MemoryLayout<RamaTransparentProxyUdpDropCounts>.alignment, 8)
        XCTAssertEqual(
            MemoryLayout<RamaTransparentProxyUdpDropCounts>.offset(of: \.ingress_flow_bytes), 8)
        XCTAssertEqual(
            MemoryLayout<RamaTransparentProxyUdpDropCounts>.offset(of: \.ingress_global_items), 24)
        XCTAssertEqual(
            MemoryLayout<RamaTransparentProxyUdpDropCounts>.offset(of: \.ingress_closed), 32)
        XCTAssertEqual(
            MemoryLayout<RamaTransparentProxyUdpDropCounts>.offset(of: \.egress_closed), 40)
    }

    func testFixedWidthStatusEnumLayout() {
        XCTAssertEqual(MemoryLayout<RamaTcpDeliverStatus>.size, 1)
        XCTAssertEqual(MemoryLayout<RamaPromoteConfirmStatus>.size, 1)
    }

    func testEgressAndPeerStructLayouts() {
        XCTAssertEqual(MemoryLayout<RamaTcpEgressReport>.size, 56)
        XCTAssertEqual(MemoryLayout<RamaTcpEgressReport>.alignment, 8)
        XCTAssertEqual(MemoryLayout<RamaTcpEgressReport>.offset(of: \.allow_proxy), 4)
        XCTAssertEqual(MemoryLayout<RamaTcpEgressReport>.offset(of: \.proxy_policy), 5)
        XCTAssertEqual(MemoryLayout<RamaTcpEgressReport>.offset(of: \.connect_duration_ms), 8)
        XCTAssertEqual(MemoryLayout<RamaTcpEgressReport>.offset(of: \.report_duration_ms), 16)
        XCTAssertEqual(MemoryLayout<RamaTcpEgressReport>.offset(of: \.proxy_endpoint_utf8), 24)
        XCTAssertEqual(MemoryLayout<RamaTcpEgressReport>.offset(of: \.error_utf8), 40)
        XCTAssertEqual(MemoryLayout<RamaUdpPeerView>.size, 32)
        XCTAssertEqual(MemoryLayout<RamaUdpPeerView>.alignment, 8)
        XCTAssertEqual(MemoryLayout<RamaUdpPeerViewV2>.size, 40)
        XCTAssertEqual(MemoryLayout<RamaUdpPeerViewV2>.stride, 40)
        XCTAssertEqual(MemoryLayout<RamaUdpPeerViewV2>.offset(of: \.flow_info), 32)
        XCTAssertEqual(MemoryLayout<RamaNwEgressParameters>.size, 11)
        XCTAssertEqual(MemoryLayout<RamaNwEgressParameters>.alignment, 1)
        XCTAssertEqual(MemoryLayout<RamaTcpEgressConnectOptions>.size, 92)
        XCTAssertEqual(MemoryLayout<RamaTcpEgressConnectOptions>.alignment, 4)
    }
}
