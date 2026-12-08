import Foundation
import NetworkExtension
import XCTest

@testable import RamaAppleNetworkExtension

/// Pins the IPv6-zone-id round-trip across the Swift↔Rust FFI:
///
///     NWHostEndpoint("fe80::1%lo0")
///       → ramaUdpPeer(from:)    (Swift, parses %zone, looks up scope id)
///       → RamaUdpPeer(scopeId)  (carries numeric index over FFI)
///       → toNetworkExtensionEndpoint()  (Swift, resolves index → name)
///       → NWHostEndpoint("fe80::1%lo0")
///
/// Without this, a regression that drops `scopeId` from `RamaUdpPeer`
/// or that hard-codes `0` somewhere in the conversion would only
/// surface for link-local IPv6 UDP on multi-interface hardware —
/// exactly the kind of bug that ships and stays shipped.
///
/// `lo0` is used because it is the one interface guaranteed to exist
/// on every macOS host with a stable index (1) and a stable name.
final class UdpPeerScopeRoundTripTests: XCTestCase {

    private func loopbackInterfaceName() -> String? {
        // `if_indextoname(1)` → "lo0" on Darwin. Resolve dynamically
        // rather than hard-coding so a future loopback rename (or
        // running these tests on a non-Darwin Swift) does not break.
        var buf = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        return buf.withUnsafeMutableBufferPointer { bp -> String? in
            guard let base = bp.baseAddress, if_indextoname(1, base) != nil else {
                return nil
            }
            return String(cString: base)
        }
    }

    /// `fe80::1%lo0` from the kernel → `RamaUdpPeer.scopeId == 1` →
    /// back to `NWHostEndpoint("fe80::1%lo0")`. Pins both directions
    /// against `if_nametoindex` / `if_indextoname`.
    func testIpv6LinkLocalZoneRoundTripsThroughFFIShape() {
        guard let ifname = loopbackInterfaceName() else {
            XCTFail("interface index 1 has no name — unexpected on macOS")
            return
        }

        let original = NWHostEndpoint(hostname: "fe80::1%\(ifname)", port: "5353")
        guard let peer = ramaUdpPeer(from: original) else {
            XCTFail("ramaUdpPeer should parse a scoped link-local IPv6 endpoint")
            return
        }
        XCTAssertEqual(peer.host, "fe80::1", "host_utf8 must NOT carry the zone suffix")
        XCTAssertEqual(peer.port, 5353)
        XCTAssertEqual(peer.scopeId, 1, "scope id must resolve via if_nametoindex")

        let echoed = peer.toNetworkExtensionEndpoint()
        XCTAssertEqual(
            echoed?.hostname, "fe80::1%\(ifname)",
            "hostname must reattach the zone suffix on the way out"
        )
        XCTAssertEqual(echoed?.port, "5353")
    }

    /// Non-scoped IPv6 must round-trip with `scopeId = 0` and no
    /// surprise `%zone` suffix on the way back.
    func testIpv6UnicastNoZoneRoundTrip() {
        let original = NWHostEndpoint(hostname: "2001:db8::1", port: "5353")
        guard let peer = ramaUdpPeer(from: original) else {
            XCTFail("ramaUdpPeer should parse a non-scoped IPv6 endpoint")
            return
        }
        XCTAssertEqual(peer.host, "2001:db8::1")
        XCTAssertEqual(peer.scopeId, 0)

        let echoed = peer.toNetworkExtensionEndpoint()
        XCTAssertEqual(echoed?.hostname, "2001:db8::1")
        XCTAssertEqual(echoed?.hostname.contains("%"), false)
    }

    /// IPv4 must always carry `scopeId = 0` and survive the round-
    /// trip untouched.
    func testIpv4RoundTrip() {
        let original = NWHostEndpoint(hostname: "192.0.2.1", port: "5353")
        guard let peer = ramaUdpPeer(from: original) else {
            XCTFail("ramaUdpPeer should parse an IPv4 endpoint")
            return
        }
        XCTAssertEqual(peer.host, "192.0.2.1")
        XCTAssertEqual(peer.scopeId, 0)

        let echoed = peer.toNetworkExtensionEndpoint()
        XCTAssertEqual(echoed?.hostname, "192.0.2.1")
    }

    /// Keep a numeric zone in the endpoint through conversion.
    func testIpv6NumericZoneKeepsItsScope() {
        guard let ifname = loopbackInterfaceName() else {
            XCTFail("interface index 1 has no name — unexpected on macOS")
            return
        }
        guard let peer = ramaUdpPeer(hostname: "fe80::1%1", portString: "5353") else {
            XCTFail("ramaUdpPeer should parse a numerically scoped endpoint")
            return
        }
        XCTAssertEqual(peer.host, "fe80::1")
        XCTAssertEqual(peer.scopeId, 1)
        XCTAssertEqual(peer.toNetworkExtensionEndpoint()?.hostname, "fe80::1%\(ifname)")
    }

    func testUnknownInterfaceIsDroppedBeforeFallback() throws {
        let invalid = RawPeerEndpoint(hostname: "fe80::1%nonexistent999", port: "5353")
        let known = NWHostEndpoint(hostname: "127.0.0.1", port: "5353")
        XCTAssertNil(ramaUdpPeer(from: invalid))
        let generation = UdpIngressGenerationStagingBudget(
            policy: UdpIngressStagingPolicy(
                maxItemsPerFlow: 4, maxItemsPerGeneration: 4,
                maxBytesPerFlow: 4, maxBytesPerGeneration: 4),
            automaticScheduling: false)
        let staging = UdpIngressFlowStaging(generation: generation)
        let batch = try XCTUnwrap(staging.stage(
            datagrams: [Data([1]), Data([2]), Data([3])], endpoints: [invalid, known]).batch)
        var delivered: [Data] = []
        var hosts: [String?] = []
        _ = batch.forward { data, peer in
            delivered.append(data)
            hosts.append(peer?.host)
        }
        XCTAssertEqual(delivered, [Data([2]), Data([3])])
        XCTAssertEqual(hosts, ["127.0.0.1", nil])
    }

    func testApplicableNumericZonesSurviveReplyFormatting() throws {
        let group = try XCTUnwrap(ramaUdpPeer(hostname: "ff05::123%7", portString: "5353"))
        let groupEndpoint = try XCTUnwrap(group.toNetworkExtensionEndpoint())
        XCTAssertEqual(ramaUdpPeer(from: groupEndpoint), group)
        XCTAssertNil(ramaUdpPeer(hostname: "ff05::123%lo0", portString: "5353"))
        XCTAssertNil(ramaUdpPeer(hostname: "ff05::123%4294967296", portString: "5353"))
        let gone = RamaUdpPeer(host: "fe80::1", port: 5353, scopeId: UInt32.max)
        let goneEndpoint = try XCTUnwrap(gone.toNetworkExtensionEndpoint())
        XCTAssertEqual(ramaUdpPeer(from: goneEndpoint), gone)
        let global = RamaUdpPeer(host: "2001:db8::1", port: 5353, scopeId: 7)
        let address = try XCTUnwrap(global.ipv6SocketAddress())
        XCTAssertEqual(address.sin6_scope_id, 7)
        XCTAssertEqual(ramaUdpPeer(from: address), global)
        XCTAssertEqual(ramaUdpPeer(hostname: "2001:db8::1%7", portString: "5353"), global)
    }
}

private final class RawPeerEndpoint: NWEndpoint {
    @objc let hostname: String
    @objc let port: String

    init(hostname: String, port: String) {
        self.hostname = hostname
        self.port = port
        super.init()
    }

    required init?(coder: NSCoder) { nil }
}
