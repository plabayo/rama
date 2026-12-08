/// PeerEgressConnection.swift
///
/// Peer-endpoint conversion helpers used when bridging the Swift
/// kernel-side flow (NetworkExtension) to the Rust-side transport.
///
/// `NEAppProxyUDPFlow` is unconnected from the kernel's perspective —
/// one socket, many peers, per-datagram source/destination endpoints
/// carried by `flow.readDatagrams` / `flow.writeDatagrams`. The
/// matching transport layer lives in Rust (a single
/// `tokio::net::UdpSocket` per flow); these helpers translate
/// between the kernel's `NetworkExtension.NWEndpoint` class shape
/// and the FFI-portable `RamaUdpPeer` struct.
///
/// This file deliberately does NOT import `Network` (where the
/// modern `NWEndpoint` enum lives). The kernel-flow APIs we bridge
/// to use the historical `NetworkExtension.NWEndpoint` class, and
/// importing both modules in the same file makes the bare name
/// `NWEndpoint` ambiguous.

import Foundation
import NetworkExtension
import RamaAppleNEFFI
import func RamaAppleNetwork.rama_nw_legacy_ipv6_address
import func RamaAppleNetwork.rama_nw_legacy_ipv6_endpoint

extension RamaUdpPeer {
    @inline(__always)
    var hasNativeIPv6Fields: Bool { scopeId != 0 || flowInfo != 0 }

    /// Preserve IPv6 scope and flow information in the socket address.
    func toNetworkExtensionEndpoint() -> NWHostEndpoint? {
        guard var address = ipv6SocketAddress() else {
            return NWHostEndpoint(hostname: host, port: "\(port)")
        }
        return rama_nw_legacy_ipv6_endpoint(&address) as? NWHostEndpoint
    }

    func ipv6SocketAddress() -> sockaddr_in6? {
        guard hasNativeIPv6Fields, let ip = ipv6PeerAddress(host) else { return nil }
        var address = sockaddr_in6()
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        address.sin6_family = sa_family_t(AF_INET6)
        address.sin6_port = port.bigEndian
        address.sin6_addr = ip
        address.sin6_scope_id = scopeId
        address.sin6_flowinfo = flowInfo.bigEndian
        return address
    }
}

private enum IPv6PeerZoneKind {
    case interface
    case numeric
    case unscoped

    @inline(__always)
    func acceptsInterfaceName(_ zone: String) -> Bool {
        self == .interface && !zone.isEmpty && !zone.utf8.contains(0)
            && !zone.utf8.allSatisfy { (0x30...0x39).contains($0) }
    }
}

private func ipv6PeerAddress(_ host: String) -> in6_addr? {
    var address = in6_addr()
    return host.withCString { inet_pton(AF_INET6, $0, &address) } == 1 ? address : nil
}

private func ipv6PeerZoneKind(_ address: in6_addr) -> IPv6PeerZoneKind {
    withUnsafeBytes(of: address) { bytes in
        if bytes[0] == 0xfe, bytes[1] & 0xc0 == 0x80 { return .interface }
        guard bytes[0] == 0xff else { return .unscoped }
        switch bytes[1] & 0x0f {
        case 1, 2: return .interface
        case 3...13: return .numeric
        default: return .unscoped
        }
    }
}

func ramaUdpPeer(from native: sockaddr_in6) -> RamaUdpPeer? {
    var address = native
    let scopeId = address.sin6_scope_id
    let flowInfo = UInt32(bigEndian: address.sin6_flowinfo)
    guard scopeId != 0 || flowInfo != 0 else { return nil }

    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    guard inet_ntop(AF_INET6, &address.sin6_addr, &buffer, socklen_t(buffer.count)) != nil else {
        return nil
    }
    return RamaUdpPeer(
        host: String(cString: buffer), port: UInt16(bigEndian: address.sin6_port),
        scopeId: scopeId, flowInfo: flowInfo)
}

enum UdpPeerAttribution {
    case absent
    case invalid
    case peer(RamaUdpPeer)
}

/// Extract a `RamaUdpPeer` from a kernel-side `NWEndpoint`.
///
/// `NEAppProxyUDPFlow` is documented in terms of `NWEndpoint`
/// (the abstract base of the legacy NetworkExtension class
/// hierarchy), but in practice every endpoint surfaced for
/// `readDatagrams` / `writeDatagrams` is the concrete
/// `NWHostEndpoint` (IP literal + port string). We narrow here
/// because the downstream FFI carries IP+port; anything else is
/// returned as `nil` (datagram still flows, just without peer
/// attribution). The unexpected-subclass branch fires a
/// process-once debug log so a future Apple SDK that broadens
/// the surface becomes immediately visible in `log show`.
private let unexpectedEndpointLoggedFlag = Locked(false)

func ramaUdpPeer(from neEndpoint: NWEndpoint) -> RamaUdpPeer? {
    guard case .peer(let peer) = udpPeerAttribution(from: neEndpoint) else { return nil }
    return peer
}

func udpPeerAttribution(from neEndpoint: NWEndpoint) -> UdpPeerAttribution {
    // A native endpoint can retain a scope whose interface no longer has a name.
    var address = sockaddr_in6()
    if rama_nw_legacy_ipv6_address(neEndpoint, &address),
        let peer = ramaUdpPeer(from: address)
    {
        return .peer(peer)
    }
    if let (hostname, portString) = hostnameAndPort(of: neEndpoint) {
        guard let peer = ramaUdpPeer(hostname: hostname, portString: portString) else {
            return hostname.contains("%") ? .invalid : .absent
        }
        return .peer(peer)
    }
    // The endpoint isn't an NWHostEndpoint *and* doesn't respond to
    // the documented `hostname` / `port` KVC keys either — record
    // a one-shot debug log so a future Apple SDK that broadens the
    // surface becomes immediately visible in `log show`. The
    // datagram still flows; peer attribution drops to nil.
    let alreadyLogged = unexpectedEndpointLoggedFlag.withLock { flag in
        defer { flag = true }
        return flag
    }
    if !alreadyLogged {
        RamaLog.debug(
            "udp readDatagrams returned an NWEndpoint subclass that exposes neither NWHostEndpoint nor a `hostname`/`port` KVC pair (\(type(of: neEndpoint))); peer attribution dropped for affected datagrams. This is the first occurrence in this process."
        )
    }
    return .absent
}

/// Extract the documented `hostname: String` / `port: String` pair
/// from an `NWEndpoint`, regardless of which concrete subclass the
/// kernel returns.
///
/// * Fast path: `NWHostEndpoint` (NetworkExtension class, macOS ≤ 14).
///   macOS 26 hands out `NWAddressEndpoint`, a subclass, so it lands
///   here too (observed on 26.5 in a signed provider).
/// * Fallback: macOS 15+ surfaces a private `NWConcreteHostEndpoint`
///   that does NOT inherit from `NWHostEndpoint` but DOES expose
///   the same KVC keys. Reach for them via `value(forKey:)` — the
///   same approach `endpointHostPort` uses for flow metadata.
private func hostnameAndPort(of endpoint: NWEndpoint) -> (String, String)? {
    if let host = endpoint as? NWHostEndpoint {
        return (host.hostname, host.port)
    }
    let obj = endpoint as NSObject
    if obj.responds(to: NSSelectorFromString("hostname")),
        obj.responds(to: NSSelectorFromString("port")),
        let hostname = obj.value(forKey: "hostname") as? String,
        let portStr = obj.value(forKey: "port") as? String
    {
        return (hostname, portStr)
    }
    return nil
}

/// Parse the `hostname` + textual `port` pair into a `RamaUdpPeer`.
/// Handles IPv6 `%zone` extraction (scope id is carried numerically
/// across the FFI).
func ramaUdpPeer(hostname: String, portString: String) -> RamaUdpPeer? {
    guard !hostname.isEmpty, let port = UInt16(portString) else { return nil }
    guard let percent = hostname.firstIndex(of: "%") else {
        return RamaUdpPeer(host: hostname, port: port)
    }
    let ip = String(hostname[..<percent])
    let zone = String(hostname[hostname.index(after: percent)...])
    guard let address = ipv6PeerAddress(ip) else { return nil }
    let scopeId: UInt32
    if let numeric = UInt32(zone) {
        scopeId = numeric
    } else {
        guard ipv6PeerZoneKind(address).acceptsInterfaceName(zone) else { return nil }
        scopeId = zone.withCString { if_nametoindex($0) }
        guard scopeId != 0 else { return nil }
    }
    return RamaUdpPeer(host: ip, port: port, scopeId: scopeId)
}
