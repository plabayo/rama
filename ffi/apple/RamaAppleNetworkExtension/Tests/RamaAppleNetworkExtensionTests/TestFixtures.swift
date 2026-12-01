// Test-only material. Not used at runtime in any production path.
//
// The demo `tproxy_rs` handler factory expects a JSON config with
// `ca_cert_pem` + `ca_key_pem` overrides; when present it uses the
// supplied PEMs and skips the system keychain / Secure Enclave path.
// We bake test PEMs in so the engine can construct without needing an
// SE-capable host.

import Foundation

@testable import RamaAppleNetworkExtension

enum TestFixtures {
    static let caCertPem: String = """
        -----BEGIN CERTIFICATE-----
        MIICwDCCAagCCQC2kPPbSbt9bjANBgkqhkiG9w0BAQsFADAhMR8wHQYDVQQKDBZS
        YW1hIFN3aWZ0IEZGSSBUZXN0IENBMCAXDTI2MDUwNzEwMDUwMFoYDzIxMjYwNDEz
        MTAwNTAwWjAhMR8wHQYDVQQKDBZSYW1hIFN3aWZ0IEZGSSBUZXN0IENBMIIBIjAN
        BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0UeuPbxtbIi/RK5lExGti8IIfOR6
        M/FdkRlzr40mWarBCsxvnWCn1xcCDX2oDkrZEMgl8anawgzBn566a5Qc/3opiLLn
        PdQaDPMtgyekQYrA+EG8SnyHbUA38QkOGJltAgUh2tbtIIU1UexuR3p2TRbuOCnk
        pvTw/WUtTopLptYcZOafP2ddWqSr1ObFguZONYTaCjOcYdA3HcpCdH1cr8/WmGn5
        XMFT3JxeefHB4Uxp/gPE9zE+PqHRp6vhENzXrE/rkM81GlhdGVOEbhEoxoI4pTJs
        1/XW6Vu2V4hygyw3l+LXsYrKQJ4pryDflA5sChpRIIAlrbsl0z5zqViqVQIDAQAB
        MA0GCSqGSIb3DQEBCwUAA4IBAQC2wBRYPP4RcGCzISNss1NJFHYKKcad5xkP9A68
        HE4C6Waj5wvIQ+rvzJfiVfS06TVSfmuOSFI23Rk5JjV83TwGsf8WOFsTZohh5OLv
        9f1/qg8xt1nByy3pURmH0ipJqdTzEXcxXiQutre93ewZvm3a1YqM7iOqsi+9tAWV
        +pSVR0w8urgXElFKT+TMSbURNp+TzMQZbbuNIn8FOgBZlDR8Tg+d1r0HOoNypvIo
        FZYOFFAqgwDPJrsoTvCcXU+DKVwTtjcWFhhxNhecx9vp9RSwMA1K8tmxzTTPjB2u
        CVSxlUHMuIs9AuqQ4AuEnBHzsks+FUepFlHtAor2nDpxEneJ
        -----END CERTIFICATE-----
        """.replacingOccurrences(of: "    ", with: "")

    static let caKeyPem: String = """
        -----BEGIN PRIVATE KEY-----
        MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDRR649vG1siL9E
        rmUTEa2Lwgh85Hoz8V2RGXOvjSZZqsEKzG+dYKfXFwINfagOStkQyCXxqdrCDMGf
        nrprlBz/eimIsuc91BoM8y2DJ6RBisD4QbxKfIdtQDfxCQ4YmW0CBSHa1u0ghTVR
        7G5HenZNFu44KeSm9PD9ZS1Oikum1hxk5p8/Z11apKvU5sWC5k41hNoKM5xh0Dcd
        ykJ0fVyvz9aYaflcwVPcnF558cHhTGn+A8T3MT4+odGnq+EQ3NesT+uQzzUaWF0Z
        U4RuESjGgjilMmzX9dbpW7ZXiHKDLDeX4texispAnimvIN+UDmwKGlEggCWtuyXT
        PnOpWKpVAgMBAAECggEBAL1iu7hciz17pnMVypvuFHnz9lBnRns5Am5rdPg5qKne
        T2FhTeRCcsC/rnjc7Lc6XqLELSo7hp6ygonbT2JJH9DGEU4GcCLQjV6ItfgJaKhz
        U1uVyToy5S8lvTof8qSqOy5nzJJIi0Axq+XeKpH+rY3noV4r8yJvaKI27EA2AG4R
        k5yAsRtWqZ21OtQzz6Mq3H7gS9kZgrbGR8ZmJFj75wwttSa2XZgYhbufD+GbxJjT
        UiJE6m67wILtTvLtbBULsb9An77X/EHQPs5uSvdktsVD9JsHjV+a2oggOayAERXe
        oGkwaP5qkDAFbN/+/sOQQBhsKv3SD5paJM0ssFNkj2ECgYEA6lpHM3U6p8NZw+PW
        skCT79Pw4NTMLZ7aJLS7B39XKBAG0G6HX2JPqy5sLgyPcuaR/vVD0RhcRK8LiJAy
        gNioZh6dmxyP84PiD9kQF+8Flvvnb/3Q//+lYBMCD5ozoNReIK9gdcLjxdCLBmIn
        bgIqyHFAKw0C//MX7c9BUMPQ6/kCgYEA5JyC4cO1oS9oUzs0dtZG7DbvnUuRXToD
        52xsI+Xw6MlthEX4dYKkiMAf0H52MZ/evMytMth/sTekm7exddxOm14tvJKEBbSb
        RkBDUG59B1FFzhNQhRpobc/BbzEBsXo/kLnCAMOE8cVHv4SkDQgGE+bF2t+sT+vY
        1oaKOD3P8D0CgYBRIS/FALBto5NP3XBWBUUxoY2iSAjnQjcCvg6BafQiSmoRfjIf
        M0mhWVDaID8I6Ali2kW//U7z+CVmAYV6VYb202J8cEblZqK8GckYgAbPXiWg/517
        AmWd/PaZsChvZRWw+wXJvs5bjPaUHybHTrjA63Prc3W2ZdHC4h0aeK+7AQKBgB8O
        X/1Zf+gYr5x284adT18xi1Wb+XBnvDYJFZu+1f5ZtsX8V2dnSwDE0M2bEGVnaXPO
        fkzk+lvRykvZJYN0XT1gCuiOIt8/jMR7YGmhyNxgnxICr7KVRtB8I7P+PVOl3tLD
        WWaPKRVLDpcm5r5ac7DqbcBxGFB3Iqrp9gbz5ralAoGBAK/7690KDpJCtZoq87Ao
        tZ4E7EhtUpr0/34AgJFxLIqZ95kjBWyk4SkCb/6Zkzaorq1U4ekOgPNAbjsco2nF
        b2fsdYjXknOj1rB6NlmFW6ZE++kUGgP6nY9fm533EzRtR2R5edH4mx/QkeD8LXMk
        wQGI0roeJo1n27m0gbeQdCr6
        -----END PRIVATE KEY-----
        """.replacingOccurrences(of: "    ", with: "")

    /// JSON config the demo `tproxy_rs` handler factory accepts. Embeds
    /// our test CA so engine construction does not touch the system
    /// keychain or the Secure Enclave.
    static func engineConfigJson(
        excludeDomains: [String] = [],
        udpIngressProbeLeaseMs: UInt64? = nil,
        tcpWritePumpMaxPendingBytes: Int? = nil,
        tcpPayloadViewMaxBytes: Int? = nil,
        udpChannelCapacity: Int? = nil,
        udpWritePumpMaxPendingItems: Int? = nil,
        udpWritePumpMaxPendingBytes: Int? = nil,
        udpPassthroughDecline: Bool = false
    ) -> Data {
        var payload: [String: Any] = [
            "html_badge_enabled": false,
            "html_badge_label": "rama-swift-ffi-test",
            "exclude_domains": excludeDomains,
            "ca_cert_pem": caCertPem,
            "ca_key_pem": caKeyPem,
        ]
        if let udpIngressProbeLeaseMs {
            payload["udp_ingress_probe_lease_ms"] = udpIngressProbeLeaseMs
        }
        if let tcpPayloadViewMaxBytes {
            payload["tcp_payload_view_max_bytes"] = tcpPayloadViewMaxBytes
        }
        if let tcpWritePumpMaxPendingBytes {
            payload["tcp_write_pump_max_pending_bytes"] = tcpWritePumpMaxPendingBytes
        }
        if let udpChannelCapacity {
            payload["udp_channel_capacity"] = udpChannelCapacity
        }
        if let udpWritePumpMaxPendingItems {
            payload["udp_write_pump_max_pending_items"] = udpWritePumpMaxPendingItems
        }
        if let udpWritePumpMaxPendingBytes {
            payload["udp_write_pump_max_pending_bytes"] = udpWritePumpMaxPendingBytes
        }
        if udpPassthroughDecline {
            payload["udp_passthrough_decline"] = true
        }
        return try! JSONSerialization.data(withJSONObject: payload)
    }

    /// A server-first greeting none of the demo's peekers accepts.
    static let serverGreeting = Data("220 ready\r\n".utf8)

    /// Sends ``serverGreeting`` on `conn` once its read pump has a receive
    /// pending: the demo's peekers reject it at once, so the flow falls back
    /// to its promote-aware passthrough without any timeout.
    static func greetFromServer(_ conn: MockNwConnection, timeout: TimeInterval = 5.0) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            if conn.completePendingReceive(data: serverGreeting, isComplete: false) {
                return true
            }
            usleep(1_000)
        } while Date() < deadline
        return false
    }

    static func tlsClientHello(serverName: String) -> Data {
        let hostname = Data(serverName.utf8)

        var serverNameEntry = Data([0])
        appendUInt16(hostname.count, to: &serverNameEntry)
        serverNameEntry.append(hostname)

        var serverNameList = Data()
        appendUInt16(serverNameEntry.count, to: &serverNameList)
        serverNameList.append(serverNameEntry)

        var extensions = Data()
        appendUInt16(0, to: &extensions)
        appendUInt16(serverNameList.count, to: &extensions)
        extensions.append(serverNameList)

        var body = Data([0x03, 0x03])
        body.append(Data(repeating: 0x42, count: 32))
        body.append(0)
        appendUInt16(2, to: &body)
        body.append(contentsOf: [0x13, 0x01])
        body.append(contentsOf: [1, 0])
        appendUInt16(extensions.count, to: &body)
        body.append(extensions)

        var handshake = Data([1])
        appendUInt24(body.count, to: &handshake)
        handshake.append(body)

        var record = Data([0x16, 0x03, 0x01])
        appendUInt16(handshake.count, to: &record)
        record.append(handshake)
        return record
    }

    private static func appendUInt16(_ value: Int, to data: inout Data) {
        data.append(UInt8((value >> 8) & 0xff))
        data.append(UInt8(value & 0xff))
    }

    private static func appendUInt24(_ value: Int, to data: inout Data) {
        data.append(UInt8((value >> 16) & 0xff))
        appendUInt16(value, to: &data)
    }

    /// One-time test-process FFI initialisation. Idempotent — repeated
    /// calls observe the same NSLock-guarded init flag.
    static func ensureInitialized() {
        struct Once { static let token: Bool = {
            let dir = NSTemporaryDirectory().appending("rama-swift-ffi-tests")
            try? FileManager.default.createDirectory(
                atPath: dir, withIntermediateDirectories: true, attributes: nil)
            _ = RamaTransparentProxyEngineHandle.initialize(
                storageDir: dir, appGroupDir: nil)
            return true
        }() }
        _ = Once.token
    }
}
