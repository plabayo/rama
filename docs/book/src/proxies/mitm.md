# MITM Proxies

<div class="book-article-intro">
    <img src="../img/proxy_llama_mitm.jpeg" alt="artistic representation of rama MITM proxy as llama snooping into cargo packages">
    <div>
        A Man-In-The-Middle (MITM) proxy is a proxy placed between the client and the server.
        While this positioning is common to all proxies, what distinguishes an MITM proxy is its
        active interpretation of application layer packets. Although it may modify packets as they pass through,
        its primary function is typically to inspect and track the traffic.
    </div>
</div>

[Examples](https://github.com/plabayo/rama/tree/main/examples):

- [/examples/src/http_mitm_proxy_boring.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_mitm_proxy_boring.rs):
  The recommended starting point for a MITM proxy. It is built from the Relay/Peek services:
  the CONNECT target is established before success is returned, TLS is mirrored and HTTP is
  relayed over that one egress connection. Also shows WebSocket relaying and inspection of
  decoded bodies.
  - Similar to [/examples/src/http_connect_proxy.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_connect_proxy.rs)
    but with MITM capabilities for both HTTP and HTTPS requests.

- [/examples/src/http_mitm_relay_proxy_boring.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_mitm_relay_proxy_boring.rs):
  A smaller version of [/examples/src/http_mitm_proxy_boring.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_mitm_proxy_boring.rs)
  on the same Relay/Peek services, without WebSocket or body handling. It marks each request
  and prints the final egress headers, which makes it the shortest way into this design.

- [/examples/src/http_mitm_proxy_emulate_boring.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_mitm_proxy_emulate_boring.rs):
  Unlike the relays above, which mirror the client, this proxy terminates TLS and
  sends each request through its own client that emulates a captured browser profile
  (TLS ClientHello, HTTP/2 settings and headers). Each client chooses the profile
  with proxy-auth username labels, such as `john-ua_chrome-ua_macos`.

- [/examples/src/tls_mitm_relay_client_auth.rs](https://github.com/plabayo/rama/blob/main/examples/src/tls_mitm_relay_client_auth.rs):
  A self-contained mTLS relay that authenticates an ingress client and maps it to
  a different upstream identity. Also demonstrates independent ingress admission
  and rejection of missing, untrusted or unmapped client certificates.

- [/examples/src/mitm_ocsp_relay_gate.rs](https://github.com/plabayo/rama/blob/main/examples/src/mitm_ocsp_relay_gate.rs):
  Test harness behind the MITM OCSP-stapling gate: a local upstream TLS server
  plus the boring relay proxy, exercising the mirror -> issue -> staple flow so an
  external client (`curl --cert-status` / `openssl s_client -status`) can validate
  the stapled leaf. Driven by `scripts/ocsp-relay-gate.sh` (`just test-ocsp-gate`).

- [/examples/src/http_mitm_proxy_rustls.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_mitm_proxy_rustls.rs):
  A Rustls compatibility example that terminates ingress TLS by hand and connects egress
  per decrypted request, because a paired Rustls TLS relay is not available yet. Its CONNECT
  success does not prove egress reachability. Prefer
  [/examples/src/http_mitm_proxy_boring.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_mitm_proxy_boring.rs) for a new proxy.

The `http_mitm_*` examples above accept HTTP/1.1 and HTTP/2 over TCP. A client that tunnels
through CONNECT cannot carry HTTP/3 to its target, so none of them speak QUIC. To intercept
HTTP/3 see [/examples/src/quic_h3_mitm_proxy.rs](https://github.com/plabayo/rama/blob/main/examples/src/quic_h3_mitm_proxy.rs), which listens on
UDP, peeks the QUIC ClientHello and terminates HTTP/3 for the server names you choose.
Its [`QuicMitmRelay`] publishes the peeked ClientHello and QUIC first flight
on the terminated client connection, as the TLS relay publishes the
ClientHello it peeked, so HTTP/3 requests
carry the same TLS facts as requests over TCP. `rama serve proxy --mitm` uses them to capture,
export and replay HTTP/3 that clients tunnel through its MASQUE (CONNECT-UDP) ingress.
For proxying UDP through an HTTP proxy see
[/examples/src/masque_connect_udp_proxy.rs](https://github.com/plabayo/rama/blob/main/examples/src/masque_connect_udp_proxy.rs), which serves
CONNECT-UDP (RFC 9298, one of the MASQUE protocols) next to ordinary CONNECT on one port.

The principles stay the same across transports, so these examples can be combined:

- the Relay/Peek design of `http_mitm_proxy_boring` and `http_mitm_relay_proxy_boring` is what
  `quic_h3_mitm_proxy` applies to QUIC: peek the ClientHello, mirror TLS, then relay HTTP
  through your own HTTP middleware. A proxy can run both, with CONNECT-UDP as the way in
  for clients that only know an HTTP proxy;
- the terminate and re-send design of `http_mitm_proxy_emulate_boring` applies to HTTP/3 too,
  as captured profiles describe HTTP/3 as well. The egress client then needs an HTTP/3
  connector and the proxy a UDP ingress, both adapted to carry the selected profile.

## Whitespace around header values

A MITM proxy should change as little as it can about the traffic it relays.
[`HttpMitmRelay`] and [`Http3MitmRelay`] therefore pass header values with surrounding
spaces or tabs on as they were received ([`HeaderValueWhitespacePolicy::PRESERVE`]), even
though HTTP/2 and HTTP/3 consider them malformed. Only `content-length`, `host` and `te`
are always trimmed, as HTTP/2 and HTTP/3 act on them. Choose `DEFAULT` to normalise such values instead, or
`STRICT` to enforce the RFCs, for the whole relay or one of its connections.

Middleware of a preserving relay sees values exactly as sent, `admin ` included: trim
them before they decide anything. See
[Http Clients](../http/http_clients.md#whitespace-around-header-values) for the policies.

## Upgrades and CONNECT tunnels

[`HttpMitmRelay`] (HTTP/1 and HTTP/2) and [`Http3MitmRelay`] (HTTP/3) both
accept a caller-supplied stack through `with_http_middleware`.
Use [`HttpUpgradeMitmRelayLayer`] in that stack to select a handler for a
specific upgrade, such as a WebSocket.
An explicit match takes precedence when it claims the upgrade carried by the final response.

For an accepted, unclaimed byte tunnel, each relay runs its configured fallback.
The built-in fallback forwards bytes in both directions. Use `with_upgrade_fallback(service)` to replace it.
The custom service owns the client and origin streams as
[`BridgeIo<Upgraded, Upgraded>`] after the handshake response is sent.

The relay decides once, after response middleware has run. It requires a successful CONNECT response or a valid HTTP/1.1
`101 Switching Protocols` response that agrees with the request. The final response must carry its own origin upgrade.
To reject a tunnel with an HTTP response, return that response from middleware before the relay accepts the upgrade.

An HTTP relay forwards CONNECT over its established upstream connection.
When that peer is a forward proxy and the relay uses an origin guard, enable
[`BoundAuthority::with_proxy_connect`] to allow ordinary CONNECT to name the
tunnel destination. The guard checks the destination before and after HTTP
middleware. Request middleware can read the validated destination from
[`AdmittedRequestAuthority`]. Extended CONNECT still addresses a resource on the proxy. The
upstream proxy decides whether to open the tunnel. After a successful response,
the ordinary CONNECT matcher makes the declared [`ConnectorTarget`] available
on the upgraded ingress for inner policy.

For CONNECT-UDP on HTTP/1.1, HTTP/2, or HTTP/3, install
[`ConnectUdpRelayRequestMatcher`] in
[`HttpUpgradeMitmRelayLayer`] to select a handler. The matcher marks the outgoing request and the accepted response
for HTTP Datagrams. Use [`HttpUpgradeMitmRelayExtensions`] on either message
to pass selected metadata to its upgraded stream.

The default CONNECT-UDP handler forwards the client's tunnel to its chosen proxy.
Pass a service to [`ConnectUdpMitmRelay::new`] to exchange complete UDP
payloads on the two established legs. Nonzero Context IDs and private capsules
continue through the relay. To select a handler from the first flight, use
[`ConnectUdpMitmRelay::routed`] with [`over_connected_datagrams`]. The peeker
hands its route a [`ConnectUdpTunnel`]. [`into_datagrams()`] hands the two
associations to the selected service, including the first flight on ingress.
[`forward()`] resumes ordered, opaque forwarding. A private capsule can pass
before the first UDP packet. [`ConnectUdpRelayBuffers`] bounds retained events.
After a UDP service succeeds, the relay drains queued replies and closes the
tunnel. [`ConnectUdpServiceEnd::KeepSideband`] keeps private protocols running.

The Apple example selects inner HTTP/3 by SNI and ALPN on any proxy URI.
The established association carries QUIC packets. TLS authenticates the
upstream using its configured trust policy and server name. A URI template
and an inner socket address are unnecessary for either step. When only the
authenticated upstream host is known, [`BoundAuthority::https_host`] validates
each request on that fixed association, including agreement between Host and URI ports.

The request matcher uses [`InferConnectUdpTarget`] by default. A match on the
well-known template puts the requested [`ConnectUdpTarget`] in [`tunnel.target()`].
Named query parameters and adjacent host/port path segments can supply an advisory
[`ConnectUdpTargetHint`]. The Apple example traces the hint and its evidence.
Conflicting candidates produce no hint. Use [`with_target_extraction`] with a
custom [`ConnectUdpTargetParser`] to recognize a proxy-specific convention. Only the chosen proxy resolves names.
Use [`with_extensions_transfer`] to choose which outer metadata reaches each leg.

Custom handlers can call `handle_upgrade` on the request or response to express interest in its stream before polling.
This keeps the stream available for that handler during fallback selection.
Cloning [`OnUpgrade`] alone leaves it available
for fallback. The first polling consumer has exclusive access, and dropping it while pending lets another consumer try.
Dropping all interested handles before the final response decision makes fallback eligible again.

### HTTP/3 datagram fallback

For unclaimed HTTP/3 Extended CONNECT tunnels, an [`HttpDatagrams`] marker on
the final acceptance response selects the
datagram fallback. [`ConnectUdpMitmLayer`] marks CONNECT-UDP handshakes while
leaving the tunnel for this fallback.
Use `Http3MitmRelay::with_datagram_fallback(service)` to apply a common policy, such as metering both CONNECT-UDP
and CONNECT-IP tunnels that middleware has marked. An explicit upgrade handler still takes precedence.

The default datagram relay preserves reliable DATAGRAM Capsules and can forward native QUIC DATAGRAM frames
when both hops negotiate support. See [MASQUE](./masque.md) for carrier details.

## Description

<div class="book-article-image-center">

```dot process
digraph {
    pad=0.2;
    "client" -> "proxy (rama)" [dir=both]
    "proxy (rama)" -> "server A" [dir=both]
    "proxy (rama)" -> "upstream proxy" [dir=both]
    "upstream proxy" -> "server B" [dir=both]
}
```

</div>

An MITM proxy is typically set up as [an HTTP Proxy](./http.md), but it can alternatively be configured as [a SOCKS5 proxy](./socks5.md).

## Transparent Proxies

MITM proxies that only wish to inspect traffic without destructive modification can attempt to mirror the incoming client across various network layers (TCP, TLS, and HTTP). This approach is a form of User-Agent emulation, but it operates based on the original User-Agent rather than emulating a popular one with significant market share.

These proxies are often referred to as transparent proxies, and you may notice network inspection software offering options labeled as "transparent mode" or "hidden." If such software can still inspect your HTTPS traffic, it's likely operating as a "transparent proxy."

## Reusable inspection and programmatic control

`rama-inspect` provides protocol-independent lifecycle, typed interception waits,
streamed record storage, and subscriptions for custom interfaces. HTTP, TLS,
profile, WebSocket, and encryption adapters live in their owning crates. Combine
`inspect` with the protocol and crypto features you use. See the
[`rama-inspect` guide](https://github.com/plabayo/rama/tree/main/rama-inspect).

The CLI inspector also exposes a machine API on the same authenticated web server.
Start `rama serve proxy --mitm --inspect-json` for JSON readiness information, or
use the token in the normal startup link. Send `Authorization: Bearer <token>` to
`GET /api` for operation discovery and `/api/help` for the observe -> select hosts ->
intercept -> export workflow. No browser session or MCP server is required. A human
can continue using the GUI while an agent queries traffic or operates the controls.

## ECH on TLS relay egress

The Boring TLS relay can offer real ECH to the upstream server while mirroring
an ingress ClientHello. It needs a configuration bound to the target endpoint.
Supply one directly or use DNS discovery after reading the ClientHello and
before starting the relay. Discovery needs the `rama-tls/dns` feature, a
resolver, and a backend that supports ECH. See the [endpoint configuration],
[discovery layer], and [TLS relay].

Discovery uses the visible SNI for an IP-dialed destination and binds the result
to the existing [`ConnectorTarget`]. It does not change that destination or
resolve its addresses again. Install discovery only where the dialed address
serves that SNI name; a stale or unrelated address can reject ECH and fail the
relay flow.
Mirroring preserves the source's ECH intent; explicit caller policy overrides it. Without target configuration, an ECH-offering source uses
GREASE. This does not decrypt or forward an ingress client's real ECH payload:
when the source used real ECH, the visible SNI is its public name, not the hidden
origin.

[`EchRequirement::Required`] requires verified upstream authentication and real ECH
acceptance. Configure upstream verification explicitly: the relay's usual
verification-disabled setting does not satisfy that policy. A relay already owns
one connected egress stream; ECH rejection fails that flow without redial or a
clear-SNI retry. Ordinary reconnecting TLS connectors retain their authenticated,
one-retry recovery path.

[`QuicMitmRelay`]: https://ramaproxy.org/docs/rama/quic/proxy/struct.QuicMitmRelay.html
[`HttpMitmRelay`]: https://ramaproxy.org/docs/rama/http/proxy/mitm/struct.HttpMitmRelay.html
[`Http3MitmRelay`]: https://ramaproxy.org/docs/rama/http/proxy/h3/struct.Http3MitmRelay.html
[`HeaderValueWhitespacePolicy::PRESERVE`]: https://ramaproxy.org/docs/rama/http/proto/struct.HeaderValueWhitespacePolicy.html#associatedconstant.PRESERVE
[`HttpUpgradeMitmRelayLayer`]: https://ramaproxy.org/docs/rama/http/layer/upgrade/mitm/struct.HttpUpgradeMitmRelayLayer.html
[`BridgeIo<Upgraded, Upgraded>`]: https://ramaproxy.org/docs/rama/io/type.BridgeIo.html
[`ConnectUdpRelayRequestMatcher`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpRelayRequestMatcher.html
[`ConnectUdpMitmRelay::new`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpMitmRelay.html#method.new
[`ConnectUdpMitmRelay::routed`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpMitmRelay.html#method.routed
[`with_extensions_transfer`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpMitmRelay.html#method.with_extensions_transfer
[`over_connected_datagrams`]: https://ramaproxy.org/docs/rama/quic/proxy/struct.PeekQuicClientHelloService.html#method.over_connected_datagrams
[`ConnectUdpServiceEnd::KeepSideband`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/enum.ConnectUdpServiceEnd.html#variant.KeepSideband
[`InferConnectUdpTarget`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/struct.InferConnectUdpTarget.html
[`ConnectUdpTargetHint`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/struct.ConnectUdpTargetHint.html
[`ConnectUdpTargetParser`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/trait.ConnectUdpTargetParser.html
[`ConnectUdpRelayBuffers`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpRelayBuffers.html
[`with_target_extraction`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpRelayRequestMatcher.html#method.with_target_extraction
[`ConnectUdpTarget`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/struct.ConnectUdpTarget.html
[`tunnel.target()`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpTunnel.html#method.target
[`ConnectUdpTunnel`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpTunnel.html
[`into_datagrams()`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpTunnel.html#method.into_datagrams
[`forward()`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpTunnel.html#method.forward
[`PeekQuicClientHelloService`]: https://ramaproxy.org/docs/rama/quic/proxy/struct.PeekQuicClientHelloService.html
[`HttpUpgradeMitmRelayExtensions`]: https://ramaproxy.org/docs/rama/http/layer/upgrade/mitm/struct.HttpUpgradeMitmRelayExtensions.html
[`OnUpgrade`]: https://ramaproxy.org/docs/rama/http/io/upgrade/struct.OnUpgrade.html
[`HttpDatagrams`]: https://ramaproxy.org/docs/rama/http/proto/ext/struct.HttpDatagrams.html
[`ConnectUdpMitmLayer`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/struct.ConnectUdpMitmLayer.html
[`ConnectorTarget`]: https://ramaproxy.org/docs/rama/net/client/enum.ConnectorTarget.html

[endpoint configuration]: https://ramaproxy.org/docs/rama/net/tls/struct.TargetEchConfig.html
[discovery layer]: https://ramaproxy.org/docs/rama/tls/client/ech_discovery/struct.TargetEchConfigLayer.html
[TLS relay]: https://ramaproxy.org/docs/rama/tls/boring/proxy/struct.TlsMitmRelayService.html
[`EchRequirement::Required`]: https://ramaproxy.org/docs/rama/tls/client/enum.EchRequirement.html#variant.Required

[`BoundAuthority::https_host`]: https://ramaproxy.org/docs/rama/http/layer/validate_request/struct.BoundAuthority.html#method.https_host

[`BoundAuthority::with_proxy_connect`]: https://ramaproxy.org/docs/rama/http/layer/validate_request/struct.BoundAuthority.html#method.with_proxy_connect

[`AdmittedRequestAuthority`]: https://ramaproxy.org/docs/rama/http/layer/validate_request/struct.AdmittedRequestAuthority.html
