# 🎭 MASQUE proxies

MASQUE brings UDP and IP tunnelling to HTTP proxies. It is useful when traffic
cannot travel through an ordinary TCP `CONNECT` tunnel: HTTP/3 is one example,
because its QUIC connections use UDP.

Rama supports two MASQUE protocols:

- **CONNECT-UDP** tunnels UDP payloads to a particular host and port. Use it to
  reach an HTTP/3 server or another UDP service through a proxy.
- **CONNECT-IP** tunnels complete IPv4 or IPv6 packets. It is a building block
  for VPNs, access to private networks and tunnels between sites.

<div class="book-article-image-center">

```dot process
digraph {
    pad=0.2;
    "client" -> "MASQUE proxy (rama)" [dir=both, label=" HTTP tunnel "]
    "MASQUE proxy (rama)" -> "destination network or service" [dir=both]
}
```

</div>

The client asks the proxy to open a tunnel. The proxy authenticates and authorizes
that request, then forwards the permitted traffic. The tunnel is carried over an
encrypted HTTP connection; the application traffic inside can have its own
end-to-end encryption too.

## Quick start

Run a CONNECT-UDP proxy on loopback and send an HTTP/3 request through it:

```sh
rama serve proxy --bind 127.0.0.1:8443 --protocol masque
rama send -v --http3 -x h3+udp://127.0.0.1:8443 --proxy-insecure https://cloudflare-quic.com/
```

The proxy generates a certificate for this local example, hence
`--proxy-insecure`. For a deployed proxy, use a trusted certificate or configure
its CA with `--proxy-cacert FILE`.

A proxy address only carries UDP when it says where its tunnels are: `+udp` is the
RFC 9298 default template, and a path is a template of your own, such as
`h3://127.0.0.1:8443/masque?h={target_host}&p={target_port}`. A plain `h3://` proxy is
asked for `CONNECT` and refused for HTTP/3.

A proxy address can include credentials, a custom URI template and the HTTP version
to speak: `h3://` is HTTP/3 over QUIC, `h2://` and `h1://` are HTTP/2 and HTTP/1.1 over
TLS on TCP, and `https://` uses HTTP/3 when the proxy advertises it (HTTPS record or
Alt-Svc) and otherwise negotiates its version with ALPN over TCP. The full scheme reference is
in [HTTP clients](../http/http_clients.md#proxies). See `rama send --help` and `rama serve proxy --help` for configuration options. The
[`masque_connect_udp_proxy` example][example] shows a client and server in Rust, and the
[`masque_proxy_chain` example][chain-example] runs a two-hop chain where each hop is a
tunnel inside the one before it.
The CLI currently exposes CONNECT-UDP; CONNECT-IP is available as a library API.

## CONNECT-UDP

A CONNECT-UDP tunnel has one destination: a host and UDP port. The proxy resolves
that destination and checks its access policy before accepting traffic. Rama's
default destination policy rejects private, loopback and link-local addresses;
applications can explicitly allow the networks they intend to expose.

For an HTTP client, an HTTP proxy with a CONNECT-UDP template carries UDP targets with
CONNECT-UDP and TCP ones with ordinary `CONNECT`, both over the connection its scheme
asks for: HTTP/3 over QUIC for `h3://`, and TLS over TCP for `h2://`, `h1://` and
`https://`, the last with its version negotiated.
Proxies can also be chained through a MASQUE upstream.

Start with [`rama::proxy::masque::connect_udp`][connect-udp]:
[`HttpConnectUdpProxyConnector`] opens a tunnel as a UDP socket, and
[`ConnectUdpService`]
serves tunnels with configurable destination policy and forwarding. For web
requests, [`DefaultHttpWebClient::default_with_scope`] already speaks every proxy
method rama has, CONNECT-UDP among them.

## CONNECT-IP

CONNECT-IP works one level below UDP: each payload is a whole IP packet. That
allows a tunnel to carry TCP, UDP, ICMP and other IP protocols. Peers can also
exchange address assignments and advertise which destinations they can reach.
Those advertisements describe connectivity; local policy still decides what
traffic is allowed.

[`rama::proxy::masque::connect_ip`][connect-ip] provides
[`ConnectIpRequestBuilder`] and
[`ConnectIpConnector`] for clients, and [`ConnectIpService`] for servers. Your
application supplies admission policy and a handler that sends and receives
packets through a [`ConnectIpSession`].
Your application owns the packet engine and chooses where packets go.

Connecting ordinary applications to such a tunnel also needs an OS packet
interface, such as Linux TUN, plus routing configuration. Rama's CONNECT-IP
module does not create interfaces, change host routes or configure DNS. These
platform integrations are separate from the tunnel protocol.

The reusable [`rama::net::ip`][ip] module handles IP packet parsing, construction,
checksums and ICMP helpers. It can also be used independently of MASQUE.

## How traffic travels

Both protocols can use HTTP/1.1, HTTP/2 or HTTP/3. When using Rama as a library,
enable `masque` for the tunnel APIs and `http-backend` for the HTTP engines;
HTTP/3 also requires `quic` (`http-full` includes all three). The HTTP layer
handles the handshake and chooses the available delivery mechanism:

| Delivery | What it means |
|---|---|
| Native HTTP/3 datagrams | Packets may be lost or reordered, without waiting for retransmission of earlier packets. |
| Capsules on the HTTP stream | Packets travel as framed messages over a reliable stream. Loss can delay later packets while the stream recovers. |

HTTP/1.1 and HTTP/2 use capsules. HTTP/3 can use native datagrams when negotiated,
with capsules providing compatibility otherwise. Native datagrams are a natural
fit for UDP and for tunnelling QUIC; capsules let a tunnel work through paths
that only support reliable HTTP streams.

Packet sizes matter too: encapsulation needs room around the original packet.
Rama exposes tunnel limits, and CONNECT-IP requires a verified minimum link MTU
before enabling IPv6. A packet that exceeds a native datagram limit is not
silently switched to reliable delivery. See the session API docs for MTU,
forwarding and timeout configuration.

## Composing a proxy

MASQUE uses Rama's usual services and layers. Authentication identifies the
caller; admission and destination policy decide what they may reach. Tunnel and
traffic budgets bound resource use. A custom packet handler or relay can inspect
or transform permitted traffic.

The main entry points are:

| Purpose | Module |
|---|---|
| UDP clients, servers and target policy | [`rama::proxy::masque::connect_udp`][connect-udp] |
| IP clients, servers and packet policy | [`rama::proxy::masque::connect_ip`][connect-ip] |
| Shared HTTP datagram sessions and capsule framing | [`rama::http::datagram`][datagram] |
| IP packet primitives | [`rama::net::ip`][ip] |

For interception of a client's CONNECT-UDP proxy connection, see the
[`connect_udp::mitm` adapters][mitm] and the [MITM chapter](./mitm.md).
They allow the relay to preserve the client's tunnel or apply a custom service.
Selecting traffic for interception and authorizing that traffic are separate
application decisions.

Tunnel statistics and optional OpenTelemetry integration are described in the
API docs. For a quick look at CONNECT-UDP activity, enable
`RUST_LOG=rama_masque=debug`. When a proxy refuses a tunnel, its `Proxy-Status`
response header can help explain why.

For protocol details, see [CONNECT-UDP (RFC 9298)][rfc-udp],
[CONNECT-IP (RFC 9484)][rfc-ip] and [HTTP Datagrams and Capsules (RFC 9297)][rfc-datagram].

[example]: https://github.com/plabayo/rama/blob/main/examples/src/masque_connect_udp_proxy.rs
[chain-example]: https://github.com/plabayo/rama/blob/main/examples/src/masque_proxy_chain.rs
[connect-udp]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/index.html
[connect-ip]: https://ramaproxy.org/docs/rama/proxy/masque/connect_ip/index.html
[datagram]: https://ramaproxy.org/docs/rama/http/datagram/index.html
[ip]: https://ramaproxy.org/docs/rama/net/ip/index.html
[mitm]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/mitm/index.html
[rfc-udp]: https://www.rfc-editor.org/rfc/rfc9298.html
[rfc-ip]: https://www.rfc-editor.org/rfc/rfc9484.html
[rfc-datagram]: https://www.rfc-editor.org/rfc/rfc9297.html

[`HttpConnectUdpProxyConnector`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/struct.HttpConnectUdpProxyConnector.html
[`ConnectUdpService`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_udp/struct.ConnectUdpService.html
[`ConnectIpRequestBuilder`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_ip/struct.ConnectIpRequestBuilder.html
[`ConnectIpConnector`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_ip/struct.ConnectIpConnector.html
[`ConnectIpService`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_ip/struct.ConnectIpService.html
[`ConnectIpSession`]: https://ramaproxy.org/docs/rama/proxy/masque/connect_ip/struct.ConnectIpSession.html
[`DefaultHttpWebClient::default_with_scope`]: https://ramaproxy.org/docs/rama/http/client/type.DefaultHttpWebClient.html#method.default_with_scope
