# Transport Protocols

Transport protocols form the foundation of communication in networked applications.
In Rama, they are services and layers like any other component,
with the same flexibility and modularity as higher-level protocols.
This chapter explores how Rama supports and enhances [TCP][rama-tcp],
[UDP][rama-udp], [QUIC][rama-quic], and [Unix sockets][rama-unix], for building
reliable and fast network applications.

Rama's layered architecture starts at the transport layer and goes *all the way up*.
This is a distinguishing trait: in most frameworks, transport is considered a
low-level concern that you configure once and forget. But in Rama, transport
protocols are first-class citizens. They participate in the same service
stack as application protocols, middleware, observability tools, and business logic.

## Streams and Datagrams

Before diving into specific protocols, it's important to understand the two primary
transport abstractions: streams and datagrams.

- **Streams** (like those provided by [TCP][rama-tcp] and [Unix][rama-unix] stream sockets) represent ordered, reliable, connection-oriented communication. They guarantee delivery and preserve the order of bytes.
- **Datagrams** (like those used in [UDP][rama-udp] and [Unix][rama-unix] datagram sockets) represent unordered, unreliable, connectionless communication. Each message stands alone.

Each abstraction has different strengths and trade-offs. Streams are great for
general-purpose applications like HTTP, SSH, and database access.
Datagrams are perfect for high-performance, latency-sensitive applications like DNS,
real-time telemetry, or custom RPC protocols.

> Note that H3 is built upon UDP by
> layering QUIC in between for the same ordered and reliable
> connection-oriented communication traditionally offered by TCP.

[QUIC][rama-quic] is in between the two. It runs over UDP and multiplexes many independent
streams on one connection, each of them ordered and reliable on its own. Ordering is
per-stream, not connection-wide: a stream that loses a packet does not hold up the others,
which is what distinguishes it from sending several exchanges over one TCP connection. It
also supports unreliable [DATAGRAM][rfc-9221] frames, which are neither ordered nor
retransmitted and are bounded by what one packet can hold.

Rama's QUIC is the transport itself. HTTP/3 is not part of it.

It speaks QUIC v1 ([RFC 9000][rfc-9000]) and v2 ([RFC 9369][rfc-9369]) and negotiates
between them per [RFC 9368][rfc-9368], with downgrade protection. A connection starts in v1
and accepts both by default;
[`rama::quic::proto::version::ClientVersionPolicy`] and
[`ServerVersionPolicy`] change what is offered and accepted. A BoringSSL
client can switch version mid-handshake, a Rustls one cannot. Address tokens
and TLS tickets are scoped to the version that issued them.

## Remote vs Local

Another dimension in transport protocol design is **remote** vs **local** communication:

- **Remote transports** like TCP, UDP and QUIC operate over the network stack and are ideal for client-server or peer-to-peer communication across machines.
- **Local transports** like Unix domain sockets (UDS) operate within a single host, using the filesystem as an addressing mechanism.

Unix sockets are especially useful for high-performance, secure inter-process communication (IPC).
They avoid the overhead of TCP while retaining the benefits of stream or datagram semantics.
In Rama, using Unix (Domain) Sockets (UDS) is as simple as switching out
the transport service—your layers, middleware, and application logic don't need to change.

## Use Cases and Trade-offs

| Protocol | Abstraction | Communication | Reliable | Ordered | Typical Uses |
|---------|-------------|---------------|----------|---------|--------------|
| [TCP][rama-tcp]     | Stream      | Remote        | ✅        | ✅       | HTTP, SSH, DBs |
| [UDP][rama-udp]     | Datagram    | Remote        | ❌        | ❌       | DNS, VoIP, custom RPC |
| [QUIC][rama-quic]    | Stream/Datagram | Remote    | ✅/❌     | per stream/❌ | Multiplexed RPC, tunneling, real-time media |
| [Unix][rama-unix]    | Stream/Datagram | Local     | ✅/❌     | ✅/❌     | IPC, reverse proxies, system daemons |

Each protocol has its place in the network programming toolbox. In Rama, your choice of protocol doesn't lock you into a specific architecture. Because the transport is just another service, you can build once and deploy across protocols with minimal changes.

Note that typical uses do not mean that these are the only uses or that a use mentioned for 1 protocol
cannot be served by another one. As usually it's a set of trade offs.

This transport-first model is also part of why Rama's [gRPC support](./http/grpc.md) fits naturally in the framework: gRPC often runs over HTTP/2, but the transport and lower networking concerns remain fully programmable.

## Integration in Rama

- For both TCP and Unix (stream) sockets there are listeners that are the servers in this kind of relationship:
  - TCP: <https://ramaproxy.org/docs/rama/tcp/server/struct.TcpListener.html>
  - Unix: <https://ramaproxy.org/docs/rama/unix/server/struct.UnixListener.html>
- For connectionless communication using datagrams there is no client or server,
  and for those there are only the sockets to work with, regardless of which party:
  - UDP: <https://ramaproxy.org/docs/rama/udp/struct.UdpSocket.html>
  - Unix: <https://ramaproxy.org/docs/rama/unix/struct.UnixDatagram.html>
- QUIC has one endpoint type for both roles, since a single endpoint may act as client and
  server for different connections:
  - <https://ramaproxy.org/docs/rama/quic/struct.Endpoint.html>
  - built in an application's own scope with
    <https://ramaproxy.org/docs/rama/quic/struct.EndpointBuilder.html>, so the endpoint
    shuts down with that scope, see [Graceful scopes](./intro/graceful.md)

QUIC needs the `quic` feature and a TLS provider. Built-in providers use either `boring`,
or `rustls` together with `ring` or `aws-lc`. Inject [`BoringTlsProvider`] or
[`RustlsTlsProvider`] through the QUIC configuration factory; automatic
selection uses BoringSSL for both clients and servers when both are available.
Choose Rustls explicitly for Rustls-specific settings. Custom implementations use the same
[`QuicClientConfigProvider`] and [`QuicServerConfigProvider`] interfaces,
without enabling a built-in TLS provider. The lower-level TLS session
interfaces remain available too.
QUIC is built on [rama-udp][rama-udp], so its socket options and packet features apply.
Boring builds do not require Rustls, ring, or AWS-LC.

You can also bring your own TLS. The traits in [`rama::quic::tls::provider`]
describe what QUIC needs from a TLS 1.3 implementation and its packet
protection; implement them for the library of your choice and pass the result
to [`ClientConfig::new`] and [`ServerConfig::new`],
with only the `quic` feature enabled. The
[GnuTLS interop project](https://github.com/plabayo/rama/tree/main/rama-quic/e2e/gnutls-interop)
is a complete example: it drives QUIC with GnuTLS, in both roles, against aioquic.

For the connection-oriented streams there are also connectors to make it easy to establish connections in bigger stacks
(e.g. http within tls on top of tcp):

- TCP: <https://ramaproxy.org/docs/rama/tcp/client/service/struct.TcpConnector.html>
- Unix: <https://ramaproxy.org/docs/rama/unix/client/struct.UnixConnector.html>

Rama can also enumerate the host's own network interfaces and the addresses assigned to them,
e.g. to discover which devices exist prior to binding, or for diagnostics (`rama probe iface`):

- interfaces: <https://ramaproxy.org/docs/rama/net/socket/fn.interfaces.html>
- local addresses: <https://ramaproxy.org/docs/rama/net/socket/fn.local_addresses.html>

## When you need IP packets

For most proxies and relays, a socket gives you enough information about the
connection or datagram. A [raw socket](https://ramaproxy.org/docs/rama/net/ip/io/raw/index.html)
can observe packets across ports. The host can still respond to that traffic.

Rama's userspace transports let you control how packets are sent and received.
They need a path where the host stack won't respond to the same flows. The
[TCP](https://github.com/plabayo/rama/blob/main/rama-tcp/examples/userspace_tcp.rs)
and [UDP](https://github.com/plabayo/rama/blob/main/rama-udp/examples/userspace_udp.rs)
examples use an in-memory link so you can try both without special privileges.

## Passive fingerprints

Rama can describe how a peer opens a TCP connection or sends a UDP datagram
on a particular path. A proxy may be the peer you observe. A matching
fingerprint alone cannot identify the original client or its operating system.

The [offline example](https://github.com/plabayo/rama/blob/main/rama-tcp/examples/transport_fingerprint.rs)
shows how two packets can share a fingerprint and still differ. See the
[TCP](https://ramaproxy.org/docs/rama/tcp/fingerprint/index.html) and
[UDP](https://ramaproxy.org/docs/rama/udp/fingerprint/index.html) API docs for computing
fingerprints and the [format reference](https://github.com/plabayo/rama/blob/main/rama-net/specifications/fingerprint/transport.md)
for comparing them.

TCP `Policy::for_ip` and UDP `UdpProfile` configure packet layouts and
behaviour before binding or dialing. A smaller path MTU can limit the MSS
in the opening SYN. When pairing transport and browser profiles, use
observations from the same client connection. Record the OS, build, path
and provenance in the capture manifest.

A saved SYN only describes the opening. For a controlled TCP exchange,
`TransportCapture::tcp_trace` also measures the ACK, data, retransmission
and FIN layouts, receive windows and timer intervals. The probe uses
complete packets with verified checksums. It models one unread byte,
a delayed ACK and one timeout after a retried handshake. It rejects
incompatible measurements. Repeat the probe before treating a variant
as representative. See
`rama_tcp::userspace::capture::Trace::capture` for the packet sequence.
The stack generates live sequence numbers, timestamps and loss recovery.

Use `WithTransport` with `TcpConnector` for TLS or with `UdpConnector`
inside QUIC's `QuicEndpointConnector` for HTTP/3. Inspect `Applied` on
the connection for differences. QUIC controls datagram sizes and ECN
validation. Its UDP binding retains subsequent path adjustments in
`udp_feedback`.

## Examples

These examples show how to set up Rama's transport services
and connect them to the rest of the stack.

- TCP:
  - [/examples/src/tcp_graceful_handoff.rs](https://github.com/plabayo/rama/blob/main/examples/src/tcp_graceful_handoff.rs)
    shows how a Unix server keeps accepting after a failed replacement and drains
    existing connections once the next worker is ready.
  - [/examples/src/tcp_listener_fd_passing.rs](https://github.com/plabayo/rama/blob/main/examples/src/tcp_listener_fd_passing.rs)
    passes a bound listener to a worker over a Unix socket using `SCM_RIGHTS`.
  - [/examples/src/tcp_listener_hello.rs](https://github.com/plabayo/rama/blob/main/examples/src/tcp_listener_hello.rs):
    minimal tcp listener example
- QUIC:
  - [/examples/src/quic_client_server.rs](https://github.com/plabayo/rama/blob/main/examples/src/quic_client_server.rs):
    an authenticated client and server on one shared graceful runtime, exchanging a
    bidirectional request and a unidirectional upload. Run it with
    `--features=quic,rustls,ring`
  - [/examples/src/quic_terminating_relay.rs](https://github.com/plabayo/rama/blob/main/examples/src/quic_terminating_relay.rs):
    a terminating relay: it presents its own identity to the client and authenticates the
    origin itself, over two independent handshakes, and relays client-initiated bidirectional
    streams between them.
    It relays neither unidirectional nor server-initiated streams. It needs an origin to
    relay to and that origin's certificate
  - [/examples/src/quic_h3_mitm_proxy.rs](https://github.com/plabayo/rama/blob/main/examples/src/quic_h3_mitm_proxy.rs):
    conditional interception: each client association is admitted, bridged to its upstream
    and its ClientHello peeked before anything answers it. Chosen server names are terminated
    and relayed as HTTP/3; every other association is forwarded datagram by datagram. Run it
    with `--features=http-full,boring`
  - [/rama-quic/e2e/gnutls-interop](https://github.com/plabayo/rama/tree/main/rama-quic/e2e/gnutls-interop):
    QUIC with your own TLS provider, here GnuTLS, through `rama::quic::tls::provider`
- UDP:
  - [/examples/src/udp_codec.rs](https://github.com/plabayo/rama/blob/main/examples/src/udp_codec.rs):
    an example which uses [`BytesCodec`] to create a UDP client and server
    which speak a custom protocol
  - [/examples/src/udp_over_tcp.rs](https://github.com/plabayo/rama/blob/main/examples/src/udp_over_tcp.rs):
    tunnels UDP datagrams over a single TCP connection (with `u16` length-prefix framing on the TCP side),
    useful for reaching a UDP service from a TCP-only network. Inspired by Jon Gjengset's
    [`udp-over-tcp`](https://github.com/jonhoo/udp-over-tcp); demonstrates
    [`ConnectedUdpFramed`]
    + [`StreamForwardService`]
- Unix:
  - [/examples/src/unix_socket.rs](https://github.com/plabayo/rama/blob/main/examples/src/unix_socket.rs):
    a minimal example of a unix socket listener
  - [/examples/src/unix_socket_http.rs](https://github.com/plabayo/rama/blob/main/examples/src/unix_socket_http.rs):
    an example demonstrating how easy rama makes it to get a stack similar to tcp-http but with unix as the transport
  - [/examples/src/unix_datagram_codec.rs](https://github.com/plabayo/rama/blob/main/examples/src/unix_datagram_codec.rs):
    similar to the `udp_codec` example but using Unix datagram sockets

[rama-tcp]: https://ramaproxy.org/docs/rama/tcp/index.html
[rama-udp]: https://ramaproxy.org/docs/rama/udp/index.html
[rama-quic]: https://ramaproxy.org/docs/rama/quic/index.html
[rama-unix]: https://ramaproxy.org/docs/rama/unix/index.html
[rfc-9221]: https://datatracker.ietf.org/doc/html/rfc9221
[rfc-9000]: https://datatracker.ietf.org/doc/html/rfc9000
[rfc-9368]: https://datatracker.ietf.org/doc/html/rfc9368
[rfc-9369]: https://datatracker.ietf.org/doc/html/rfc9369

[`rama::quic::proto::version::ClientVersionPolicy`]: https://ramaproxy.org/docs/rama/quic/proto/version/struct.ClientVersionPolicy.html
[`ServerVersionPolicy`]: https://ramaproxy.org/docs/rama/quic/proto/version/struct.ServerVersionPolicy.html
[`BoringTlsProvider`]: https://ramaproxy.org/docs/rama/quic/tls/struct.BoringTlsProvider.html
[`RustlsTlsProvider`]: https://ramaproxy.org/docs/rama/quic/tls/struct.RustlsTlsProvider.html
[`QuicClientConfigProvider`]: https://ramaproxy.org/docs/rama/quic/tls/trait.QuicClientConfigProvider.html
[`QuicServerConfigProvider`]: https://ramaproxy.org/docs/rama/quic/tls/trait.QuicServerConfigProvider.html
[`rama::quic::tls::provider`]: https://ramaproxy.org/docs/rama/quic/tls/provider/index.html
[`BytesCodec`]: https://ramaproxy.org/docs/rama/stream/codec/struct.BytesCodec.html
[`ConnectedUdpFramed`]: https://ramaproxy.org/docs/rama/udp/struct.ConnectedUdpFramed.html
[`StreamForwardService`]: https://ramaproxy.org/docs/rama/stream/struct.StreamForwardService.html
[`ClientConfig::new`]: https://ramaproxy.org/docs/rama/quic/struct.ClientConfig.html#method.new
[`ServerConfig::new`]: https://ramaproxy.org/docs/rama/quic/struct.ServerConfig.html#method.new
