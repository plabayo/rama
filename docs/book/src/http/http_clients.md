# Http Clients

In [The "Services all the way down" chapter](../intro/services_all_the_way_down.md) you can read and learn that a big pillar of Rama's architecture is build on top of the [`Service`][rama-service] concept. A [`Service`][rama-service] takes a `Request`, and uses it to serve either a `Response` or `Error`. Such a [`Service`][rama-service] can produce the response "directly" (also called Leaf services) or instead pass the request to an inner [`Service`][rama-service] which it wraps around (so called Middlewares).

[rama-service]: https://ramaproxy.org/docs/rama/service/trait.Service.html

It's a powerful concept, originally introduced to Rust by [the Tower ecosystem](https://github.com/tower-rs/tower) and allows you build complex stacks specialised to your needs in a modular and easy manner. Even cooler is that this works for both clients and servers alike.

Rama provides an [`EasyHttpWebClient`](https://ramaproxy.org/docs/rama/http/client/struct.EasyHttpWebClient.html) which sends your _Http_ `Request` over the network and returns the `Response` if it receives and read one or an `Error` otherwise. Combined with [the many Layers (middleware)](https://ramaproxy.org/docs/rama/http/layer/index.html) that `Rama` provides and perhaps also some developed by you it is possible to create a powerful _Http_ client suited to your needs.

As a cherry on the cake you can import the [`HttpClientExt`](https://ramaproxy.org/docs/rama/http/service/client/trait.HttpClientExt.html) trait in your Rust module to be able to use your _Http_ Client [`Service`][rama-service] stack using a high level API to build and send requests with ease.

> [!NOTE]
> The same client-side composition model is also used by
> Rama's gRPC support. See the dedicated [gRPC chapter](./grpc.md)
> for how a regular Rama HTTP client can act as the transport
> substrate for typed gRPC clients.

## Http Client Example

See for a full and tested "high level" example of _a_ http client at <https://github.com/plabayo/rama/blob/main/examples/src/http_high_level_client.rs>.

For opt-in resumed requests and gateway policy, see [Early data and HTTP 425](./early_data.md).

More client examples:

- [/examples/src/http3_client_server.rs](https://github.com/plabayo/rama/blob/main/examples/src/http3_client_server.rs):
  an authenticated HTTP/3 client and server using common request, response and body types,
  with pooled requests, streaming uploads, trailers and graceful shutdown;
- [/examples/src/http_datagram_echo.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_datagram_echo.rs):
  HTTP Datagrams (RFC 9297) over HTTP/3 Extended CONNECT with a custom upgrade token,
  native QUIC datagrams when negotiated and DATAGRAM capsules otherwise;
- [/examples/src/http_blocking_https_client.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_blocking_https_client.rs):
  a blocking HTTPS client that creates and owns its runtime thread;
- [/examples/src/http_pooled_client.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_pooled_client.rs):
  an example demonstrating how to create a pooled HTTP client that can be used to make concurrent requests to the same host;
- [/examples/src/http_proxy_db_exclude_broken.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_proxy_db_exclude_broken.rs):
  a client that selects its proxy from an in-memory proxy database and stops selecting a proxy once a connection through it fails;

## Alternative services and custom connectors

The easy client enables Alt-Svc discovery by default. With a QUIC TLS provider,
this can open UDP connections for HTTP/3. Use `without_alt_svc()` to disable
advertised-endpoint selection; explicit HTTP/3 requests remain supported.
Clear shared discovery with [`AltSvcCache::clear_all()`], and report network changes
with `network_changed()`. Apply destination restrictions in your connector so
they cover origins, advertisements and DNS results alike.

Alternative services change where and how Rama connects, while preserving the
request's origin and certificate identity. The easy client selects a service
before choosing a proxy route and consulting the connection pool.

HTTPS discovery is a reusable layer that supplies [`HttpServiceCandidates`] to
the existing selector. Each candidate can carry its own endpoint, ECH configuration
and address knowledge in optional extensions. Custom preknowledge producers use
the same contract; easy client is one consumer of these components.

<div class="book-article-image-center">

```dot process
digraph {
    pad=0.2;
    nodesep=0.45;
    ranksep=0.5;
    node [shape=box];
    discovery [label="HTTPS DNS + Alt-Svc"];
    candidate [label="Select candidate + its extensions"];
    route [label="Select proxy route"];
    pool [label="Pool lookup", shape=diamond];
    connect [label="Resolve selected endpoint + connect + TLS"];
    use [label="Use connection"];
    discovery -> candidate;
    candidate -> route;
    route -> pool;
    pool -> use [label="hit"];
    pool -> connect [label="miss"];
    connect -> use [label="success"];
    connect -> candidate [label="failure, if fallback allowed", constraint=false];
}
```

</div>

Discovery runs before pool lookup because the selected service determines which
connection can be reused. A/AAAA resolution is lazy: unused candidates and pool
hits cause no address lookup. Each candidate retains its own address hints; DNS
caching and optional answer limits stay in the configured resolver. Address queries
start after service discovery; cached answers and hints can avoid that extra wait. With the
`quic` feature, the easy client's default DNS path enables HTTPS discovery;
`with_dns_resolver` shares a custom resolver with discovery and transport, while
`with_https_resolver` configures discovery explicitly. Custom stacks compose
[`HttpsServiceLayer`] with the existing [`HttpServiceConnector`]; there is no
separate HTTPS connector with its own ALPN registry or retry loop. This layer
does not upgrade
`http://` requests to HTTPS.

Named-proxy routes disable local HTTPS discovery by default to preserve remote-DNS
privacy. Use `with_proxy_discovery(true)` only with an appropriate resolver, or
provide endpoint-bound preknowledge. Required ECH needs that configuration even
when the destination is reached through a proxy. Applications that require DNS
errors to be fatal can set `with_fail_on_discovery_error(true)` on the discovery
layer; the default permits optional fallback. This setting does not infer DNSSEC
validation and does not reject successful empty answers.

HTTPS records select transports: a TCP candidate preserves the client's normal
H2/H1 ALPN offer, including emulated profiles. Alt-Svc advertisements and explicit
caller version requirements still constrain the exact HTTP protocol.

TLS enables opportunistic ECH by default when a capable backend has matching
endpoint configuration. Explicitly disabling ECH and emulated profile settings
override that default; an explicit caller setting takes precedence over a profile.
Real ECH needs configuration from HTTPS discovery, [`TargetEchConfigLayer`],
or custom preknowledge. Without the
`quic` feature, easy-client automatic discovery is absent;
TLS defaults alone do not perform DNS queries. Discovery facts remain separate from caller policy; final
TLS/profile settings determine ECH requirements for new handshakes. [`EchRequirement::Required`]
also restricts pooled reuse to authenticated connections that accepted real ECH.
`Optional` adds no caller requirement; DNS-derived rules still govern new handshakes.
An ECH-capable client discovering only ECH-bearing compatible services therefore
fails closed instead of falling back without ECH. Real ECH also disables QUIC
early data for that endpoint; endpoints without ECH configuration keep their
existing early-data policy.
See the [custom resolver](https://github.com/plabayo/rama/blob/main/examples/src/http_https_discovery_custom_resolver.rs)
and [ECH preknowledge](https://github.com/plabayo/rama/blob/main/examples/src/http_ech_preknowledge.rs)
examples for both integration paths.

ECH protects the inner ClientHello, not DNS queries or traffic patterns; resolver
privacy remains a separate choice. The current BoringSSL backend keeps real session
ticket identities out of the outer ClientHello but does not add a GREASE PSK there,
so observers can distinguish resumed ECH handshakes. Use [`ClientHandshake::Full`]
when that distinction is unacceptable.

`HttpServiceConnector` returns the underlying connection unchanged. Compose
[`AltSvcLayer::new(cache)`] separately with [`MapEstablishedConnection`]; the
easy client does this automatically. The layer resolves each request's origin,
learns response headers and sets
`Alt-Used` from the established endpoint. An optional H2 observer
feeds ALTSVC frames into the same cache. Advertisements are not automatically
forwarded. To send H2 advertisements, enable `set_alt_svc(true)` before the server
handshake and use [`AltSvcSender`]; ordinary connections allocate no sender
queue.

Selection tries alternatives sequentially. Pure Alt-Svc attempts have a configurable
300 ms `attempt_timeout` including DNS and TLS; DNS-selected services use the
ordinary connection budget. Increase the Alt-Svc timeout for slower networks. There
is no overall deadline unless `timeout` is set. Failed alternatives back off;
selection can fall back to the origin with the same TLS policy. Explicit version
requirements remain binding. A completed response resets backoff; reconnecting
or re-advertising does not. Request-specific TLS trust cannot change shared discovery.

Custom connectors use these contracts:

| Type | Responsibility |
| --- | --- |
| [`HttpServiceSelection`] | Request-local advertisement snapshot, index and lookup route plan; never store it on a pooled connection. |
| [`EstablishedHttpService`] | Verified connection endpoint and logical origin; selection alone proves neither. |
| `proxy_request` | Build the input that dials a proxy; its TLS follows the route, never the origin's TLS inputs. |
| [`TargetHttpVersion`] | Honor the requested version; report the established version. |
| [`ConnectorTarget`] / [`ConnectorTargetStream`] | Dial the selected endpoint using matching DNS results, preserving the origin. |
| [`TlsServerAuthentication`] / [`NegotiatedTlsParameters`] | Report verified origin identity and actual ALPN; missing proof prevents alternative use. |
| [`ConnectionReuse`] | Publish endpoint reuse rules after connecting; pools check them against each request. |
| [`AltSvcObserverExtension`] | Install before H2 handshake; authorize origins and process frames promptly. |
| [`ConnectionAttempt`] / [`ConnectionPolicyScope`] | Check peer requirements and restrict request-specific DNS/TLS policy; preserve failure scope across timeouts and pool hits. Both belong to one connection: a connection to a proxy neither answers them nor records into them. |

TLS configuration stays in its connector. Built-in connectors publish reuse rules
automatically. Custom components publish owned [`TlsPoolComponent::Identity`]
values: equal identities permit reuse. `with_shared_instance` instead retains an
existing `Arc` and compares allocation identity without boxing a snapshot.
Policy changes need a new identity. Custom secure connectors without reuse rules
receive fresh connections. Apply request-policy
middleware outside the pool so lookup and establishment see the same input.
Unclassified policy failures never suppress shared alternatives.
Connectors report unsupported protocols or routes as local capability failures;
clients need no separate protocol-support list. These refusals preserve cache health.
The CLI enables command-local discovery by default; `--http3` requires H3
directly. `--no-alt-svc` disables advertisement learning and use, independently
of HTTPS DNS discovery.
Disk persistence is not implemented.

## Proxies

A client reaches proxies over connections of its own: a [`ProxyConnector`] with its own
transport, DNS, TLS and connection pool, which share nothing with the connections to
origins. Pass one to `with_proxy_support(proxies)`, or take rama's defaults with
`with_default_proxy_support()`. A client built with `without_proxy_support()`
refuses a proxied route instead of connecting around it.

`ProxyConnector::builder(scope)` builds one stage by stage. Its last step picks the proxy
protocols it supports: `with_all_proxy_protocols()` for every one this build of rama has,
or a subset with `with_socks5()`, `with_http_connect()`, `with_http_forward()` and
`with_http_connect_udp()`. A route to a proxy whose protocol is not enabled is refused.

Which proxy a request takes is its own [`ProxyRoute`], or an ordered
[`ProxyRoutes`] plan that
is tried in order and may end in `ProxyRoute::Direct`. A proxy address names the protocol
it speaks, as a base protocol followed by options after `+` in any order:

| base | proxy |
|---|---|
| `http` | HTTP/1.1, plaintext |
| `h2c` | HTTP/2, plaintext |
| `https` | HTTP over TLS: HTTP/3 when the proxy advertises it (HTTPS record or Alt-Svc), else ALPN over TCP |
| `h1`, `h2` | HTTP/1.1 or HTTP/2 over TLS, over TCP |
| `h3` | HTTP/3, over QUIC |
| `socks5` | SOCKS5, target names resolved locally |
| `socks5h` | SOCKS5, target names resolved by the proxy |

| option | on | meaning |
|---|---|---|
| `+udp` | HTTP | also CONNECT-UDP on the default template, as HTTP/3 through a proxy needs |
| `+udp` | SOCKS5 | UDP ASSOCIATE only |
| `+tcp` | SOCKS5 | CONNECT only |
| `+tls` | SOCKS5 | TLS to the proxy |

An HTTP proxy tunnels with CONNECT and forwards plaintext HTTP requests; without `+udp`
or a path template it carries no UDP. Any other scheme is kept as a custom protocol,
which rama does not interpret.

Credentials in the address, such as `http://user:secret@proxy.example:8080`, are sent to
that proxy only: the route of a request is matched against the proxy its connection
actually reaches, and a connection to the origin never carries a `Proxy-Authorization`.

An HTTP 407 challenges the client that sent the forwarded request. When an
intermediary authenticates to an upstream proxy, it should handle that
challenge itself so downstream clients never receive the upstream challenge.
The [CLI proxy] and [CONNECT proxy example] show where to apply this policy.

### TLS to a proxy

The address decides. A protocol with a secure name of its own uses that name: `https`,
`h1`, `h2` or `h3` for an HTTP proxy. A protocol without one takes `+tls`, such as
`socks5h+tls://proxy.example:1080`. Over `+tls` with UDP ASSOCIATE, only the control
connection to the SOCKS5 proxy is TLS; the UDP relay stays plaintext.

A connection to a proxy over TLS is never shared with a plaintext one to the same address,
and a client built without TLS support refuses a secure proxy instead of dialing it in
plaintext.

An application can also require TLS for every TCP connection to a proxy,
regardless of the scheme in its address. Apply that policy to the outgoing
proxy connection after selecting its TLS settings. See the
[proxy connector builder].

## Whitespace around header values

HTTP/1 allows spaces and tabs around a header value, and recipients drop them. HTTP/2 and
HTTP/3 do not: there such a value makes the whole message malformed ([RFC 9113 §8.2.1],
[RFC 9114 §4.2]). Servers send them anyway, such as a `Content-Security-Policy` ending in
`; `, and browsers accept them without complaint. A client that follows the RFCs to the
letter fails on pages that load fine in every browser.

A [`HeaderValueWhitespacePolicy`] chooses how HTTP/2 and HTTP/3 connections handle them:

| Policy     | Received values           | Sent values | Typical use |
|------------|---------------------------|-------------|-------------|
| `DEFAULT`  | trimmed                   | trimmed     | clients and servers: as tolerant as browsers, and every HTTP version reads the same value |
| `STRICT`   | rejected, as the RFCs ask | trimmed     | conformance testing, or peers that must follow the RFCs |
| `PRESERVE` | kept                      | kept        | proxies and tools that pass traffic on byte for byte |

Trimming accepts what the web sends while keeping values as an HTTP/1 recipient would see
them. Preserving keeps the exact bytes, but leaves the application to decide: `admin` and
`admin ` are then different values, so trim them before they decide authorization,
routing, cookies or cache keys. Whatever the policy, the rest of header validation stays
strict, and the headers HTTP/2 and HTTP/3 act on themselves, such as `content-length` and
`host`, are always trimmed, so no two hops can read them differently.

Set the policy like other connection settings: on the request or the connector of a
client, or on the HTTP/2 or HTTP/3 configuration of a server. Requests only share a pooled
connection when their policies match.

```rust,ignore
let response = client
    .get("https://fosdem.org/")
    .extension(HeaderValueWhitespacePolicy::PRESERVE)
    .send()
    .await?;
```

## Server certificate pinning

Rama clients can pin the server leaf through `TlsServerCertPins`, backend
agnostic for rustls and BoringSSL. The standard pin is the SHA-256 of the
leaf's public key (`TlsServerCertPin::SpkiSha256`), exchanged in the usual
`sha256/<base64>` format and printed by `rama probe tls`. Parsing also accepts
a PEM certificate, deriving its key pin. It remains valid across
certificate renewal as long as the key pair is unchanged. Pin the exact
DER-encoded certificate (`TlsServerCertPin::ExactDer`) only when you control
the certificate file itself.

With the default [`ServerVerifyMode::Auto`], both the pin and normal certificate
verification must succeed. `ServerVerifyMode::Disable` makes the applicable
pins the only certificate check.

Pins are grouped in sets: pins within a set and applicable sets are
alternatives (e.g. the current and next key during rotation). A set without
server names applies globally; otherwise only when the effective TLS server
name matches — never inferred from certificate contents. If no set applies,
pinning imposes no check and normal verification continues.

Build a [`TlsServerCertPins`](https://ramaproxy.org/docs/rama/tls/client/struct.TlsServerCertPins.html) from one or more
[`TlsServerCertPinSet`](https://ramaproxy.org/docs/rama/tls/client/struct.TlsServerCertPinSet.html) values (`new`, then
`with_pin_set` for each extra set). Each set is made with `new` or `try_new` from
[`TlsServerCertPin`](https://ramaproxy.org/docs/rama/tls/client/enum.TlsServerCertPin.html) values, which parse from the
`sha256/<base64>` form, and is scoped to a host with `with_server_name`.

The default trust roots come from the native store, with Rama's bundled Mozilla
(CCADB) roots as an empty-store fallback. Extend those roots with a private CA,
or select the bundled roots explicitly for OS-independent behavior. On
[`TlsClientConfig`](https://ramaproxy.org/docs/rama/tls/client/struct.TlsClientConfig.html), `try_with_extra_server_trust_anchors`
adds private CA certificates to the roots, and `with_webpki_roots` selects the bundled roots.

Use `try_with_server_trust_anchors` instead for a custom-only store. These common
settings have the same semantics with rustls and BoringSSL. Normal chain,
validity, usage, and server-name checks remain enabled, and certificate pins can
be required in addition.

By default all connectors share the native roots and environment-supplied extra
roots loaded once per process. Long-running clients can share a reload policy
across connectors and opt into reloads when an operator rotates a private CA or the system
trust store changes. New handshakes pick up the
updated roots while established connections keep serving traffic. See the
[TLS trust overview](../tls.md#trust-and-verification), the
[native trust policy API](https://ramaproxy.org/docs/rama/tls/client/struct.NativeTrustPolicy.html#method.with_reload_trigger),
and the [HTTP version proxy example](https://github.com/plabayo/rama/blob/main/examples/src/http_version_proxy.rs).

To let the operating system judge each chain, including enterprise trust settings,
distrust and revocation, select its verifier. It is available on Apple platforms, Windows
and Android; elsewhere it verifies against the native roots. Additional anchors
are trusted next to what the operating system trusts. With an OS verifier, reloads
rotate only environment-supplied extra anchors for new connections. Select it with
`TlsClientConfig::with_platform_verifier`; it composes with
`try_with_extra_server_trust_anchors`.

Operators can adjust trust through the environment. `SSL_CERT_FILE` and
`SSL_CERT_DIR` replace the native roots, as OpenSSL and most TLS tools do; the
platform verifier ignores them. `SSL_CERT_EXTRA_FILE` and `SSL_CERT_EXTRA_DIR`
add roots instead, for both the native roots and the platform verifier.

A chain policy rejects certificate chains on top of any of these, and also when
verification is disabled. [`DistrustedServerKeys`](https://ramaproxy.org/docs/rama/tls/client/struct.DistrustedServerKeys.html) refuses every chain containing
one of the given public keys, at any position, so a distrusted CA is caught
under each of its certificates, cross-signed ones included. It parses from the
same `sha256/<base64>` pin format and is installed with
`TlsClientConfig::with_server_cert_chain_policy`.

Implement [`TlsServerCertChainPolicy`](https://ramaproxy.org/docs/rama/tls/client/trait.TlsServerCertChainPolicy.html) for other rules. Rama's verifiers hand it the
path they built, ending at the trust anchor; without verification, or with a
custom rustls verifier, it sees the chain as the server presented it. Without
verification a policy only judges what the server chose to present, so it
cannot stop an attacker who presents another chain.

- [/examples/src/tls_rustls_cert_pinning.rs](https://github.com/plabayo/rama/blob/main/examples/src/tls_rustls_cert_pinning.rs):
  HTTPS certificate pinning using rustls;
- [/examples/src/tls_boring_cert_pinning.rs](https://github.com/plabayo/rama/blob/main/examples/src/tls_boring_cert_pinning.rs):
  HTTPS certificate pinning using BoringSSL.

[`HttpServiceCandidates`]: https://ramaproxy.org/docs/rama/http/conn/struct.HttpServiceCandidates.html
[`HttpsServiceLayer`]: https://ramaproxy.org/docs/rama/http/layer/https_service/struct.HttpsServiceLayer.html
[`HttpServiceConnector`]: https://ramaproxy.org/docs/rama/http/layer/http_service/struct.HttpServiceConnector.html
[`TargetEchConfigLayer`]: https://ramaproxy.org/docs/rama/tls/client/ech_discovery/struct.TargetEchConfigLayer.html
[`MapEstablishedConnection`]: https://ramaproxy.org/docs/rama/net/client/struct.MapEstablishedConnection.html
[`AltSvcSender`]: https://ramaproxy.org/docs/rama/http/proto/h2/alt_svc/struct.AltSvcSender.html
[`HttpServiceSelection`]: https://ramaproxy.org/docs/rama/http/conn/struct.HttpServiceSelection.html
[`EstablishedHttpService`]: https://ramaproxy.org/docs/rama/http/conn/struct.EstablishedHttpService.html
[`ConnectorTarget`]: https://ramaproxy.org/docs/rama/net/client/enum.ConnectorTarget.html
[`ConnectorTargetStream`]: https://ramaproxy.org/docs/rama/net/client/struct.ConnectorTargetStream.html
[`TlsServerAuthentication`]: https://ramaproxy.org/docs/rama/tls/client/struct.TlsServerAuthentication.html
[`ConnectionReuse`]: https://ramaproxy.org/docs/rama/net/client/pool/struct.ConnectionReuse.html
[`AltSvcObserverExtension`]: https://ramaproxy.org/docs/rama/http/proto/h2/alt_svc/struct.AltSvcObserverExtension.html
[`ConnectionAttempt`]: https://ramaproxy.org/docs/rama/net/client/struct.ConnectionAttempt.html
[`ConnectionPolicyScope`]: https://ramaproxy.org/docs/rama/net/client/enum.ConnectionPolicyScope.html
[`ProxyRoute`]: https://ramaproxy.org/docs/rama/net/client/enum.ProxyRoute.html
[`ProxyRoutes`]: https://ramaproxy.org/docs/rama/net/client/struct.ProxyRoutes.html

[`ProxyConnector`]: https://ramaproxy.org/docs/rama/http/client/struct.ProxyConnector.html
[CLI proxy]: https://github.com/plabayo/rama/blob/main/rama-cli/src/cmd/serve/proxy/mod.rs
[CONNECT proxy example]: https://github.com/plabayo/rama/blob/main/examples/src/http_connect_proxy.rs
[proxy connector builder]: https://ramaproxy.org/docs/rama/http/client/struct.ProxyConnectorBuilder.html
[`AltSvcCache::clear_all()`]: https://ramaproxy.org/docs/rama/http/layer/alt_svc/struct.AltSvcCache.html#method.clear_all
[`AltSvcLayer::new(cache)`]: https://ramaproxy.org/docs/rama/http/layer/alt_svc/struct.AltSvcLayer.html#method.new
[`ClientHandshake::Full`]: https://ramaproxy.org/docs/rama/tls/client/enum.ClientHandshake.html#variant.Full
[`EchRequirement::Required`]: https://ramaproxy.org/docs/rama/tls/client/enum.EchRequirement.html#variant.Required
[`NegotiatedTlsParameters`]: https://ramaproxy.org/docs/rama/tls/client/struct.NegotiatedTlsParameters.html
[`ServerVerifyMode::Auto`]: https://ramaproxy.org/docs/rama/tls/client/enum.ServerVerifyMode.html#variant.Auto
[`TargetHttpVersion`]: https://ramaproxy.org/docs/rama/http/conn/struct.TargetHttpVersion.html
[`TlsPoolComponent::Identity`]: https://ramaproxy.org/docs/rama/tls/client/trait.TlsPoolComponent.html#associatedtype.Identity
[`HeaderValueWhitespacePolicy`]: https://ramaproxy.org/docs/rama/http/proto/struct.HeaderValueWhitespacePolicy.html
[RFC 9113 §8.2.1]: https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1
[RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
