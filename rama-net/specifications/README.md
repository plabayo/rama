# Specifications

## Net

A non-exhaustive collection of specifications as implemented or
relied upon by `rama-net`. The interests of this crate are broad,
so this set also includes specifications that govern parsers and
validators here even when only part of the document is materially
used.

For each entry below we point to the primary implementation
file(s) inside `rama-net/src`. Specifications used by sibling
crates (e.g. `rama-ws`, `rama-socks5`) are not vendored again
here; see the cross-references at the bottom.

### URI

* [rfc3986.txt](./uri/rfc3986.txt) — URI generic syntax.
  Implemented in [`src/address/`](../src/address) (host, authority,
  domain, IPv4/IPv6 parsers), [`src/uri/`](../src/uri) and
  the scheme grammar in [`src/proto.rs`](../src/proto.rs).

* [rfc3987.txt](./uri/rfc3987.txt) — Internationalized Resource
  Identifiers (IRIs). Hosts go through IDNA when the `idna` feature
  is enabled; paths/queries/fragments are UTF-8 + percent-encoding.

* [rfc9110.txt](./uri/rfc9110.txt) — HTTP semantics. Defines the
  `http` / `https` URI schemes, default ports, the userinfo
  prohibition in transmitted request-targets, and effective
  request URI reconstruction (section 7.2).

* [rfc9112.txt](./uri/rfc9112.txt) — HTTP/1.1 message syntax.
  section 3.2 specifies the four request-target forms (origin, absolute,
  authority, asterisk) that [`src/uri/`](../src/uri) must round-trip.

* [rfc9844.txt](./uri/rfc9844.txt) — IPv6 zone identifiers in user
  interfaces. Obsoletes RFC 6874. Currently surfaced as a typed
  rejection (`ParseError::IPv6ZoneNotSupported`); kept as reference
  for the day we extend `Host` with a zone-bearing IPv6 variant.

* [rfc5890.txt](./uri/rfc5890.txt) — IDNA 2008 framework
  (A-label / U-label terminology, label-handling rules). Consumed
  by the optional `idna` feature.

* [rfc6265.txt](./uri/rfc6265.txt) — HTTP cookies. Kept here
  because its host canonicalization rules (sections 5.1.2-5.1.4) must
  agree with the URI module's host normalization, otherwise
  cookie binding silently drifts.

### TLS

* [rfc8446.txt](./tls/rfc8446.txt) — TLS 1.3.
  Used by the ClientHello parser
  [`rama-tls/src/client/parser.rs`](../../rama-tls/src/client/parser.rs) and
  the enum definitions in [`rama-tls/src/enums.rs`](../../rama-tls/src/enums.rs).

* [rfc5246.txt](./tls/rfc5246.txt) — TLS 1.2 (record / handshake
  framing inherited by 1.3 extensions).

* [rfc6066.txt](./tls/rfc6066.txt) — TLS extensions (SNI, MFL,
  status_request, etc.). SNI handling lives in
  [`rama-tls/src/server/sni.rs`](../../rama-tls/src/server/sni.rs) and
  `parser.rs`.

* [rfc7301.txt](./tls/rfc7301.txt) — ALPN. See
  [`src/tls/alpn.rs`](../src/tls/alpn.rs)' `ApplicationProtocol`
  and protocol-name-list decoding in the
  [`rama-tls` ClientHello parser](../../rama-tls/src/client/parser.rs).

* [rfc6962.txt](./tls/rfc6962.txt) — Certificate Transparency.
  Kept as reference; only the `signed_certificate_timestamp`
  extension id is currently surfaced.

* [rfc5280.txt](./tls/rfc5280.txt) — X.509 / PKIX. Certificate
  chain types are part of the public API of
  [`rama-tls/src/server/config.rs`](../../rama-tls/src/server/config.rs) and
  [`rama-tls/src/client/config.rs`](../../rama-tls/src/client/config.rs). Validation itself lives in the
  `rama-tls-*` crates.

* [rfc5077.txt](./tls/rfc5077.txt) — TLS session resumption with
  session tickets. Kept as reference; only the `session_ticket`
  extension id is currently surfaced.

### Forwarded

* [rfc7239.txt](./forwarded/rfc7239.txt) — `Forwarded` HTTP header.
  Implemented in [`src/forwarded/`](../src/forwarded); see
  `element/parser.rs`, `node.rs`, `obfuscated.rs`.

* [rfc7230.txt](./forwarded/rfc7230.txt) — HTTP/1.1 message
  syntax. Used for the `token`, `quoted-string`, `quoted-pair`
  and `OWS` rules consumed by the `Forwarded` parser.

### IP

* [RFC 3542](./ip/rfc3542.txt) ([RFC Editor](https://www.rfc-editor.org/rfc/rfc3542.txt))
  obsoletes RFC 2292. Sections 3–4 and 6 cover raw IPv6 framing, ancillary
  reception and MTU. RFC 5095 deprecates routing header type 0.

Packet parsing and construction in [`src/ip/`](../src/ip/):

* [rfc791.txt](./ip/rfc791.txt) — IPv4 headers, options and fragmentation.
  Packet accessors preserve the raw octet. Identification is caller-owned.
* [rfc2474.txt](./ip/rfc2474.txt) — [RFC Editor](https://www.rfc-editor.org/rfc/rfc2474.txt)
  §3 defines the six-bit DSCP. [TrafficClass](../src/ip/traffic_class.rs)
  combines it with [ECN](../../rama-udp/specifications/rfc3168.txt) (§5).
  RFCs 3260 and 8436 update terminology and codepoint allocation.
  See `every_codepoint_round_trips`.
* [rfc6437.txt](./ip/rfc6437.txt) — [IPv6 Flow Label](https://www.rfc-editor.org/rfc/rfc6437.txt)
  §§2–3, obsoletes 3697 and updates 2205 and 2460. [Native transport keys](fingerprint/transport.md)
  exclude the label. The p0f signature records whether it was nonzero.
* [rfc8200.txt](./ip/rfc8200.txt) — IPv6 base/extension headers and fragments.
  See [IP fragmentation](../src/ip/fragment/) for §4.5,
  [RFC 5722](ip/rfc5722.txt) §4, [RFC 6946](ip/rfc6946.txt) §4,
  [RFC 7112](ip/rfc7112.txt) §5 and [RFC 8900](ip/rfc8900.txt) §§3–4.
  See also [RFC 3168](../../rama-udp/specifications/rfc3168.txt) §5.3 and
  [RFC 6864](../../rama-tcp/specifications/rfc6864.txt) §4.3.
  RFC 9673 changes router Hop-by-Hop processing, not these wire layouts.
* [rfc1071.txt](./ip/rfc1071.txt) — one's-complement Internet checksum.
  Edits recompute the header checksum rather than using the incremental formula
  corrected by RFC 1624.
* [rfc792.txt](./ip/rfc792.txt) and [rfc4443.txt](./ip/rfc4443.txt) — ICMPv4/v6
  forwarding errors, bounded quotations and checksums. No deprecated Source
  Quench generation or RFC 4884 extension objects.
  [IP dispatch](../src/ip/dispatch.rs) follows RFC 8200 §4 for upper-layer
  lookup and RFC 4443 §2.4 for quoted protocols. See
  `rfc792_short_quote_routes_to_tcp` and
  `rfc4443_unknown_error_follows_quoted_extensions`. Each transport must
  verify the quoted flow before applying an error.
* [rfc1812.txt](./ip/rfc1812.txt) and [rfc8201.txt](./ip/rfc8201.txt) — hop limits,
  error suppression and Packet Too Big metadata; route/PMTU state belongs to callers.


Specifications enumerated by
[`src/stream/matcher/private_ip.rs`](../src/stream/matcher/private_ip.rs):

* [rfc1122.txt](./ip/rfc1122.txt) — Internet host requirements
  (loopback, "this network").
* [rfc1918.txt](./ip/rfc1918.txt) — IPv4 private address space.
* [rfc3927.txt](./ip/rfc3927.txt) — IPv4 link-local (169.254/16).
* [rfc4193.txt](./ip/rfc4193.txt) — IPv6 unique local addresses.
* [rfc4291.txt](./ip/rfc4291.txt) — IPv6 addressing architecture
  (loopback, unspecified, link-local, multicast).
* [rfc6598.txt](./ip/rfc6598.txt) — IPv4 shared address space
  (CGNAT, 100.64/10).
* [rfc6890.txt](./ip/rfc6890.txt) — IANA special-purpose address
  registries.

IPv4 carried inside IPv6 addresses, extracted by
[`src/address/ip/embedded.rs`](../src/address/ip/embedded.rs):

* [rfc6052.txt](./ip/rfc6052.txt) — IPv4/IPv6 translation address
  format: prefix lengths, the reserved bits 64 to 71, the well-known
  prefix `64:ff9b::/96` (section 2.1-2.4).
* [rfc8215.txt](./ip/rfc8215.txt) — the local-use translation
  prefix `64:ff9b:1::/48`.
* [rfc3056.txt](./ip/rfc3056.txt) — 6to4: `2002:V4ADDR::/48` (section 2).
* [rfc4380.txt](./ip/rfc4380.txt) — Teredo address layout and the
  obfuscated client address (section 4); `2001::/32` is the IANA-assigned
  Teredo prefix. IPv4-compatible addresses: [rfc4291.txt](./ip/rfc4291.txt) section 2.5.5.1.

### GeoIP / MMDB

* [geoip/MaxMind-DB-spec.md](./geoip/MaxMind-DB-spec.md) — the MaxMind DB
  (`.mmdb`) binary file format, version 2.0. Implemented by the
  zero-copy reader and minimal writer under
  [`src/address/ip/geo/`](../src/address/ip/geo). The format maps IP
  prefixes to data records through a binary search tree plus a
  tagged data section; rama parses it with `std` only (no
  third-party crate).

  License note: unlike the IETF RFCs vendored above, this document is
  authored by MaxMind and licensed under
  [Creative Commons Attribution-ShareAlike 3.0](https://creativecommons.org/licenses/by-sa/3.0/)
  (the MaxMind-DB *repository code* is Apache-2.0/MIT, but the
  specification text has its own CC-BY-SA license — see the footer
  of the vendored file). It is reproduced here verbatim with its
  original attribution and license notice intact. We do **not** ship any
  MaxMind (or other vendor) database files: those are separately
  licensed. Test fixtures are synthetic, produced by our own writer.

### Fingerprinting

See the [fingerprint index](./fingerprint/README.md) for TCP, UDP, TLS
and HTTP formats, implementations, licence notes and upstream references.

### Misc

* [rfc863.txt](./misc/rfc863.txt) — Discard protocol. Implemented
  in [`src/stream/service/discard.rs`](../src/stream/service/discard.rs).

### See also (vendored by sibling crates)

* WebSocket — RFC 6455 (with RFC 7692 and RFC 8441) is vendored
  under [`rama-ws/specifications/`](../../rama-ws/specifications).
  `rama-net` only declares the `ws`/`wss` URI schemes in
  [`src/proto.rs`](../src/proto.rs).
* SOCKS5 — RFC 1928 / 1929 / 1961 are vendored under
  [`rama-socks5/specifications/`](../../rama-socks5/specifications).
  `rama-net` only declares the `socks5`/`socks5h` URI schemes.
