# Fingerprinting specifications

[Passive TCP and UDP](transport.md) covers the candidate matrix, pinned
vectors, licensing decisions and versioned keys. Link third-party formats
at their source and keep their code, databases and documents out of the distribution.

## JA3 (TLS client fingerprint)

* Upstream: <https://github.com/salesforce/ja3> (licensed BSD-3-Clause;
  Salesforce no longer actively maintains it but the README remains
  the canonical reference for the algorithm).
* Authoritative blog post: ["TLS Fingerprinting with JA3 and
  JA3S"](https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967).
* Implementation:
  [`rama-tls/src/fingerprint/ja3.rs`](../../../rama-tls/src/fingerprint/ja3.rs).
  `Ja3::compute` gathers SSL Version, Cipher Suites, Extensions,
  Elliptic Curves, and EC Point Formats from the captured TLS
  ClientHello, filters out GREASE values (RFC 8701) per spec, and
  MD5-hashes the dash/comma-delimited string.

## JA4 family

* FoxIO distributes [TLS client JA4](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4)
  under BSD-3-Clause. [FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE)
  applies to JA4H, JA4S, JA4T and JA4TS. See the
  [JA4+ notice](../../../docs/thirdparty/fork/licenses/JA4_PLUS_NOTICE).
* Per-format specs:
  * JA4 (TLS):
    <https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md>
  * JA4H (HTTP):
    <https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4H.md>
* Implementations:
  * [`rama-tls/src/fingerprint/ja4/tls.rs`](../../../rama-tls/src/fingerprint/ja4/tls.rs):
    `Ja4::compute` builds the `q/t13d / GREASE-aware` raw string
    and the truncated SHA-256 hash from the ClientHello extensions.
  * [`rama-http-types/src/fingerprint/ja4/http.rs`](../../../rama-http-types/src/fingerprint/ja4/http.rs):
    `Ja4H::compute` extracts the HTTP method, version,
    cookie/referer presence, the `Accept-Language` value, and the
    ordered header list to derive the JA4H string and 12-character
    truncated hash.

## Akamai HTTP/2 fingerprint

* Upstream whitepaper: *Passive Fingerprinting of HTTP/2 Clients*
  (<https://blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf>,
  presented at Black Hat Europe 2017),
  copyright Akamai Technologies. Not freely redistributable, so not
  vendored here.
* Format (re-implemented from the whitepaper): four pipe-separated
  fields drawn from the SETTINGS frame parameters in declared order,
  the client-initiated WINDOW_UPDATE increment, the ordered list of
  PRIORITY frames, and the HTTP/2 pseudo-header order:

  ```text
  SETTINGS|WINDOW_UPDATE|PRIORITY|HEADER_ORDER
  ```

* Implementation:
  [`rama-http-types/src/fingerprint/akamai/h2.rs`](../../../rama-http-types/src/fingerprint/akamai/h2.rs).
  `AkamaiH2::compute` reads the captured early frames (SETTINGS,
  WINDOW_UPDATE, PRIORITY) and the `PseudoHeaderOrder` extension to
  emit both the raw `|`-delimited string and an MD5 hash.

## PeetPrint (TLS fingerprint, sorted-extension variant)

* Upstream: <https://github.com/wwhtrbbtt/TrackMe>, licensed
  **GPL-3.0** — incompatible with `rama`'s permissive
  dual-licensing, so the upstream sources cannot be vendored. The
  algorithm itself (sorted extension list, explicit `(GREASE)`
  marker) is re-implemented from observation against the upstream
  tool.
* Implementation:
  [`rama-tls/src/fingerprint/peet/tls.rs`](../../../rama-tls/src/fingerprint/peet/tls.rs).
  `PeetPrint::compute` mirrors the canonical PeetPrint extension
  ordering, retains the literal `(GREASE)` token for the GREASE
  family, and hashes the resulting string with MD5.
