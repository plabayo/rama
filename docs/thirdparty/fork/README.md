# Fork Information

Rama forks code from several repositories. All these are meant as permanent forks.
Some however are meant to be kept in sync with the originals to make sure we receive
improvements and bugfixes from "upstream". Others are not meant to be kept in sync and serve more
as a distant relative.

## Sync Forks

### hyperium

- h2: <https://github.com/hyperium/h2/tree/39a3c7c3fc511db2a402f9c93a4b1877c3cf8933>
  - License:
    - Original: <https://github.com/hyperium/h2/blob/39a3c7c3fc511db2a402f9c93a4b1877c3cf8933/LICENSE>
    - Type: MIT
    - Copy: [./licenses/h2](./licenses/h2)
- h3: <https://github.com/hyperium/h3/tree/059daa9706a43fed7d2d940b5c64403d0a19eb03>
  - reviewed as the starting donor for HTTP/3 wire types and QPACK.
  - the shipped code in `rama-http-types` (`proto::h3`) and `rama-http-core` (`h3`) is
    Rama-original, using Rama types throughout rather than the `http` crate.
  - License:
    - Original: <https://github.com/hyperium/h3/blob/059daa9706a43fed7d2d940b5c64403d0a19eb03/LICENSE>
    - Type: MIT
    - Copy: [./licenses/h3](./licenses/h3)
- hyper: <https://github.com/hyperium/hyper/tree/600df4ee23e7a387ca9e7ef45bfe63c2fd2761a4>
  - License:
    - Original: <https://github.com/hyperium/hyper/blob/600df4ee23e7a387ca9e7ef45bfe63c2fd2761a4/LICENSE>
    - Type: MIT
    - Copy: [./licenses/hyper](./licenses/hyper)
- hyper-util: <https://github.com/hyperium/hyper-util/tree/e391fbb96e43dd74d5706c1449c12def9daa4dee>
  - License:
    - Original: <https://github.com/hyperium/hyper-util/blob/e391fbb96e43dd74d5706c1449c12def9daa4dee/LICENSE>
    - Type: MIT
    - Copy: [./licenses/hyper-util](./licenses/hyper-util)
- headers: <https://github.com/hyperium/headers/tree/22cd38b53c50b4497ba53d2e06c340946b86244a>
  - License:
    - Original: <https://github.com/hyperium/headers/blob/22cd38b53c50b4497ba53d2e06c340946b86244a/LICENSE>
    - Type: MIT
    - Copy: [./licenses/headers](./licenses/headers)
- tonic: <https://github.com/grpc/grpc-rust/tree/f942524b017bc585a09c418a8b99b4060f7559b4>
  - developed upstream as `grpc/grpc-rust` (formerly `hyperium/tonic`); rama tracks the `tonic`,
    `tonic-prost`, `tonic-types`, `tonic-web`, `tonic-health` and build crates, not the new
    `grpc` crates
  - License:
    - Original: <https://github.com/grpc/grpc-rust/blob/f942524b017bc585a09c418a8b99b4060f7559b4/LICENSE>
    - Type: MIT
    - Copy: [./licenses/tonic](./licenses/tonic)
- http: <https://github.com/hyperium/http/tree/a80bfdaaf93cb9b37d6cc56272314ac31ae19754>
  - License:
    - Original: <https://github.com/hyperium/http/blob/a80bfdaaf93cb9b37d6cc56272314ac31ae19754/LICENSE-MIT>
    - Type: MIT
    - Copy: [./licenses/http](./licenses/http)
- http-body: <https://github.com/hyperium/http-body/tree/1fcaaff2e2cb3bc2083b8b32a9001ca1c39b91e2>
  - forked into `rama-http-types` (`http_body`) so `Frame` trailers use rama's `HeaderMap`
  - License:
    - Original: <https://github.com/hyperium/http-body/blob/1fcaaff2e2cb3bc2083b8b32a9001ca1c39b91e2/LICENSE>
    - Type: MIT
    - Copy: [./licenses/http-body](./licenses/http-body)
- http-body-util: <https://github.com/hyperium/http-body/tree/1fcaaff2e2cb3bc2083b8b32a9001ca1c39b91e2>
  - forked into `rama-http-types` (`http_body_util`) alongside the forked `http-body`
  - `Chain` keeps a `BoxError` error so it can join bodies with unrelated error types,
    and `SizeHint` addition saturates instead of overflowing
  - License:
    - Original: <https://github.com/hyperium/http-body/blob/1fcaaff2e2cb3bc2083b8b32a9001ca1c39b91e2/LICENSE>
    - Type: MIT
    - Copy: [./licenses/http-body-util](./licenses/http-body-util)

### quinn-rs

- <https://github.com/quinn-rs/quinn/tree/72f03d46210409be84d57368461779e8e5e80e9a>
  - QUIC transport adapted into `rama-quic`, reusing Rama's UDP, TLS, runtime and
    utilities while preserving useful upstream structure.
  - reviewed against upstream `main` (`4b435cf`, 2026-12-06): the client bounds Retry tokens and
    rejects inbound 0-RTT before packet buffering or decryption. Rama holds early handshake
    and 1-RTT packets within per-connection packet and byte limits. The first Initial's close
    starts draining, repeated stream resets validate the final size without charging flow control
    again, and in-order ACKs can release queued data without updating the ACK range set.
  - Earlier review decisions omit DATA_BLOCKED/STREAM_DATA_BLOCKED emission, the
    pending-incoming server-config snapshot, the
    DATAGRAM-instead-of-PING tail-loss probe, the assembler's sorted `VecDeque` storage,
    lazily allocated remote stream slots, padding Initial datagrams to `min_mtu` (the profile decides the
    Initial size), and the batched `Connection::read_datagrams` (rama's per-datagram admission
    gates release the connection lock per datagram), which are functional or performance choices
    rather than fixes.
  - the three-phase accept is carried over and runs TLS setup outside the endpoint lock,
    including Initials that arrive before or during the accept (a ClientHello spanning
    several datagrams), so the handshake signature never holds the lock.
  - License:
    - Original: <https://github.com/quinn-rs/quinn/blob/72f03d46210409be84d57368461779e8e5e80e9a/LICENSE-MIT>
      and <https://github.com/quinn-rs/quinn/blob/72f03d46210409be84d57368461779e8e5e80e9a/LICENSE-APACHE>
    - Type: MIT OR Apache-2.0 (Copyright (c) 2018 The quinn Developers)
    - Copy: [./licenses/quinn/LICENSE-MIT](./licenses/quinn/LICENSE-MIT),
      [./licenses/quinn/LICENSE-APACHE](./licenses/quinn/LICENSE-APACHE)

### tower-rs

- <https://github.com/tower-rs/tower/tree/52469796236bc95ccd9c2e7a4f4f16e9b33dcae1>
  - Service / Layer traits
  - Some layers such as timeout, filter, most of util ones
  - License:
    - Original: <https://github.com/tower-rs/tower/blob/52469796236bc95ccd9c2e7a4f4f16e9b33dcae1/LICENSE>
    - Type: MIT
    - Copy: [./licenses/tower](./licenses/tower)
- <https://github.com/tower-rs/tower-http/tree/047e05a9b59116f8f5335325fb5935f36b92e0f1>
  - pretty much everything
  - now kept directly in sync "conceptual logic wise",
    but originally forked as an actual `tower-async` package as found in
    <https://github.com/plabayo/tower-async/tree/57798b7baea8e212197a226a2481fa282591dda4>
  - License:
    - Original: <https://github.com/tower-rs/tower-http/blob/047e05a9b59116f8f5335325fb5935f36b92e0f1/tower-http/LICENSE>
    - Type: MIT
    - Copy: [./licenses/tower-http](./licenses/tower-http)

## External Forks

These are forks made within other code repositories,
but still directly in function of Rama.

- <https://github.com/cloudflare/boring/tree/cc9175c0eeedecacec1d4ba846d7ed25fdebe1e5>
  - boring:
    - Fork: <https://github.com/plabayo/rama-boring/tree/master/boring>
    - License:
      - Original: <https://github.com/cloudflare/boring/blob/cc9175c0eeedecacec1d4ba846d7ed25fdebe1e5/boring/LICENSE>
      - Type: Apache 2.0
      - Copy: [./licenses/boring](./licenses/boring)
  - boring-sys:
    - Fork: <https://github.com/plabayo/rama-boring/tree/master/boring-sys>
    - License:
      - Original: <https://github.com/cloudflare/boring/blob/cc9175c0eeedecacec1d4ba846d7ed25fdebe1e5/boring-sys/LICENSE-MIT>
      - Type: MIT
      - Copy: [./licenses/boring-sys](./licenses/boring-sys)
  - tokio-boring:
    - Fork: <https://github.com/plabayo/rama-boring/tree/master/tokio-boring>
    - License:
      - Original: <https://github.com/cloudflare/boring/blob/cc9175c0eeedecacec1d4ba846d7ed25fdebe1e5/tokio-boring/LICENSE-MIT>
      - Type: MIT
      - Copy: [./licenses/tokio-boring](./licenses/tokio-boring)

## Permanent Forks

These are permanent forks that we have taken into the rama ecosystem so we
can shape them to fit naturally into the rest of the codebase. They will
not be kept in sync with upstream — they are now part of `rama`.

- <https://github.com/JonahLund/vy/tree/1280174f54774c24fa478475af17fd7f5814c91a>
  - Forked into [`rama-http-macros`](https://github.com/plabayo/rama/tree/main/rama-http-macros)
    (the proc-macros) and into private modules under
    [`rama-http/src/protocols/html`](https://github.com/plabayo/rama/tree/main/rama-http/src/protocols/html)
    (the `IntoHtml` trait, escaping, scalar / numeric / tuple impls).
  - Reasons for forking:
    - Better integration with the rest of the rama ecosystem — in
      particular dropping vy's bespoke `Either*` types in favour of the
      already-existing [`rama_core::combinators::Either`] family.
    - Adding a `custom!` macro for runtime tag names (web components).
    - Letting the macro output (`HtmlBuf`) implement `IntoResponse`
      directly so handler code can return HTML without any extra wrapper.
    - Dropping `no_std` support and `itoap` / `ryu` deps in favour of the
      standard library — this crate is `std`-only anyway via `rama-http`.
  - License:
    - Original: <https://github.com/JonahLund/vy/blob/1280174f54774c24fa478475af17fd7f5814c91a/LICENSE>
    - Type: MIT
    - Copy: [./licenses/vy](./licenses/vy)
- <https://github.com/cloudflare/lol-html/tree/688644c3a38bf3a75ee0414860918c861938a363>
  - Forked into private modules under
    [`rama-http/src/protocols/html`](https://github.com/plabayo/rama/tree/main/rama-http/src/protocols/html)
    as the foundation for rama's native streaming HTML parsing and
    rewriting (the CSS selector engine, the HTML tokenizer, and the
    selector-driven rewriter).
  - Reasons for forking:
    - A redesigned, ergonomic API: a visitor trait (your struct *is* the
      shared state) plus a state-threaded closure escape hatch, replacing
      lol-html's boxed-closure handlers that force `Rc<RefCell>` /
      `Arc<Mutex>` for shared state and a duplicated `send::` module.
    - Integration with the rest of the rama ecosystem — `IntoHtml` for
      building replacement content, a native `Body` / `Layer` / `Service`
      for streaming responses, and rama's error and string utilities.
    - Fewer dependencies: the CSS selector parser is hand-rolled for the
      streaming-safe subset, dropping `cssparser` and Servo's `selectors`.
  - Rama's `max_buffered_bytes` bounds each buffered construct (4 MiB by default).
    Standalone tokenization and nearest-match rewriting also apply that budget independently
    to open-element frames while tracking SVG and MathML. Browser-mode rewriting already
    uses its selector tree for namespace decisions.
  - License:
    - Original: <https://github.com/cloudflare/lol-html/blob/688644c3a38bf3a75ee0414860918c861938a363/LICENSE>
    - Type: BSD-3-Clause
    - Copy: [./licenses/lol-html](./licenses/lol-html)
- <https://github.com/jprendes/trapeze/tree/f0dfea7f49d133e10a2a0027de53ed931ba3d47f>
  - Forked into [`rama-ttrpc`](https://github.com/plabayo/rama/tree/main/rama-ttrpc)
    (the async ttRPC runtime — `Client` / `ServerConnection` over any stream, the frame
    codec and request/response dispatch) and
    [`rama-ttrpc-build`](https://github.com/plabayo/rama/tree/main/rama-ttrpc-build)
    (the `prost-build` service generator, emitting a `quote!` `TokenStream` like
    `rama-grpc-build`). ttRPC is "gRPC for low-memory environments"
    (containerd shims, kata-agent, NRI) — a length-prefixed framing directly on the stream
    instead of HTTP/2, so it is a sibling to `rama-grpc`, not part of it. Trapeze's
    `trapeze-macros` (`service!` / `include_protos!`) were not taken over: like `rama-grpc`,
    codegen goes through a build script plus a declarative `include_proto!`.
  - Reasons for forking:
    - Integration with the rest of the rama ecosystem — no bundled transport layer
      (connections are byte streams from e.g. `rama-tcp` or `rama-unix`, mirroring `rama-grpc`),
      rama's error and structured `tracing` conventions, and workspace lint compliance
      (no `unwrap` / `expect` / `panic` in production code).
    - Aligning the `prost` toolchain with the rest of rama, so ttRPC and gRPC share one protobuf stack.
    - Reworking the service generator from Trapeze's text-substitution templates (`.rs`
      files with `__placeholder__` tokens) into a `quote!`-based `TokenStream` generator,
      matching `rama-grpc-build` so both codegens read the same way and stay valid Rust.
  - License:
    - Original: <https://github.com/jprendes/trapeze/blob/f0dfea7f49d133e10a2a0027de53ed931ba3d47f/LICENSE>
    - Type: Apache 2.0
    - Copy: [./licenses/trapeze](./licenses/trapeze)

[`rama_core::combinators::Either`]: https://docs.rs/rama-core/latest/rama_core/combinators/enum.Either.html

## Relative Forks

- [serde_html_form 0.4.2](https://codeberg.org/jplatte/serde_html_form/commit/4257a0ba694e00c73cd421f6e99f1ea34a92441f)
  - Scalar and repeated-value Serde adapters in `rama_net::codec::form`. [MIT license](./licenses/serde_html_form).

- <https://github.com/quinn-rs/quinn/tree/72f03d46210409be84d57368461779e8e5e80e9a/quinn-udp>
  - Generic UDP socket code adapted for Rama.
  - Reviewed against upstream `main` (`4b435cf`, 2026-12-06). Rama pairs the socket and its UDP
    state under one shared owner. Its Linux ICMP receiver enables the transport error queue for
    the lifetime of that receiver. Rama builds the Windows socket state after `bind` and drops
    datagrams with truncated control data. WASI is outside the supported socket backends.
  - License:
    - Original: <https://github.com/quinn-rs/quinn/blob/72f03d46210409be84d57368461779e8e5e80e9a/LICENSE-MIT>
    - Type: MIT
    - Copy: [./licenses/quinn-udp](./licenses/quinn-udp)
- <https://github.com/tokio-rs/axum/tree/5e14a02096a7666c0047349f5dd0c3573b9535f3>
  - IntoResponse Code
  - (Optional)FromRequest/ (Optional)FromRequestParts code
  - Error/BoxError
  - web::extract inspiration + Path (param) deserializion code
  - License:
    - Original: <https://github.com/tokio-rs/axum/blob/5e14a02096a7666c0047349f5dd0c3573b9535f3/LICENSE>
    - Type: MIT
    - Copy: [./licenses/axum](./licenses/axum)
- <https://github.com/dtolnay/paste/tree/6a302522990cbfd9de4e0c61d91854622f7b2999>
  - it was no longer maintained, so we're taking it over for ourselves
  - License:
    - Original: <https://github.com/dtolnay/paste/blob/6a302522990cbfd9de4e0c61d91854622f7b2999/LICENSE-MIT>
    - Type: MIT
    - Copy: [./licenses/paste](./licenses/paste)
- <https://github.com/SimonSapin/rust-utf8/tree/218fea2b57b0e4c3de9fa17a376fcc4a4c0d08f3>
  - it was no longer maintained, so we're taking it over for ourselves
  - License:
    - Original: <https://github.com/SimonSapin/rust-utf8/blob/218fea2b57b0e4c3de9fa17a376fcc4a4c0d08f3/LICENSE-MIT>
    - Type: MIT
    - Copy: [./licenses/rust-utf8](./licenses/rust-utf8)
- <https://github.com/snapview/tungstenite-rs/tree/0110ba3bcd13f68624f15190a238045ff73fb8cf>
  - minor improvements, and adapted+scoped for rama use
  - License:
    - Original: <https://github.com/snapview/tungstenite-rs/blob/0110ba3bcd13f68624f15190a238045ff73fb8cf/LICENSE-MIT>
    - Type: MIT
    - Copy: [./licenses/tungstenite-rs](./licenses/tungstenite-rs)
- <https://github.com/snapview/tokio-tungstenite/tree/76e10f08c488eb0032f136c7c56a437cd30164c2>
  - minor improvements, and adapted+scoped for rama use
  - License:
    - Original: <https://github.com/snapview/tokio-tungstenite/blob/76e10f08c488eb0032f136c7c56a437cd30164c2/LICENSE>
    - Type: MIT
    - Copy: [./licenses/tokio-tungstenite](./licenses/tokio-tungstenite)
- <https://github.com/Michael-F-Bryan/include_dir/tree/d742c6fffce99ee89da91b934e7ce6fb2a82680c>
  - it was more or less unmaintained and missing features due to being behind in rust versions
  - License:
    - Original: <https://github.com/Michael-F-Bryan/include_dir/blob/d742c6fffce99ee89da91b934e7ce6fb2a82680c/LICENSE>
    - Type: MIT
    - Copy: [./licenses/include_dir](./licenses/include_dir)
- <https://github.com/misalcedo/ppp/tree/4564452474b1f080adb71c813f7c81aae81976d9>
  - PROXY protocol v1/v2 parser, adapted+scoped for rama use (rama error types
    + a streaming-friendly `ParseError::Partial`); originally by Miguel D. Salcedo
  - reviewed against upstream `main` (`4564452`, 2026-04-29): nothing further to
    port — the only code change since the fork (the v1 partial-newline fix) is
    already covered, more strictly, by rama's `Partial` handling
  - License:
    - Original: <https://github.com/misalcedo/ppp/blob/4564452474b1f080adb71c813f7c81aae81976d9/LICENSE>
    - Type: Apache 2.0
    - Copy: [./licenses/ppp](./licenses/ppp)

## Small Lib Forks

These are forks initially because the libraries are too simple or small
to really warrant a permanent entry in our dep tree, yet are useful enough
to give a foundation for similar functionality that we want.

Over time they might diverge from the original as it grows with the rest
of the rama ecosystem.

- <https://github.com/Absolucy/tracing-oslog/tree/cd534f5848d5aa19ca5bfe778879430eff95f373>
  - Reworked into `rama::telemetry::tracing::apple::oslog`.
  - Reasons for forking:
    - Avoid formatting and allocating events that Apple logging has disabled.
    - Replace dynamically named `os_activity` spans with valid static-name
      signpost intervals and bounded dynamic metadata.
    - Support late span records, explicit event parents, privacy selection,
      configurable level mapping, and multiple layer instances without global
      locks or permanent per-span-name storage.
  - License:
    - Original: <https://github.com/Absolucy/tracing-oslog/blob/cd534f5848d5aa19ca5bfe778879430eff95f373/LICENSE.md>
    - Type: Zlib
    - Copy: [./licenses/tracing-oslog](./licenses/tracing-oslog)
- <https://github.com/cloudhead/nonempty/tree/95d5cb131262b12bbe55366cbbd48096f9a05493>
  - Integrated in `rama::utils::collections`
  - License:
    - Original: <https://github.com/cloudhead/nonempty/blob/95d5cb131262b12bbe55366cbbd48096f9a05493/LICENSE>
    - Type: MIT
    - Copy: [./licenses/nonempty](./licenses/nonempty)
- <https://github.com/thomcc/arcstr/tree/faa7692b0d6662bb177b3aefa80a6a13f897554d>
  - Integrated in `rama::utils::str::arcstr`
  - License:
    - Original: <https://github.com/thomcc/arcstr/blob/faa7692b0d6662bb177b3aefa80a6a13f897554d/LICENSE-MIT>
    - Type: MIT
    - Copy: [./licenses/arcstr](./licenses/arcstr)
- <https://github.com/rustls/rustls-native-certs/tree/c4c2fdbaa2482069d010ebb63d78369c9d1f157b>
  - Forked into [`rama-crypto::native_certs`](https://github.com/plabayo/rama/tree/main/rama-crypto/src/native_certs)
    as rama's tls-implementation agnostic native trust store loader, used by
    both the rustls and boring client connectors.
  - Reasons for forking:
    - Reshape the public surface around rama's `pki_types` re-export, error and
      tracing conventions, and add a cached `shared_native_trust_anchors()` with
      a bundled webpki root fallback.
    - Fold in the pending upstream permission-skip fix
      (<https://github.com/rustls/rustls-native-certs/pull/228>).
    - Broaden the Windows reader to both the current-user and local-machine
      ROOT + CA stores (carried over from rama's previous boring-only logic).
  - License:
    - Original: <https://github.com/rustls/rustls-native-certs/blob/c4c2fdbaa2482069d010ebb63d78369c9d1f157b/LICENSE-MIT>
    - Type: MIT (offered as Apache-2.0 OR ISC OR MIT)
    - Copy: [../licenses/rustls-native-certs](../licenses/rustls-native-certs)
- <https://github.com/rustls/rustls-platform-verifier/tree/3394da20674614b1d4b6f9c872e010d9cb3adb14>
  - Forked into [`rama-crypto::platform_verifier`](https://github.com/plabayo/rama/tree/main/rama-crypto/src/platform_verifier)
  - Reasons for forking: usable by both TLS backends (not only rustls), returns
    the verified chain, and verifies on Android without a separate app component.
  - License:
    - Original: <https://github.com/rustls/rustls-platform-verifier/blob/3394da20674614b1d4b6f9c872e010d9cb3adb14/LICENSE-MIT>
    - Type: MIT (offered as Apache-2.0 OR MIT)
    - Copy: [../licenses/rustls-platform-verifier](../licenses/rustls-platform-verifier)

## Vendored Test Corpora

Third-party test data vendored verbatim and used only by the test suite
(not shipped in any published crate).

- <https://github.com/html5lib/html5lib-tests/tree/c5495c539ca8a79c3c5107f5f14010bcff9a35d5>
  - The `tokenizer/*.test` data, vendored under
    [`rama-http/tests/html5lib-tokenizer`](https://github.com/plabayo/rama/tree/main/rama-http/tests/html5lib-tokenizer)
    and used to exercise the HTML tokenizer's identity property over a large
    real-world corpus.
  - License:
    - Original: <https://github.com/html5lib/html5lib-tests/blob/c5495c539ca8a79c3c5107f5f14010bcff9a35d5/LICENSE>
    - Type: MIT
    - Copy: [./licenses/html5lib-tests](./licenses/html5lib-tests)

- <https://github.com/jsonpath-standard/jsonpath-compliance-test-suite/tree/9c3681e0822c4ac3c806c5c9b07c3737bc7d82be>
  - The generated `cts.json` corpus and schema, vendored under
    [`rama-json/tests/jsonpath-compliance`](https://github.com/plabayo/rama/tree/main/rama-json/tests/jsonpath-compliance)
    and used to exercise the RFC 9535 JSONPath selectors supported by
    rama-json's streaming matcher.
  - License:
    - Original: <https://github.com/jsonpath-standard/jsonpath-compliance-test-suite/blob/9c3681e0822c4ac3c806c5c9b07c3737bc7d82be/LICENSE>
    - Type: BSD-2-Clause
    - Copy: [./licenses/jsonpath-compliance-test-suite](./licenses/jsonpath-compliance-test-suite)
