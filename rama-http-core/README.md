[![rama banner](../docs/img/rama_banner.jpeg)](https://ramaproxy.org/)

[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![MIT License][license-mit-badge]][license-mit-url]
[![Apache 2.0 License][license-apache-badge]][license-apache-url]
[![rust version][rust-version-badge]][rust-version-url]
[![Build Status][actions-badge]][actions-url]

[![Discord][discord-badge]][discord-url]
[![Buy Me A Coffee][bmac-badge]][bmac-url]
[![GitHub Sponsors][ghs-badge]][ghs-url]
[![Paypal Donation][paypal-badge]][paypal-url]

[crates-badge]: https://img.shields.io/crates/v/rama-http-core.svg
[crates-url]: https://crates.io/crates/rama-http-core
[docs-badge]: https://img.shields.io/docsrs/rama-http-core/latest
[docs-url]: https://docs.rs/rama-http-core/latest/rama_http_core/index.html
[license-mit-badge]: https://img.shields.io/badge/license-MIT-blue.svg
[license-mit-url]: https://github.com/plabayo/rama/blob/main/LICENSE-MIT
[license-apache-badge]: https://img.shields.io/badge/license-APACHE-blue.svg
[license-apache-url]: https://github.com/plabayo/rama/blob/main/LICENSE-APACHE
[rust-version-badge]: https://img.shields.io/badge/rustc-1.97+-blue?style=flat-square&logo=rust
[rust-version-url]: https://rust-lang.org/
[actions-badge]: https://github.com/plabayo/rama/actions/workflows/CI-status.yml/badge.svg?branch=main
[actions-url]: https://github.com/plabayo/rama/actions/workflows/CI.yml

[discord-badge]: https://img.shields.io/badge/Discord-%235865F2.svg?style=for-the-badge&logo=discord&logoColor=white
[discord-url]: https://discord.ramaproxy.org
[bmac-badge]: https://img.shields.io/badge/Buy%20Me%20a%20Coffee-ffdd00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black
[bmac-url]: https://www.buymeacoffee.com/plabayo
[ghs-badge]: https://img.shields.io/badge/sponsor-30363D?style=for-the-badge&logo=GitHub-Sponsors&logoColor=#EA4AAA
[ghs-url]: https://github.com/sponsors/plabayo
[paypal-badge]: https://img.shields.io/badge/paypal-contribution?style=for-the-badge&color=blue
[paypal-url]: https://www.paypal.com/donate/?hosted_button_id=P3KCGT2ACBVFE

rama® (ラマ) is a modular service framework for the Rust language to move and transform your network packets.
The reasons behind the creation of rama can be read in [the "Why Rama" chapter](https://ramaproxy.org/book/why_rama).

## rama-http-core

Rama http protocol implementation and low level utilities.

- [`client`](src/client/mod.rs) and [`server`](src/server/mod.rs): HTTP/1.1 and
  HTTP/2 connections over any byte stream, plus an auto-detecting HTTP/1.1 or
  HTTP/2 server connection.
- [`h2`](src/h2/mod.rs): the HTTP/2 implementation.
- [`h3`](src/h3/mod.rs): the HTTP/3 client and server engine with QPACK,
  gated behind the `quic` feature (the `rama` crate's `quic` feature enables it).

It exposes more low level control than most HTTP purposes need, and can
deviate from the RFCs where real-world clients and servers require it.

### Response framing

The client validates framing on receipt. The server frames the response again
for its own hop, including after middleware changes the body. The low-level
HTTP/2 frame API leaves response construction to its caller.

| Response | Client | Server |
| --- | --- | --- |
| Informational | HTTP/1 delivers the interim head as received. HTTP/2 strips a valid zero and ignores interim lengths on CONNECT. HTTP/3 rejects any length. No interim head frames the final body. | Omit the length. Only HTTP/1 supports a 101 upgrade. |
| 204 | HTTP/1 ends at the head and leaves the field visible. HTTP/2 and HTTP/3 strip a valid zero, reject other lengths and reject nonempty DATA. | Omit length and content. Keep representation metadata such as Content-Type. |
| HEAD or 304 | A representation length can be nonzero. The body is empty even when the stream ends later. | Keep an explicit representation length. Only HEAD can infer one from a known nonempty body. |
| 205 | Read ordinary framing, including an HTTP/1 chunk terminator or EOF. Middleware can inspect unexpected content. | Discard content and trailer announcements. Use a zero length for HTTP/1 persistence. HTTP/2 and HTTP/3 can end on HEADERS alone and correct an explicit length to zero. |
| Successful CONNECT | Every 2xx, including 204 and 205, starts a tunnel. Framing fields never count tunnel bytes. | Retain the configured strict CONNECT checks. Failed CONNECT uses the status's usual rules. |
| Ordinary response | Check declared length against content. | Frame the body being sent. |

[Field generation](https://www.rfc-editor.org/rfc/rfc9110#section-8.6)
and [content semantics](https://www.rfc-editor.org/rfc/rfc9110#section-6.4.1)
are separate. In particular, [205](https://www.rfc-editor.org/rfc/rfc9110#section-15.3.6)
restricts the sender and still needs [HTTP/1 framing](https://www.rfc-editor.org/rfc/rfc9112#section-6.3).
On [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113#section-8.1.1) and
[HTTP/3](https://www.rfc-editor.org/rfc/rfc9114#section-4.1.2), an invalid
head fails the stream before delivery. A later DATA mismatch can fail a body read.

Some deployed origins send a forbidden zero on 204. Where tolerated, every
repeated or comma-separated value must parse as zero. HTTP/2 applies this
same check to interim heads to keep otherwise valid final responses usable.
There is no verified need to distinguish omission from zero on a forwarded
204, so the server neither preserves nor synthesizes that field.

This crate is used by [`rama-http-backend`] and thus also [`rama`].

Crate used by the end-user [`rama`] crate and `rama` "http" crate authors alike.

Learn more about [`rama`]:

- Github: <https://github.com/plabayo/rama>
- Book: <https://ramaproxy.org/book/>

[`rama`]: https://github.com/plabayo/rama
[`rama-http-backend`]: https://github.com/plabayo/rama/tree/main/rama-http-backend
