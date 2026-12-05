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

[crates-badge]: https://img.shields.io/crates/v/rama-http-hyperium.svg
[crates-url]: https://crates.io/crates/rama-http-hyperium
[docs-badge]: https://img.shields.io/docsrs/rama-http-hyperium/latest
[docs-url]: https://docs.rs/rama-http-hyperium/latest/rama_http_hyperium/index.html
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

🦙 rama® (ラマ) is a modular service framework for the 🦀 Rust language to move and transform your network packets.
The reasons behind the creation of rama can be read in [the "Why Rama" chapter](https://ramaproxy.org/book/why_rama).

## rama-http-hyperium

Conversions between the native `rama-http-types` types and the hyperium
[`http`](https://docs.rs/http/latest/http/) crate, for interop with `http`, `tower` and `hyper`
based code.

- `TryIntoHyperiumHttp` (rama -> `http`) and `TryIntoRamaHttp` (`http` -> rama):
  fallible conversions for `Method`, `StatusCode`, `Version`, `Uri`, `HeaderMap`,
  `Request`, `Response` and their `Parts`. Invalid or unrepresentable values return
  an error instead of being coerced. Extensions are kept across a round trip.
- `HyperiumBody` and `RamaBody` wrap a body of one side as a body of the other,
  without copying the data.

`rama-http-types` itself does not depend on `http`. Through the `rama` crate this is
`rama::http::convert::hyperium`, enabled with the `http-hyperium` feature.
`rama-tower` uses it to run tower HTTP services in rama, see the
[`http_rama_tower` example](../examples/src/http_rama_tower.rs).

Crate used by the end-user `rama` crate and `rama` crate authors alike.

Learn more about `rama`:

- Github: <https://github.com/plabayo/rama>
- Book: <https://ramaproxy.org/book/>
