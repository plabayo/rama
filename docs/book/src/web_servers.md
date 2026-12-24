# Web Servers

Rama builds web services too, with a different approach than traditional web frameworks. It is best known for proxies, but web applications and APIs work just as well.

If your service surface is RPC-oriented rather than REST-oriented, also see the dedicated [gRPC chapter](./http/grpc.md). gRPC in Rama often builds on top of the same HTTP server machinery, while still being treated as its own protocol layer.

## Philosophy

A Rama web service is a regular `Service` in the same stack as the transport and TLS layers below it:

- Routing: [`Router`](https://ramaproxy.org/docs/rama/http/service/web/struct.Router.html)
  and the `match_service!` macro map requests to endpoints
- Extraction: endpoint functions take typed extractors (path, query, headers, body, ...)
  and return anything that implements `IntoResponse`
- Middleware: the same `Layer`s are used for web services, clients and proxies
- Transport: you choose and configure the listener (TCP, Unix, TLS, HTTP versions) yourself,
  and can reach connection-level data from within a handler
- Proxying: web endpoints and proxy services can be served from the same stack

## Use Cases

Rama is particularly well-suited for:

- Building APIs that need fine-grained control over the network stack
- Services that require both web and proxy capabilities
- Applications where performance and control are critical
- Systems that need to integrate with custom protocols or transport layers
- Services that require deep integration with the operating system

Common examples include:
- Kubernetes health services
- Metric exposure endpoints
- Device management APIs
- Control panels and admin interfaces
- Custom protocol servers
- High-performance API gateways

## Comparison with Axum

[Axum](https://docs.rs/axum/latest/axum/) is a web framework that shares many similarities with Rama. Both run on Tokio and can be used to build web services. The key differences are:

- **Philosophy**: Axum focuses on providing high-level abstractions for common web patterns, while Rama emphasizes control and flexibility
- **Scope**: Axum is specifically designed for web services, while Rama is a broader service framework that includes web capabilities
- **Control**: Rama gives you more direct access to the network stack and transport layers
- **Integration**: Rama makes it easier to combine web services with proxy functionality

## Type-safe HTML templating

For HTML responses, Rama ships a small templating library exposed under
[`rama::http::protocols::html`](https://ramaproxy.org/docs/rama/http/protocols/html/index.html)
behind the `html` feature (included in `http-full`). It is a permanent
fork of [`vy`](https://github.com/JonahLund/vy), reshaped to integrate
with the rest of the rama ecosystem (using
[`rama::combinators::Either`](https://ramaproxy.org/docs/rama/combinators/enum.Either.html)
for branching, and producing a value that already implements
[`IntoResponse`](https://ramaproxy.org/docs/rama/http/service/web/response/trait.IntoResponse.html)).

Each HTML5 element gets its own proc-macro (`html!`, `body!`, `div!`,
...). Inside the macro body, leading `name = value` / `name? = value`
pairs are attributes; everything after them is rendered as children.
String content spliced from variables is automatically HTML-escaped;
only values wrapped in `PreEscaped(...)` are written verbatim. The
`html!` macro is special: it always prepends `<!DOCTYPE html>` so that
its output is a complete page.

Element macros nest as arguments of each other, and the result can be
returned from a handler as `impl IntoResponse`. See [`html!`](https://ramaproxy.org/docs/rama/http/protocols/html/macro.html.html) and
[`PreEscaped`](https://ramaproxy.org/docs/rama/http/protocols/html/struct.PreEscaped.html) in the API docs.

For [web components] and any other custom-named element, use the
runtime-tag-name [`custom!`](https://ramaproxy.org/docs/rama/http/protocols/html/macro.custom.html) macro, which takes the
tag name as its first argument, followed by the usual attributes and children.

Implementing the
[`IntoHtml`](https://ramaproxy.org/docs/rama/http/protocols/html/trait.IntoHtml.html)
trait on your own type is the natural escape hatch for type-safe
components — your type's `into_html` can return any composition of
element macros, and the type can then be used wherever `IntoHtml` is
accepted.

For runnable examples see:

- [/examples/src/http_form.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_form.rs)
- [/examples/src/http_router_dir_and_api.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_router_dir_and_api.rs)

[web components]: https://developer.mozilla.org/en-US/docs/Web/API/Web_components

## Datastar

> Datastar helps you build reactive web applications with the simplicity of server-side rendering and the power of a full-stack SPA framework.
>
> — <https://data-star.dev/>

Rama has built-in support for [Datastar](https://data-star.dev).
You can see it in action in [Examples](https://github.com/plabayo/rama/tree/main/examples):

- [/examples/src/http_sse_datastar_hello.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_sse_datastar_hello.rs):
  SSE Example, showcasing a very simple datastar example,
  which is supported by rama both on the client as well as the server side.
- [/examples/src/http_sse_datastar_svg.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_sse_datastar_svg.rs):
  Minimal example of server-rendered SVG updates.
- [/examples/src/http_sse_datastar_test_suite.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_sse_datastar_test_suite.rs):
  Datastar Test Suite Server

Rama rust docs:

- SSE support: <https://ramaproxy.org/docs/rama/http/sse/datastar/index.html>
- Extractor support ([`ReadSignals`]):
  <https://ramaproxy.org/docs/rama/http/service/web/extract/datastar/index.html>
- Embedded JS Script: <https://ramaproxy.org/docs/rama/http/service/web/response/struct.DatastarScript.html>

<div class="book-article-image-center">
<img style="width: 50%" src="img/rama_datastar.jpg" alt="llama cruising through space with rama and datastar">
</div>

You can join the discord server of [Datastar](https://data-star.dev) at <https://discord.com/invite/sGfFuw9k>,
after which you can join [the #general-rust channel](https://discord.com/channels/1296224603642925098/1315397669954392146)
for any datastar specific help.

The core concept of datastar is to keep one long lived connection per user (agent) session open,
through which you stream your data(star) events (SSE). While your client interacts with the server
via regular HTTP calls. This paradigm is often referred to as Command Query Responsibility Segregation (CQRS).
Covering CQRS properly is out of scope of this doc as well as the knowledge of the author.
You can however start your journey in that rabbit hole by reading these resources:

- [Ubiquitous language](https://martinfowler.com/bliki/UbiquitousLanguage.html)
- [The Blue Book](https://www.informit.com/store/domain-driven-design-tackling-complexity-in-the-heart-9780321125217) - Eric Evans’ original book on domain-driven design
- [The Red Book](https://www.informit.com/store/implementing-domain-driven-design-9780321834577) - Vaughn Vernon’s guide to implementing domain-driven design

## Examples

Rama provides a rich set of examples demonstrating its web service capabilities. These range from simple services to complex applications:

### Basic Services
- [/examples/src/http_listener_hello.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_listener_hello.rs): A minimal web service example
- [/examples/src/http_health_check.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_health_check.rs): A health check service
- [/examples/src/http_har_replay.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_har_replay.rs): HAR replay demonstration
- [/examples/src/http_service_hello.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_service_hello.rs): Demonstrates transport layer control
- [/examples/src/http_abort.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_abort.rs): A small example how one can control a lower network layer from within the http (application) layer.

### Roto middleware and endpoints

Use [Roto](https://ramaproxy.org/docs/roto/) to change request policies without
rebuilding your Rust application. When you [embed Roto](https://ramaproxy.org/docs/rama/roto/),
you choose which Rust services, layers and helpers scripts can use. Start with
your own API or extend the bindings enabled by your Cargo features. Only load
trusted scripts.

- [roto_http.rs](https://github.com/plabayo/rama/blob/main/examples/src/roto_http.rs)
  runs a scripted endpoint with middleware that restricts access to internal routes.
- [roto_custom.rs](https://github.com/plabayo/rama/blob/main/examples/src/roto_custom.rs)
  registers a health service, a response header layer and a greeting helper.
  [roto_custom.roto](https://github.com/plabayo/rama/blob/main/examples/src/roto_custom.roto)
  routes requests to both Rust and scripted endpoints and applies the layer to both.

### Newline Delimited JSON (ndjson)

- [/examples/src/http_nd_json.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_nd_json.rs) - example demonstrating how one can expose a json stream endpoint (see test of this example to see how client side works)

### Server-Sent Events (SSE)

See the [SSE chapter](./http/sse.md).

### Anti-Bot Examples

- [/examples/src/http_anti_bot_infinite_resource.rs`](https://github.com/plabayo/rama/blob/main/examples/src/http_anti_bot_infinite_resource.rs): example demonstrating how to serve an infinite resource
- [/examples/src/http_anti_bot_zip_bomb.rs`](https://github.com/plabayo/rama/blob/main/examples/src/http_anti_bot_zip_bomb.rs): example demonstrating how to serve a zip bomb

### Production-Ready Examples
- [/examples/src/http_k8s_health.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_k8s_health.rs): A production-ready Kubernetes health service
- [/examples/src/http_key_value_store.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_key_value_store.rs): A key-value store API
- [/examples/src/http_router_dir_and_api.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_router_dir_and_api.rs): A full web application with API

### ACME to get server certificates
The following examples show how you can integrate ACME into you webservices (ACME support in Rama is currently still under heavy development)
- [/examples/src/acme_http_challenge.rs](https://github.com/plabayo/rama/blob/main/examples/src/acme_http_challenge.rs): Authenticate to an acme server using a http challenge
- [/examples/src/acme_tls_challenge_using_boring.rs](https://github.com/plabayo/rama/blob/main/examples/src/acme_tls_challenge_using_boring.rs): Authenticate to an acme server using a tls challenge backed by boringssl
- [/examples/src/acme_tls_challenge_using_rustls.rs](https://github.com/plabayo/rama/blob/main/examples/src/acme_tls_challenge_using_rustls.rs): Authenticate to an acme server using a tls challenge backed by rustls

### More Examples
- [/examples/src/http_web_router.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_web_router.rs): Path-based routing, something you are probably already familiar with
- [/examples/src/http_form.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_form.rs): Form handling
- [/examples/src/http_octet_stream.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_octet_stream.rs): Binary data responses with file downloads
- [/examples/src/http_service_fs.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_service_fs.rs): Static file serving
- [/examples/src/http_service_include_dir.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_service_include_dir.rs): Embedded file serving
- [/examples/src/http_user_agent_classifier.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_user_agent_classifier.rs): Request classification
- [/examples/src/http_advanced_router.rs](https://github.com/plabayo/rama/blob/main/examples/src/http_advanced_router.rs): Advanced http router composition examples

For a real-world example, check out the [rama cli `fp` source code](https://github.com/plabayo/rama/tree/main/rama-cli/src/cmd/serve/fp), which implements a production web service for the Rama fingerprinting service.

> This example demonstrates the power of Rama's [`match_service`](https://docs.rs/rama-http/latest/rama_http/service/web/macro.match_service.html) macro for creating efficient, box-free service routers.

[`ReadSignals`]: https://ramaproxy.org/docs/rama/http/service/web/extract/datastar/struct.ReadSignals.html
