# The Rama Book

rama is a modular service framework for Rust to move and transform your
network packets. We started building rama to develop proxies. As it turns
out, in order to build a proxy you typically need both a server and a client.
You might as well be able to use either of them on their own :)

Say you want to build a reverse proxy. You want to forward requests for
`/orders` to one of your backends and serve `/health` yourself.
In rama the proxy and the health check are both
[services](./intro/services_all_the_way_down.md). You can use the same
[middleware](./intro/terminology.md) to log how long each request took
and add authentication only to `/orders`.

What if you want to decide where to forward a connection before you even
get an HTTP request? You can e.g. [inspect the TLS ClientHello](./proxies/sni.md)
and pick a backend based on the server name. The same [service model](./intro/service_stack.md)
applies all the way down to the transport layer.

For an overview of what comes with rama, see
[Batteries Included](https://ramaproxy.org/#features-table).

## Where to start

In case you're new to rama you might want to start with [Why Rama](./why_rama.md).
If you prefer to dive straight into the code, have a look at the
[examples](https://github.com/plabayo/rama/tree/main/examples#rama-examples).

- [Introduction to rama](./intro.md) walks you through building your own service stack.
- [A world of proxies](./proxies/intro.md) covers the different kinds of proxies
  and [how to operate them](./proxies/operate/intro.md).
- If you're building a [web server](./web_servers.md) or an
  [HTTP client](./http/http_clients.md), feel free to skip the proxy chapters.

You can also try out rama without writing a single line of Rust.
[Install the `rama` binary](./deploy/rama-cli.md#install) and give
`rama https://ramaproxy.org` a go.

Want to script (part of) your proxy? With [Roto](https://ramaproxy.org/docs/roto/),
a statically typed scripting language by NLnet Labs, you can do just that.
You can e.g. [route `/orders` and serve `/health`](https://ramaproxy.org/#roto)
with a single script and run it with `rama serve -f gateway.roto`.
Or [embed Roto in your Rust application](./web_servers.md#roto-middleware-and-endpoints)
and decide for yourself which services and middleware to expose to your scripts.

## Where to get help

You can find the API docs for the [latest release on docs.rs](https://docs.rs/rama/latest/rama/)
and for the [main branch on ramaproxy.org](https://ramaproxy.org/docs/rama/index.html).

Feel free to join us on [Discord](https://discord.ramaproxy.org) or in the
[rama channel on the Tokio Discord](https://discord.com/channels/500028886025895936/1349098858831024209).
Questions, bug reports and feature requests are also welcome on
[GitHub](https://github.com/plabayo/rama/issues).

In case you're looking for commercial support, development or training,
have a look at [ramaproxy.com](https://ramaproxy.com).
