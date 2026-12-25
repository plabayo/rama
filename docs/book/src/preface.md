# The Rama Book

rama is a modular service framework for Rust to move and transform your
network packets. We started building rama to develop proxies. As it turns
out, in order to build a proxy you typically need both a server and a client.
You might as well be able to use either of them on their own :)

In rama it's [services all the way down](./intro/services_all_the_way_down.md).
Whether you're dealing with a TCP connection or an HTTP request, you can
compose [services and middleware](./intro/service_stack.md) in much the same
way. Which [layers of the network stack](./intro/network_layers.md)
you want to work with is entirely up to you.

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

You can also script (part of) your network service using
[Roto](https://ramaproxy.org/docs/roto/), a statically typed scripting
language by NLnet Labs. With the [`rama` binary](./deploy/rama-cli.md)
you can [build an entire proxy](https://ramaproxy.org/#roto) without writing
a single line of Rust. Or you can
[embed Roto in your Rust application](./web_servers.md#roto-middleware-and-endpoints)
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
