# ⌨️ `rama` binary

The `rama` binary allows you to use a lot of what `rama` has to offer without
having to code yourself. It has an HTTP client, a proxy with traffic inspection,
DNS and TLS tools, and a bunch of small services that come in handy when
testing network clients and proxies.

This page gives a short overview of what is there. The `--help` output of each
command is the place to go for all flags and details.

## Usage

```bash
rama --help
```

Every command also has its own help, e.g. `rama serve proxy --help`.

## HTTP client

`rama <URI>` (or `rama send <URI>`) is the HTTP client. If you know `curl`
you will feel at home, many of its flags work the same way. It speaks
HTTP/1.1, H2 and H3.

Some URIs open a terminal UI instead of printing the response:

- a `ws://` or `wss://` URI opens a WebSocket client, where you can send
  and receive messages;
- an RSS or Atom feed opens in a feed reader. This is detected from the response,
  so any URI serving a feed works. Write to a file with `-o` or pipe the output
  and you get the plain feed instead.

Some things it can do on top of that:

- emulate a browser with `--emulate`, using the User-Agent profiles embedded in rama;
- record the exchange to a HAR file with `--har`;
- print the equivalent `curl` command with `--curl`, without sending anything;
- select values from a JSON response with `--select-json`;
- go via an upstream proxy with `--proxy`. Without it, proxy environment variables
  and the system proxy settings are used.

### Alternative HTTP services

`rama send --location https://example.com` discovers HTTPS DNS services and
learns alternative services from response headers or HTTP/2 ALTSVC frames by
default. Advertisements are kept in memory for that command only, so a redirect
can use an alternative learned from an earlier response. No cache file is read
or written. `--no-alt-svc` disables advertisement learning and use; HTTPS DNS
discovery remains enabled.

`--http3` requires HTTP/3 directly, without an advertisement. Explicit HTTP
version flags continue to constrain selection. `rama send --http3 wss://...`
opens a WebSocket over HTTP/3 with Extended CONNECT (RFC 9220) when the server enables it; WebSockets use HTTP/3
only with `--http3`, never through alternative-service discovery. Without a
terminal on stdin and stdout, `rama send ws(s)://...` sends each input line as a
text message and prints received messages, which suits scripts and pipes.

## Proxies

`rama serve proxy` runs a forward proxy. By default it serves HTTP and SOCKS5
on the same port (`127.0.0.1:8080`), and it can serve HTTPS and MASQUE as well. Use
`--protocol` and the protocol specific bind flags to choose what runs where. See the
[MASQUE chapter](../proxies/masque.md) for HTTP/3 through MASQUE proxies, with `rama send`
and `rama serve proxy`.

### MITM proxy with web UI

Add `--mitm` to `rama serve proxy` and the proxy starts to inspect the traffic
that goes through it. You can follow it live in a web UI that is served by the
proxy itself: requests and responses, WebSocket messages, TLS details and more.
From there you can also export captures as HAR.

The proxy uses an ephemeral CA to do this. Your clients need to trust it,
which is why you can download it from the web UI or write it to a file with
`--mitm-ca-cert`. Captured data is stored encrypted and is bounded by limits
you can configure with the `--capture-*` flags.

More background can be found in the blog article about the
[proxy web GUI inspector](https://plabayo.tech/blog/rama-cli-0-5-proxy-inspector).

### Inspect capture files

`rama inspect <FILE>` opens a HAR or qlog file in a terminal viewer. Useful for
captures you made with the rama CLI or proxy, but it works for files exported
by browsers or other tools as well.

## DNS

`rama resolve <DOMAIN> [TYPE]` resolves DNS queries. Without a type it resolves
the IP addresses using happy eyeballs, the same way the HTTP client would. It
supports A, AAAA, CNAME, TXT, SVCB and HTTPS records. By default the system
resolver is used, use `--nameserver` to query specific servers instead.

## Probing

`rama probe` has a couple of commands to find out things about a server or
your own machine:

- `rama probe tls` shows the TLS capabilities of a server;
- `rama probe tcp` probes the TCP side of a server;
- `rama probe iface` lists your local network interfaces and their addresses.

## PAC

`rama pac eval` evaluates a Proxy Auto-Configuration script for one or more URIs,
so you can see which proxy a browser would pick. `rama pac generate` goes the
other way and writes a PAC script from a list of domain routes.

See the [PAC chapter](../proxies/operate/pac.md) for more about PAC in rama.

## Test and diagnostic services

`rama serve` has more than the proxy. These are small services that are useful
when you develop or test clients and proxies:

- `echo`: returns what it received. Over HTTP(S) that includes the HTTP and TLS
  details of the request, otherwise it echoes raw TCP or UDP bytes;
- `ip`: returns the IP address of the client;
- `fp`: the fingerprinting service we use to collect User-Agent profiles;
- `http-test`: endpoints for testing HTTP clients, such as compression,
  streaming, SSE, multipart and methods;
- `icap`: an ICAP echo service for REQMOD and RESPMOD;
- `fs`: serves a file, a directory or a placeholder page;
- `discard`: the RFC 863 discard service.

All of them have flags to limit rate or throughput, which is handy to mimic
slow or restricted servers. Most can run with TLS as well. With TLS, the HTTP
services also serve HTTP/3 on the UDP side of their address and advertise it
with `Alt-Svc` (port 0 gives HTTP/3 a port of its own); `--http-version` selects the versions (for example `h1,h2` or
`h3`) and `--h3-bind` another UDP address. On Windows a `[::]` bind serves
IPv6 only, over TCP and UDP alike; bind `0.0.0.0` to serve IPv4 clients.

On Unix and Windows, [replace a running worker](./handoff.md) with `rama serve --handoff`
to give requests in progress time to finish during an upgrade.

## TLS tunnels

`rama serve stunnel` runs a TLS tunnel, similar to `stunnel`. As an entry node
it encrypts outgoing connections, as an exit node it decrypts incoming TLS and
forwards the plaintext.

We use it ourselves in the [c-icap interoperability tests](https://github.com/plabayo/rama/tree/main/rama-icap/tests/oracle/c-icap),
where `rama serve stunnel exit` puts TLS in front of a plaintext c-icap server.

## Hosted services

Rama also exposes public services that are useful while developing and testing
network clients, proxies, and user-agent emulation.

The echo service, <https://ipv4.ramaproxy.org> and <https://http-test.ramaproxy.org>
speak HTTP/3 next to HTTP/1.1 and h2: browsers find it through `Alt-Svc`, and
`rama --http3 https://echo.ramaproxy.org` uses it directly.

### Echo service

<https://echo.ramaproxy.org/> accepts HTTP requests and returns information
about the TLS and HTTP request data received by the server.

```bash
curl -XPOST 'https://echo.ramaproxy.org/foo?bar=baz' \
  -H 'x-magic: 42' --data 'whatever forever'
```

The `tls_negotiated` object shows the TLS version, ALPN, cipher suite and key
exchange group used on this connection. For example, a `key_exchange_kind` of
`hybrid_post_quantum` with `X25519MLKEM768` means the handshake used both
X25519 and ML-KEM-768 for key exchange. A null group means the TLS backend
reported no group. On plain HTTP, `tls_negotiated` is null.

The echo service also supports WebSockets. The default subprotocol is `echo`;
`echo-upper` and `echo-lower` can be used to uppercase or lowercase echoed
messages.

```sh
rama wss://echo.ramaproxy.org
```

Please run your own echo service instead of using `echo.ramaproxy.org` if you
plan to send a lot of traffic.

### Fingerprinting service

The public fingerprinting service at <https://fp.ramaproxy.org/> is used by
Rama's automated User-Agent profile collection. See the
[User Agent chapter](../intro/user_agent.md) for more about HTTP and TLS
fingerprinting, emulation profiles, and the BrowserStack/fly.io sponsored
infrastructure behind it.

The report and form pages show the client’s offers alongside the negotiated
values. Tools can read the same JSON from the `rama-tls-negotiated` data block
on those pages or from `fp.tls_negotiated` in the fetch and XHR responses.
HTTP/2 exposes the server's ordered initial SETTINGS under `local_settings`
alongside the client’s early frames. The HTTP/3 report shows both endpoints’
SETTINGS. For QUIC, `quic_parameters.local` describes the server’s transport
limits and `peer` describes the client’s, including protocol defaults.
`effective_idle_timeout_ms` is the negotiated result. The HTML data blocks
`rama-h2-local-settings` and `rama-quic-parameters` expose these observations
on their respective transports. These connection diagnostics are omitted from
stored fingerprint profiles.

In a custom service or relay, enable `set_observe_local_settings(true)` on
the HTTP/2 builder and read `LocalH2Settings` from the connection extensions.
For QUIC, enable `TransportConfig::set_observe_handshake_parameters(true)`
on each endpoint you want to observe and read `QuicHandshakeParameters` after
the handshake. Both options work independently of first-flight capture. A
relay can read each leg separately, with `local` referring to its own
endpoint on that leg.

## Install

For a prebuilt CLI, choose a [binary installation](#pre-built-binaries).
To try changes on `main` before the next release, [build from source](#build-from-source).

### Cargo

```sh
cargo install --locked rama-cli@0.5.0
```

This will install `rama-cli` from source and make it available
under your cargo _bin_ folder as `rama`. In case you want to install
a pre-built binary when available for your platform you can do so
using [`cargo binstall`](https://github.com/cargo-bins/cargo-binstall):

```sh
cargo binstall rama-cli@0.5.0
```

### Pre-Built Binaries

#### MacOS

On MacOS you can also install the `rama` binary using [HomeBrew](https://brew.sh/):

```
brew install plabayo/rama/rama
```

> Contributions to the homebrew distributions can be made via
> <https://github.com/plabayo/homebrew-rama>.

#### Windows

On windows you can install and update the rama CLI tool using `winget`:

```
winget install Plabayo.Rama
```

See the `winget` docs on how to uninstall, update and do anything else
that this tool offers you.

#### Linux (Snap)

On Ubuntu and other Linux distributions with [snapd](https://snapcraft.io/docs/installing-snapd)
you can install [Rama](https://snapcraft.io/rama) on amd64 and arm64.

```sh
sudo snap install rama
rama --version
```

The snap updates automatically. To check for updates now, run `sudo snap refresh rama`.

The snap uses strict confinement. It can connect to the network and listen for
connections. For certificates and configuration files, use a non-hidden directory
in your home directory. If you need access to hidden files or system paths,
use the archive installation below.

#### Unix

To install the release archive directly, use `curl`

```
curl -fsSL https://raw.githubusercontent.com/plabayo/rama/main/rama-cli/scripts/install.sh | bash
```

or `wget`:

```
wget -qO- https://raw.githubusercontent.com/plabayo/rama/main/rama-cli/scripts/install.sh | bash
```

By default the script installs the latest stable release. It also supports
opting in to pre-releases or pinning a specific version:

```
curl -fsSL https://raw.githubusercontent.com/plabayo/rama/main/rama-cli/scripts/install.sh | bash -s -- --pre
curl -fsSL https://raw.githubusercontent.com/plabayo/rama/main/rama-cli/scripts/install.sh | bash -s -- --version 0.5.0
```

### Build from source

Use `--edge` to try the latest commit on `main`. Use `--from-source` to
compile the same release the installer would otherwise download. Both use
`cargo install --locked` and can take several minutes on the first build.

#### macOS and Linux

Install [Rust and Cargo](https://rustup.rs/) (Rust 1.101 or newer for
`main`). Rama builds BoringSSL locally, so you also need a C/C++ toolchain,
CMake and libclang.

- On macOS, install the Xcode Command Line Tools with `xcode-select --install`,
  then run `brew install cmake jq` if you use Homebrew.
- On Debian or Ubuntu, run
  `sudo apt install build-essential cmake clang libclang-dev curl jq`.

Choose one of these commands. Only automatic release selection needs `jq`.

```sh
installer=https://raw.githubusercontent.com/plabayo/rama/main/rama-cli/scripts/install.sh

# Latest main branch
curl -fsSL "$installer" | bash -s -- --edge

# Latest stable release
curl -fsSL "$installer" | bash -s -- --from-source

# Latest release including prereleases
curl -fsSL "$installer" | bash -s -- --from-source --pre

# Specific release
curl -fsSL "$installer" | bash -s -- --from-source --version 0.5.0
```

Rerun the same command to update. The script reuses build files in
`$XDG_CACHE_HOME/rama-cli/target` (default `~/.cache/rama-cli/target`)
unless you set `CARGO_TARGET_DIR`. You can remove the cache to reclaim space.

Cargo installs into `~/.cargo/bin` by default without `sudo`. If you already
installed a binary in `/usr/local/bin`, check `command -v rama` or run
`~/.cargo/bin/rama --version` directly.

#### Windows source builds

1. Install [Visual Studio Build Tools](https://rust-lang.github.io/rustup/installation/windows-msvc.html)
   with **Desktop development with C++**, including the Windows SDK.
2. Install [Rust](https://rustup.rs/) with the default MSVC toolchain.
3. Install [CMake](https://cmake.org/download/), [LLVM with libclang](https://rust-lang.github.io/rust-bindgen/requirements.html#windows)
   and, for x64, [NASM](https://www.nasm.us/). Add CMake and NASM to
   `PATH` and open a new PowerShell window.

Set `LIBCLANG_PATH` to the directory containing `libclang.dll` and build
directly with Cargo. No Bash installer is needed.

```powershell
$env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
cargo install --locked --git https://github.com/plabayo/rama --branch main rama-cli
& "$HOME\.cargo\bin\rama.exe" --version
```

For a release, replace `--branch main` with a tag such as `--tag rama-0.5.0`.
Use `Get-Command rama -All` to check which copy PowerShell finds first.

## Docker

The `rama` "cli" is also available as a docker image:

> <https://hub.docker.com/r/glendc/rama>

```
docker pull glendc/rama:latest
docker run --rm glendc/rama:latest example.com
```

## Code Signing

### Windows

Free code signing for the windows (rama CLI) binary is provided by [SignPath.io](https://about.signpath.io/),
certificate by [SignPath Foundation](https://signpath.org/).

- Authors: [Glen De Cauwsemaecker (@glendc)](https://www.glendc.com/)

### MacOS

The MacOS Binary of rama CLI is signed by the Plabayo organisation via the official
Apple-provided tooling.

## Privacy

The Rama CLI tool collects no data of the user or sends anything to any of our servers.
It is a tool fully under your control. The full open source code
can be found without compromises on [our GitHub repository](https://github.com/plabayo/rama/).
