[Preface](./preface.md)

# Introduction

- [Why Rama](./why_rama.md)
- [Built with Rust](./rust.md)
- [Do It Yourself](./diy.md)

# Rama 101

- [`rama` crate](./crate.md)
  - [Feature flags](./feature_flags.md)
- [Intro to `rama`](./intro.md)
    - [Services all the way down](./intro/services_all_the_way_down.md)
    - [Service Stack](./intro/service_stack.md)
    - [Middlewares and Leaf Services](./intro/terminology.md)
    - [Network Layers](./intro/network_layers.md)
    - [Limits: concurrency, rate & bandwidth](./intro/limits.md)
    - [Graceful scopes](./intro/graceful.md)
    - [Service Branches](./intro/service_branches.md)
    - [State](./intro/state.md)
    - [Modular](./intro/modular.md)
    - [Dynamic Dispatch](./intro/dynamic_dispatch.md)
    - [Errors](./intro/errors.md)
    - [Zen of Services](./intro/service_zen.md)
    - [Telemetry](./intro/telemetry.md)
    - [User Agent](./intro/user_agent.md)
        - [User Agent Emulation](./intro/user_agent_emulation.md)
        - [Capturing your own profiles](./intro/user_agent_capture.md)
    - [Patterns used inside rama](./intro/patterns.md)

# Transport and Protocols

- [Transport Protocols](./transport.md)
  - [QUIC](./quic.md)
- [TLS and certificates](./tls.md)
- [dns](./dns.md)
- [Apple XPC](./xpc.md)

# Intro to HTTP

- [Web Servers](./web_servers.md)
- [Http Clients](./http/http_clients.md)
  - [Early data and HTTP 425](./http/early_data.md)
- [HTTP/3](./http/http3.md)
- [gRPC](./http/grpc.md)
  - [ttRPC](./http/ttrpc.md)
- [Server-Sent Events (SSE)](./http/sse.md)
- [Declarative Partial Updates](./http/declarative_partial_updates.md)
- [WebSockets (WS)](./http/ws.md)
- [HTTP request files](./http/files.md)
- [HTTP Archive format (HAR)](./http/har.md)
- [RSS and Atom Feeds](./http/rss.md)
- [Binary Bodies and Multipart Uploads](./http/multipart.md)

# Intro to Proxies

- [A world of Proxies](./proxies/intro.md)
    - [Bridges](./proxies/bridge.md)
    - [Reverse proxies](./proxies/reverse.md)
    - [TLS Termination proxies](./proxies/tls.md)
    - [HTTP(S) proxies](./proxies/http.md)
    - [ICAP](./proxies/icap.md)
    - [SOCKS5 proxies](./proxies/socks5.md)
    - [MASQUE proxies](./proxies/masque.md)
    - [SNI proxies](./proxies/sni.md)
    - [Network proxies](./proxies/network.md)
    - [Transparent proxies](./proxies/transparent.md)
    - [MITM proxies](./proxies/mitm.md)
    - [QUIC MITM across changing flows](./proxies/quic_migration.md)
    - [Distortion proxies](./proxies/distort.md)
    - [HaProxy (PROXY protocol)](./proxies/haproxy.md)
- [Protocol Inspection](./proxies/protocol_inspection.md)
- [Operate Proxies](./proxies/operate/intro.md)
  - [Application Proxies](./proxies/operate/app.md)
  - [System Proxies](./proxies/operate/system.md)
  - [Proxy Auto Configuration](./proxies/operate/pac.md)
    - [PAC runtimes and performance](./proxies/operate/pac_runtime.md)
  - [Transparent Proxies](./proxies/operate/transparent.md)
    - [Operating Transparent Proxies on macOS](./proxies/operate/transparent/macos.md)
    - [Operating Transparent Proxies on Windows](./proxies/operate/transparent/windows.md)
  - [Proxies and VPNs](./proxies/operate/proxies_and_vpns.md)

# Gateways

- [Gateway](./gateway/intro.md)
  - [FastCGI](./gateway/fastcgi.md)

# Data and scripting

- [Streaming JSON](./json.md)
- [Embedded JavaScript](./js.md)
- [Inspection](./inspect.md)

# Deploy

- [Overview of deploying options](./deploy/overview.md)
- [⌨️ `rama` binary](./deploy/rama-cli.md)
- [Graceful process replacement](./deploy/handoff.md)
  - [Supervising a handoff](./deploy/handoff-supervisor.md)

# Appendices

- [Ecosystem](./ecosystem.md)
- [dial9](./dial9.md)
- [Netstack.FM⁠®](./netstackfm.md)
- [FAQ](./faq.md)
- [Sponsor](./sponsor.md)
