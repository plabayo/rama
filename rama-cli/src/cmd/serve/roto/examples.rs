//! Every published program must have a matching case in the CLI integration suite.

use rama::roto::Example;

macro_rules! example {
    ($name:literal, $category:literal, $title:literal, $summary:literal, [$($binding:literal),+]) => {
        Example {
            name: $name,
            category: $category,
            title: $title,
            summary: $summary,
            bindings: &[$($binding),+],
            source: include_str!(concat!("../../../../tests/fixtures/roto/", $name, ".roto")),
        }
    };
}

pub(super) const EXAMPLES: &[Example<'_>] = &[
    example!(
        "gateway",
        "Load balancing",
        "Route an API to ready application servers",
        "Send orders to the less busy of two private HTTP servers. Each must answer GET `/ready` with a 2xx status to receive traffic. The gateway checks every five seconds, preserves the path and query, and sets the upstream Host to the selected address. Its own `/health` route stays available during a backend outage.",
        [
            "tcp.pool",
            "net.least_connections",
            "TcpPool.http",
            "HttpUpstream.health_check",
            "HttpUpstream.reverse_proxy",
            "HttpService.path_prefix"
        ]
    ),
    example!(
        "add_header",
        "HTTP",
        "Add a response header",
        "Set `Cache-Control: no-store` on every response. A constant prepares the header once. Try the standalone service with `curl -i http://127.0.0.1:8080/`.",
        ["http.header", "Response.set_header", "http.roto_layer"]
    ),
    example!(
        "firewall",
        "Access control",
        "Update a blocklist without restarting",
        "Revoke access while other connections stay open. Create `blocked.cidr` beside the script with one IP or CIDR per line. Start with `192.0.2.0/24`. Atomically replace the file with one containing `127.0.0.1` to block local requests.",
        [
            "net.networks_from_file",
            "Networks.watch",
            "Networks.except",
            "http.allow_clients"
        ]
    ),
    example!(
        "balance",
        "Load balancing",
        "Distribute TCP connections across two servers",
        "Put a stable address in front of two application instances. Run them on ports `9001` and `9002`, then connect to `8080`. New connections rotate across healthy instances. Rama checks TCP connectivity every ten seconds.",
        ["tcp.pool", "TcpPool", "TcpPool.health_check", "tcp.listen"]
    ),
    example!(
        "sanitize_headers",
        "HTTP",
        "Sanitize incoming headers",
        "Remove every copy of `X-Debug` and `X-Internal-User` before the handler reads the request. Try `curl -H 'X-Internal-User: admin' http://127.0.0.1:8080/`. The handler still returns `anonymous`.",
        [
            "Request.remove_header",
            "Request.get_header",
            "http.roto_layer"
        ]
    ),
    example!(
        "files",
        "HTTP",
        "Serve static files with compression",
        "Publish a documentation build or web assets without an application server. Put the files in `public/` beside the script. Request `/test.txt` on port `8080` to serve `public/test.txt`. Clients can negotiate compression.",
        [
            "http.files",
            "http.compression",
            "HttpLayer",
            "HttpService.layers"
        ]
    ),
    example!(
        "header_layers",
        "HTTP",
        "Edit fixed headers without a hook",
        "Use built-in layers for unconditional edits. Remove debug headers, internal fields and forwarding metadata from requests. Fill missing response headers and set `Cache-Control` on every reply. Try `curl -i http://127.0.0.1:8080/`.",
        [
            "http.remove_request_header",
            "http.remove_request_headers_with_prefix",
            "http.remove_forwarding_metadata",
            "http.set_response_header",
            "http.add_required_response_headers",
            "HttpService.layers"
        ]
    ),
    example!(
        "quotas",
        "Traffic control",
        "Share download bandwidth while keeping separate client quotas",
        "Let each client burst twice then refill at one request per second. Downloads share 1 MiB/s across the worker. Health probes skip the download quota. Use behind a local proxy that sets X-Forwarded-For. Place a file at `public/test.txt`.",
        [
            "net.rate",
            "Quota.burst",
            "http.rate_limit_per_client",
            "http.download",
            "net.bandwidth",
            "octets.mib",
            "Bandwidth.shared",
            "HttpListener.max_connections"
        ]
    ),
    example!(
        "sni",
        "Load balancing",
        "Share one TLS port across two applications",
        "Keep TLS certificates and private keys on the application servers. A ClientHello for `api.example` goes to port `9443`. Other valid names reach the site on `9444`. Both listeners must speak TLS. The pool passed to `serve` is the fallback. TCP probes are opt-in.",
        [
            "tcp.listen",
            "TcpListener.route_by_tls_server_name",
            "TcpListener.serve"
        ]
    ),
    example!(
        "hooks",
        "HTTP",
        "Filter requests and decorate responses",
        "Reject `/private` with a 403. For other paths, strip `X-Debug`, set `X-Gateway` and add `X-Powered-By` to the response. Try `/?name=Ada` on the standalone service.",
        [
            "http.endpoint",
            "http.roto_layer",
            "http.header",
            "Response.set_header",
            "HttpLayer",
            "Request",
            "Response"
        ]
    ),
    example!(
        "portal",
        "Access control",
        "Protect downloads behind a trusted reverse proxy",
        "Let a monitor reach `/health` while restricting `/downloads` to office networks. Only use this setup when a local proxy controls access and sets `X-Forwarded-For`. Replace the office prefixes and place files under `public/downloads/` beside the script. The prefix preserves the path and matches every method. Authorized clients can use GET or HEAD. Other methods receive 405.",
        [
            "http.router",
            "http.forwarded",
            "Forwarded.trusted_proxies",
            "http.allow_clients",
            "HttpService.path_prefix",
            "http.files"
        ]
    ),
    example!(
        "greeting",
        "HTTP",
        "Read a query parameter",
        "Visit `http://127.0.0.1:8080/?name=Ada` for a personalized greeting. Leave out `name` to see the default response.",
        [
            "http.endpoint",
            "Request.uri",
            "Uri.first_query_value",
            "http.text"
        ]
    ),
    example!(
        "ingress",
        "Load balancing",
        "Balance web and TLS traffic on separate ports",
        "Keep certificates on your backends. Port `80` favors servers with fewer active connections. Port `443` keeps a client IP on the same healthy backend within a process. Replace the private addresses and configure both upstreams to accept PROXY v2 before application data. The five-second checks test TCP connectivity only.",
        [
            "net.least_connections",
            "net.client_ip_hash",
            "TcpPool.balance_policy",
            "TcpPool.proxy_protocol_v2",
            "TcpPool.health_check"
        ]
    ),
    example!(
        "layers",
        "HTTP",
        "Stack request and response hooks",
        "Select individual hooks or a pair by name from the same file. Requests pass through `strip_debug` then `check_path`. Replies pass through `mark_public` then `no_store`. Try `curl -i http://127.0.0.1:8080/private`. The inner layer rejects this request, so the 403 skips `mark_public` and still gets the outer layer’s `Cache-Control` header.",
        [
            "http.roto_request_layer",
            "http.roto_response_layer",
            "http.roto_layer_named",
            "HttpService.layers"
        ]
    ),
    example!(
        "operations",
        "HTTP",
        "Restrict a local status service",
        "Serve one release file from `public/test.txt` without exposing its directory. Only the localhost authority is accepted. The IP endpoint has its own one-request-per-second quota. Keep this listener on loopback because clients can choose the Host header.",
        [
            "serve.ip_endpoint",
            "http.file",
            "http.rate_limit",
            "http.allow_domains",
            "HttpService.post"
        ]
    ),
    example!(
        "php",
        "HTTP",
        "Route application requests to PHP-FPM",
        "Keep health checks independent of PHP workers. Run PHP-FPM on port `9000` with `/srv/www/index.php`. Port `8081` serves `/health` locally and sends `/app` to PHP. Port `8080` shows how to send every request to the same script.",
        [
            "fastcgi.php_fpm",
            "http.body_limit",
            "octets.mib",
            "http.router",
            "HttpService.get",
            "HttpService.path_prefix"
        ]
    ),
    example!(
        "request_id",
        "HTTP",
        "Give each request an ID",
        "Try `curl -i http://127.0.0.1:8080/id/`. Trim trailing slashes before routing to `/id`. The ID in the body matches `X-Request-Id` in the reply. The layer preserves a supplied ID. To always generate a fresh one, put `http.remove_request_header(\"x-request-id\")` before `http.request_id()`.",
        [
            "http.request_id",
            "http.trim_trailing_slash",
            "http.remove_request_header",
            "Request.get_header"
        ]
    ),
    example!(
        "utilities",
        "Listeners",
        "Test IPv4 and IPv6 connectivity",
        "Diagnose address-family differences with two TCP echo listeners in one process. Send a line to `127.0.0.1` or `::1` on port `8080` and check that it comes back.",
        ["serve.echo", "Echo", "Echo.bind", "Echo.mode"]
    ),
];
