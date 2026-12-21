"""CLI request bindings and profile checks shared by inspector and direct replays."""

import json
import os
import subprocess

from run import CLIENTS, SCENARIOS, WS, command

REPLAYS = [case for case in SCENARIOS if case.get("replay")]
GET = next(case for case in SCENARIOS if case["name"] == "get")


def check_plaintext(path, platform):
    required = {case["method"] for case in REPLAYS}
    clients = set()
    for entry in json.loads(path.read_text())["profiles"]:
        analysis = entry["analysis"]
        client = analysis["key"]["client"]
        clients.add(client)
        flows = [s["flow"]["Http"] for s in analysis["scopes"] if s["flow"]]
        if any(f["version"] != "HTTP/1.1" or f["connection"]["transport"] != "Tcp" for f in flows):
            raise ValueError(f"{client} unexpected transport in plaintext archive")
        methods = {f["method"] for f in flows if f["initiator"] == "navigate"}
        if required - methods:
            raise ValueError(f"{client} plaintext missing {required - methods}")
        if client in WS and not any(f["initiator"] == "ws" for f in flows):
            raise ValueError(f"{client} missing plaintext WebSocket")
    if clients != set(CLIENTS[platform]):
        raise ValueError(f"unexpected plaintext profiles {clients}")


def check_export(path, platform, replayed=False, h1_only=False):
    profiles = {}
    h3 = set()
    for entry in json.loads(path.read_text())["profiles"]:
        analysis = entry["analysis"]
        client = analysis["key"]["client"]
        components = analysis["components"]
        if components["h3"]:
            h3.add(client)
        if not h1_only and client != "Dalvik" and not components["h2"]:
            raise ValueError(f"{client} failed to negotiate HTTP/2")
        if not components["tls_tcp"] or (not replayed and not components["h1"]):
            raise ValueError(f"{client} missing TLS or HTTP/1.1")
        required = {case["method"] for case in SCENARIOS if case.get("replay")}
        flows = [s["flow"]["Http"] for s in analysis["scopes"] if s["flow"]]
        versions = []
        if not replayed or h1_only or client == "Dalvik":
            versions.append(("HTTP/1.1", "TlsTcp"))
        if components["h2"]:
            versions.append(("HTTP/2.0", "TlsTcp"))
        if components["h3"]:
            versions.append(("HTTP/3.0", "QuicTls"))
        for version, transport in versions:
            methods = {
                f["method"]
                for f in flows
                if f["version"] == version
                and f["initiator"] == "navigate"
                and f["connection"]["transport"] == transport
            }
            if required - methods:
                raise ValueError(f"{client} {version} missing {required - methods}")
        if (
            (not replayed or h1_only)
            and client in WS
            and not any(
                f["initiator"] == "ws" and f["connection"]["transport"] == "TlsTcp" for f in flows
            )
        ):
            raise ValueError(f"{client} missing WS")
        profiles[client] = analysis["key"]["user_agent"]
    if set(profiles) != set(CLIENTS[platform]):
        raise ValueError(f"unexpected profiles {list(profiles)}")
    return profiles, h3


def request_args(client, ua, case, *, h1, proxied):
    """Supply only caller-owned request fields, including empty uploads."""
    request = ["-H", "User-Agent: " + ua, "-X", case["method"]]
    if client == "Dalvik" or h1:
        value = "Keep-Alive" if client in ("Dalvik", "OkHttp") else "keep-alive"
        request.extend(["-H", "Connection: " + value])
        if proxied and client in ("UrlSession", "Alamofire"):
            request.extend(["-H", "Proxy-Connection: keep-alive"])
    for name, value in case.get("headers", {}).items():
        request.extend(["-H", f"{name}: {value}"])

    if case["method"] in ("DELETE", "OPTIONS"):
        if client in ("UrlSession", "Alamofire", "Dalvik"):
            request.extend(["-H", "Content-Length: 0"])
        if client == "Dalvik":
            request.extend(["-H", "Content-Type: application/x-www-form-urlencoded"])
    if "body" in case:
        # OkHttp's String.toRequestBody adds UTF-8 to a bare media type.
        content_type = case["type"]
        if client == "OkHttp" and "charset=" not in content_type:
            content_type += "; charset=utf-8"
        request.extend(["-H", "Content-Type: " + content_type, "--data=" + case["body"]])

    return request


def h3_post_variants(profile):
    # Body metadata is supplied by the caller. The three POSTs share one
    # scope but use distinct content-type encodings (RFC 9204, Appendix A).
    encodings = {
        ("StaticIndex", 46): "json",
        ("StaticIndex", 47): "form",
        ("LiteralStaticName", 44): "multipart",
    }
    variants = {}
    for scope in profile["scopes"]:
        flow = (scope.get("flow") or {}).get("Http", {})
        if flow.get("version") != "HTTP/3.0" or flow["method"] != "POST":
            continue
        for variant in scope["variants"]:
            capture = variant["capture"]
            if capture.get("level") != "Request":
                continue
            slots = {s["kind"]: s["capture"] for s in capture["slots"]}
            fields = slots["Headers"]["fields"]
            rep = next(h["representation"] for h in fields if h["name"] == "content-type")
            # Only multipart lacks a static value. Cronet inserts it into
            # the dynamic table, whose index depends on this connection.
            kind = rep["representation"]
            name = "multipart" if kind == "DynamicIndex" else encodings[kind, rep["index"]]
            if name in variants:
                raise ValueError(f"ambiguous HTTP/3 POST variant for {name}")
            variants[name] = bytes(variant["id"]).hex()
    return variants


def direct_env():
    return {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}


def replay_ws(rama, archive, origin, ua, log):
    from fixture_process import websocket_echo

    # A fresh cookie binding replaces the private values from the consent flow.
    path = next(c["path"] for c in SCENARIOS if c["name"] == "ws")
    request = [
        rama,
        f"--emulate={archive}",
        "-k",
        "--http1.1",
        "-H",
        "User-Agent: " + ua,
        "-H",
        "Cookie: probe=1",
        origin.replace("https:", "wss:") + path,
    ]
    websocket_echo(request, log, "rama", environment=direct_env())


def replay(rama, archive, origin, client, ua, cases, *options, h1=False, variants=None):
    request = [rama, f"--emulate={archive}", "-k", "--fail", *options]
    if variants or "--emulate-connection-variant" in options:
        request.extend(
            [
                "--emulate-seed",
                "01" * 32,
                "--emulate-connection-key",
                "02" * 32,
                "--emulate-request-key",
                "03" * 32,
            ]
        )

    for index, case in enumerate(cases):
        if index:
            request.append("--next")
        if variants is not None and case["method"] == "POST":
            request.extend(["--emulate-request-variant", variants[case["name"]]])
        request.extend(request_args(client, ua, case, h1=h1, proxied="--proxy" in options))
        request.append(origin + "/report")

    subprocess.run(request, check=True, env=direct_env(), stdout=subprocess.DEVNULL, timeout=60)


def compare(args, env, reference, prefix=""):
    observed = args.output / f"{prefix}observed.json"
    command(args.rama, "ua", "export", "--output", observed, env=env)
    with (args.output / f"{prefix}comparison.json").open("w") as report:
        subprocess.run(
            [
                args.rama,
                "ua",
                "compare",
                "--native-replay",
                "--allow-partial-coverage",
                reference,
                observed,
            ],
            stdout=report,
            check=True,
            timeout=60,
        )


def connection_variant(profile, protocol, native):
    # A mixed archive contains several ClientHellos. Replay the one that
    # actually negotiated this protocol instead of drawing a different recipe.
    for scope in profile["scopes"]:
        for variant in scope["variants"]:
            capture = variant["capture"]
            if capture.get("level") != "Connection":
                continue
            slots = {s["kind"]: s["capture"] for s in capture["slots"]}
            if "TcpTls" not in slots or ("Http2EarlyFrames" in slots) != (protocol == "h2"):
                continue
            if native is not None:
                from read_form import tls_read_form

                hello = native[profile["key"]["user_agent"], protocol][1]
                if tls_read_form(hello, scope) != slots["TcpTls"]:
                    continue
            return bytes(variant["id"]).hex()
    raise ValueError(f"missing {protocol} connection for {profile['key']['client']}")
