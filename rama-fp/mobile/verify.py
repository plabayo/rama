"""Exercise the installed SDKs, export and replay in private browser test fixtures."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from run import CLIENTS, PACKAGE, ROOT, WS, command, local, publish

sys.path.insert(0, str(ROOT.parents[1] / "examples/tests/browser_profile"))
import fixture_process
import fixture_tls
import native_postgres
from mobile_fixture import (
    collector,
    fixture_env,
    fresh_database,
    install,
    local_port,
)
from native_replay import (
    GET,
    REPLAYS,
    check_export,
    check_plaintext,
    compare,
    connection_variant,
    h3_post_variants,
    replay,
    replay_ws,
)


def proxy_diagnostics(snapshot, seen, target, replays):
    """Keep the inspector timeline, excluding raw URLs, headers and credentials."""
    connections = []
    for c in snapshot["connections"]:
        row = {k: c[k] for k in ("id", "started_at", "active", "request_count")}
        row["previously_exported"] = c["id"] in seen
        connections.append(row)

    endpoint = urlsplit(target).netloc
    requests = []
    for x in snapshot["exchanges"]:
        ua = x["user_agent"] or ""
        client = next(
            (name for name in ("Dalvik", "okhttp", "Alamofire", "CFNetwork") if name + "/" in ua),
            "other" if ua else "missing",
        )
        row = {
            k: x[k] for k in ("connection_id", "started_at", "protocol", "http_version", "status")
        }
        row.update(
            client=client,
            method=x["method"] if x["method"] in ("GET", "CONNECT") else "other",
            fixture=x["endpoint"] == endpoint,
            report=x["url"] in ("/report", target + "/report"),
        )
        requests.append(row)
    return {"replay_started": replays, "connections": connections, "requests": requests}


class IOSProxyTimeout(ValueError):
    """The simulator returned only successful GETs and native request timeouts."""


def check_proxy_gets(platform, rows):
    expected = set(CLIENTS[platform]) - {"Cronet"}
    if len(rows) == len(expected) and {r["client"] for r in rows} == expected:
        failed = [r for r in rows if r["status"] != 200]
        if not failed:
            return
        if platform == "ios" and len(failed) < len(rows) and all(
            r.get("scenario") == "get"
            and r["status"] == 0
            and r.get("error") == "NSURLErrorDomain -1001"
            for r in failed
        ):
            raise IOSProxyTimeout(f"native proxy GET timed out {rows}")
    raise ValueError(f"native proxy GET failed {rows}")


def capture_proxy(args, root, ca):
    # A timed-out request may still reach the inspector. Start a fresh process
    # so a late connection cannot enter the next comparison.
    try:
        capture_proxy_once(args, root, ca)
    except IOSProxyTimeout as error:
        print(f"{error}. Retrying once with a fresh inspector.", file=sys.stderr)
        capture_proxy_once(args, root, ca, suffix="-retry")


def capture_proxy_once(args, root, ca, suffix=""):
    """Collect fresh native HTTP and HTTPS GETs per proxy-capable SDK, outside the direct database."""
    port = local_port()
    log = root / f"inspector{suffix}.log"
    inspector_ca = root / f"inspector{suffix}.pem"
    cmd = [
        args.rama,
        "serve",
        "proxy",
        "--bind",
        f"127.0.0.1:{port}",
        "--mitm=127.0.0.1:0",
        "--inspect-json",
        "--mitm-ca-cert",
        inspector_ca,
    ]
    env = fixture_env(root)
    env.pop("DATABASE_URL", None)
    env.pop("RAMA_FP_DATABASE_URL", None)

    with fixture_process.running(cmd, log, env) as proxy:
        try:
            fixture_process.wait_ready(
                proxy, log, lambda text: "rama.inspector.ready" in text, timeout=120
            )
        except (RuntimeError, TimeoutError) as error:
            # The inspector prints a bearer token. Report startup milestones
            # without copying credentials into the job log or artifacts.
            raise RuntimeError(
                f"inspector startup failed (exit={proxy.poll()}, CA={inspector_ca.exists()}, "
                f"log bytes={log.stat().st_size})"
            ) from error
        ready = next(
            json.loads(line)
            for line in log.read_text().splitlines()
            if "rama.inspector.ready" in line
        )
        install(args.platform, root, ca, inspector_ca)

        def fetch(path):
            request = Request(
                ready["api_url"] + path,
                headers={"Authorization": "Bearer " + ready["authorization"]["token"]},
            )
            with urlopen(request, timeout=15) as result:
                return result.read()

        seen = set()

        def export(path):
            snapshot = json.loads(fetch("/captures"))
            ids = {c["id"] for c in snapshot["connections"] if c["request_count"]} - seen
            if len(ids) != len(expected):
                details = proxy_diagnostics(snapshot, seen, target, replays)
                path.with_suffix(".diagnostics.json").write_text(
                    json.dumps(details, indent=2) + "\n"
                )
                raise ValueError(
                    f"{path.stem}: expected {len(expected)} fresh connections, got {len(ids)} "
                    f"(ids {sorted(ids)}). See {path.stem}.diagnostics.json"
                )
            seen.update(ids)
            path.write_bytes(
                fetch("/profiles.json?connection_ids=" + ",".join(map(str, sorted(ids))))
            )

        # A proxy cannot infer the initiator from /report. Compare both trips
        # through the same inspector and export disjoint connection selections.
        expected = set(CLIENTS[args.platform]) - {"Cronet"}
        for label, versions in (("http", ""), ("https", "h1,h2")):
            reference = args.output / f"proxy-{label}.json"
            observed = args.output / f"proxy-{label}-observed.json"
            with collector(args.rama, root, env, versions) as origin:
                target = (
                    origin
                    if args.platform == "android"
                    else origin.replace("127.0.0.1", "localhost")
                )
                replays = {}
                rows = local(args.platform, target, proxy_port=port)["results"]
                check_proxy_gets(args.platform, rows)
                export(reference)

                profiles = [p["analysis"] for p in json.loads(reference.read_text())["profiles"]]
                if {
                    p["key"]["client"]
                    for p in profiles
                    if bool(p["components"]["tls_tcp"]) == bool(versions)
                } != expected:
                    raise ValueError(f"incomplete native proxy {label} capture")
                for profile in profiles:
                    key = profile["key"]
                    replays[key["client"]] = datetime.now().astimezone().isoformat()
                    replay(
                        args.rama,
                        reference,
                        target,
                        key["client"],
                        key["user_agent"],
                        [GET],
                        "--proxy",
                        f"http://127.0.0.1:{port}",
                        h1=not versions,
                    )
                export(observed)

            with (args.output / f"proxy-{label}-comparison.json").open("w") as report:
                subprocess.run(
                    [args.rama, "ua", "compare", "--native-replay", reference, observed],
                    stdout=report,
                    check=True,
                    timeout=60,
                )


def capture_direct(args, root, env, native):
    """Use one origin per negotiation policy. Only discovery shares the QUIC origin."""
    for name, versions in [("http", ""), ("https", "h1"), ("auto", "h1,h2"), ("quic", "h1,h2,h3")]:
        wire = native if name in ("https", "auto") else None
        with collector(args.rama, root, env, versions, wire=wire) as origin:
            # The emulator routes this alias to host loopback, including UDP.
            if args.platform == "android":
                origin = origin.replace("127.0.0.1", "10.0.2.2")
            runs = ["discovery", name] if name == "quic" else [name]
            for run in runs:
                print(f"Capturing {args.platform} {run}", flush=True)
                quic_ca = root / "ca.pem" if run == "quic" and args.platform == "android" else None
                try:
                    receipt = local(args.platform, origin, quic_ca=quic_ca)
                finally:
                    if quic_ca:
                        command("adb", "shell", "am", "force-stop", PACKAGE)
                publish(args.platform, origin, args.output / f"{run}.json", receipt)

        # Keep the isolated plaintext observations separate from TLS captures.
        if name == "http":
            plaintext = args.output / "mobile-http.json"
            command(args.rama, "ua", "export", "--output", plaintext, env=env)
            check_plaintext(plaintext, args.platform)

        # Snapshot before recording H2. A single-version profile deliberately
        # narrows ALPN, which the shared native replay comparison accounts for.
        if name == "https":
            command(
                args.rama, "ua", "export", "--output", args.output / "h1-reference.json", env=env
            )

    reference = args.output / "reference.json"
    command(args.rama, "ua", "export", "--output", reference, env=env)
    return check_export(reference, args.platform)


def replay_direct(args, root, db, profiles, h3, native, played, *, h1_only):
    """Keep HTTP/1-only and negotiated replays in separate databases."""
    prefix = "h1-" if h1_only else ""
    source = args.output / f"{prefix}reference.json"
    inspected = json.loads(command(args.rama, "ua", "view", "--json", source))
    by_client = {p["key"]["client"]: p for p in inspected["profiles"]}

    versions = "h1" if h1_only else "h1,h2"
    with collector(args.rama, root, db, versions, wire=played) as origin:
        for client, ua in profiles.items():
            protocol = "h1" if h1_only or client == "Dalvik" else "h2"
            variant = connection_variant(by_client[client], protocol, native)
            replay(
                args.rama,
                source,
                origin,
                client,
                ua,
                REPLAYS,
                "--emulate-connection-variant",
                variant,
                h1=protocol == "h1",
            )

            if h1_only and client in WS:
                replay_ws(args.rama, source, origin, ua, root / f"{client}.ws.log")

    # Preserve the journey order on a single QUIC connection for QPACK.
    if not h1_only and h3:
        with collector(args.rama, root, db, "h1,h2,h3") as origin:
            for client in sorted(h3):
                replay(
                    args.rama,
                    source,
                    origin,
                    client,
                    profiles[client],
                    REPLAYS,
                    "--http3",
                    "--emulate-connection-bootstrap",
                    variants=h3_post_variants(by_client[client]),
                )

    compare(args, db, source, prefix)
    _, negotiated = check_export(
        args.output / f"{prefix}observed.json", args.platform, replayed=True, h1_only=h1_only
    )
    if not h1_only and h3 != negotiated:
        raise ValueError(f"HTTP/3 clients changed from {h3} to {negotiated}")


def verify(args, root):
    env = fixture_env(root)
    native, played = ({}, {}) if args.wire else (None, None)
    profiles, h3 = capture_direct(args, root, env, native)
    print("HTTP/3 captured", sorted(h3), "TCP only", sorted(set(profiles) - h3))
    if args.platform == "android" and "Cronet" not in h3:
        raise ValueError("Cronet failed to negotiate HTTP/3")
    if args.platform == "ios" and not h3:
        raise ValueError("neither iOS client negotiated HTTP/3 after Alt-Svc discovery")

    libraries = args.output / "libraries.json"
    if libraries.exists():
        for name, version in json.loads(libraries.read_text()).items():
            # Cronet's Maven coordinate omits Chromium's zero minor component.
            if name == "cronet":
                version = version.replace(".", ".0.", 1)
            token = f"{name}/{version}"
            ua = next(ua for client, ua in profiles.items() if client.lower() == name)
            if token not in ua.lower().rstrip(")").split():
                raise ValueError(f"expected {token} in the captured User-Agent")

    for name in ("rama_fp_http1", "rama_fp_replay"):
        db = fresh_database(env, name)
        replay_direct(args, root, db, profiles, h3, native, played, h1_only=name == "rama_fp_http1")

    if args.wire:
        import packets

        packets.compare(native, played, profiles, args.output / "wire-comparison.json", REPLAYS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=CLIENTS)
    parser.add_argument("output", type=Path)
    parser.add_argument("--rama", default="target/debug/rama")
    parser.add_argument(
        "--wire", action="store_true", help="compare TLS and ordered request headers on loopback"
    )
    parser.add_argument("--fixture", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.fixture:
        if not os.environ.get("RAMA_BROWSER_TEST_PG_NATIVE"):
            parser.error("requires isolated database")
        verify(args, args.fixture)
        return
    with tempfile.TemporaryDirectory(prefix="mobile-wire-") as work:
        root = Path(work)
        addresses = ["10.0.2.2"] if args.platform == "android" else []
        _, _, ca, _ = fixture_tls.fixture_certificate(root, addresses=addresses)
        args.output.mkdir(parents=True, exist_ok=True)
        capture_proxy(args, root, ca)
        check = [sys.executable, __file__, *sys.argv[1:], "--fixture", work]
        sys.exit(native_postgres.run(check, timeout=900))


if __name__ == "__main__":
    main()
