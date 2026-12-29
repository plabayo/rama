"""Collect native profiles on the same public origins as the browser jobs."""

import base64
import html
import http.client
import json
import os
import re
import ssl
import sys
import time
from pathlib import Path

from run import local, publish

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "browserstack"))
from matrix import ENTRYPOINTS

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plaintext import plaintext_grant


ORIGIN_ATTEMPTS = 3
SESSION_ATTEMPTS = 2


def grant():
    # A reset during TLS setup precedes the device journey. Retry only the
    # read-only bootstrap on a new connection, never a denied grant.
    for attempt in range(1, ORIGIN_ATTEMPTS + 1):
        try:
            return _grant_once()
        except (ConnectionError, TimeoutError, ssl.SSLEOFError, http.client.IncompleteRead) as error:
            if attempt == ORIGIN_ATTEMPTS:
                raise
            print(f"Retrying grant after {type(error).__name__}", flush=True)
            time.sleep(attempt)


def _grant_once():
    # Only the runner sees the storage cookie. Pass the report's short-lived
    # grant to the probe without changing any library's default headers.
    conn = http.client.HTTPSConnection("fp.ramaproxy.org", timeout=20)
    try:
        cookie = os.environ["RAMA_FP_STORAGE_COOKIE"]
        conn.request("GET", "/report?h3_probe=1", headers={"Cookie": "rama-storage-auth=" + cookie})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Collector report returned HTTP {response.status}")
        page = response.read().decode()
    finally:
        conn.close()
    match = re.search(r'name="rama-fp-sites" content="([^"]+)', page)
    if not match:
        raise RuntimeError("No site probes in collector report")
    token = json.loads(html.unescape(match[1]))[0]["token"]
    # SiteTokens encodes expiry (8 bytes), authorization, origin and MAC.
    if (
        not re.fullmatch(r"[a-zA-Z0-9_-]+", token)
        or base64.urlsafe_b64decode(token + "===")[8] != 1
    ):
        raise RuntimeError("Storage grant denied")
    if os.getenv("GITHUB_ACTIONS"):
        print("::add-mask::" + token, flush=True)
    return token


def h3_outcome(receipt):
    # The TCP bootstrap serves a 200 with Alt-Svc. Only the collector's
    # protocol header proves that an actual report crossed QUIC.
    reports = [
        r["protocolName"] for r in receipt["results"] if r["scenario"] not in ("redirect", "cookie")
    ]
    if "h3" not in reports:
        return "unsupported"
    return "partial" if "bootstrap" in reports else "negotiated"


def journey(platform, output, collect, device=None, done=None, failures=None):
    token = grant()
    done = set() if done is None else done
    failures = [] if failures is None else failures
    for origin, expected in ENTRYPOINTS:
        # A replacement device session resumes after the origins already settled.
        if origin in done:
            continue
        print(platform, device, origin, flush=True)
        # BrowserStack's plaintext proxy stalls WebSocket upgrades. Run the
        # echoes over WSS there and keep both WS and WSS on direct runners.
        mode = expected if expected in ("h2", "h3") else None
        if device and origin.startswith("http:"):
            mode = "http"

        # A device's resolver or radio can miss one origin; only a repeated miss fails it.
        for attempt in range(ORIGIN_ATTEMPTS):
            if origin.startswith("http:"):
                short = plaintext_grant(os.environ["RAMA_FP_STORAGE_COOKIE"], origin)
                target = origin + "?rama-fp-http=" + short
            else:
                target = origin + "?rama-fp-site=" + token
            receipt = collect(target + ("#" + mode if mode else ""))
            protocols = sorted(
                {row["protocolName"] for row in receipt["results"] if row["protocolName"]}
            )
            print("Observed", protocols)
            if expected == "h3":
                receipt["h3"] = h3_outcome(receipt)
            path = output / (origin.split(":")[0] + "-" + (expected or "auto") + ".json")
            if device:
                receipt.update(device=device[0], os_version=device[1])
            try:
                publish(platform, origin, path, receipt, expected, device, journey=mode)
                break
            except ValueError as error:
                print(error, flush=True)
                if attempt + 1 == ORIGIN_ATTEMPTS:
                    failures.append(origin)
                else:
                    time.sleep(10)
        done.add(origin)
    if failures:
        raise RuntimeError(f"Failed origins: {failures}")


def real_devices(platform, builds, output):
    from appium_runner import check_access, connect, devices, upload

    check_access()
    phones = devices(platform)
    apps = sorted(builds.glob("*.ipa" if platform == "ios" else "*.apk"))
    if not apps:
        raise RuntimeError(f"No {platform} builds")
    for index, app in enumerate(apps):
        row = output / app.stem
        row.mkdir(parents=True, exist_ok=True)
        (row / "libraries.json").write_bytes(app.with_suffix(".json").read_bytes())
        uploaded = upload(app)
        for phone in phones if index == 0 else phones[:1]:
            done, failures = set(), []
            # A session whose app stops answering is replaced once, keeping settled origins.
            for attempt in range(SESSION_ATTEMPTS):
                try:
                    with connect(platform, *phone, uploaded) as collect:
                        journey(platform, row / phone[1], collect, phone, done, failures)
                    break
                except TimeoutError as error:
                    if attempt + 1 == SESSION_ATTEMPTS:
                        raise
                    print("Replacing device session:", error, flush=True)


if __name__ == "__main__":
    platform, output, *builds = sys.argv[1:]
    if builds:
        real_devices(platform, Path(builds[0]), Path(output))
    else:
        journey(platform, Path(output), lambda target: local(platform, target))
