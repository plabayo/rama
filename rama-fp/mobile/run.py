"""Drive one installed probe and validate every observation before publishing it."""

import argparse
import collections
import json
import os
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).parent
IDENTITIES = json.loads((ROOT / "../../rama-cli/src/cmd/serve/fp/identities.json").read_text())
PACKAGE = IDENTITIES[os.getenv("RAMA_PROBE", "primary")]["package"]
CLIENTS = {"android": ("Dalvik", "OkHttp", "Cronet"), "ios": ("UrlSession", "Alamofire")}
WS = {"UrlSession", "Alamofire", "OkHttp"}
SCENARIOS = json.loads((ROOT / "assets/scenarios.json").read_text())


def validate(platform, receipt, expected=None, *, journey=None):
    required = collections.Counter(
        {
            (client, case["name"]): case.get("count", 1)
            for client in CLIENTS[platform]
            if journey != "h3" or client in ("Cronet", "UrlSession", "Alamofire")
            if journey != "h2" or client != "Dalvik"
            for case in SCENARIOS
            if case["name"] != "ws" or journey is None
            if case["name"] != "ws" or client in WS
        }
    )
    observed = collections.Counter()
    for row in receipt["results"]:
        client, name = row["client"], row["scenario"]
        observed[client, name] += 1
        status, protocol = row["status"], row["protocolName"]
        if name == "ws":
            if status != 101 or protocol not in ("HTTP/1.1", "HTTP/2.0", "HTTP/3.0"):
                raise ValueError(
                    f"{client} WebSocket exchange failed ({row.get('error', protocol)})"
                )
        elif journey == "h3" and protocol == "bootstrap" and status == 200:
            continue
        elif status != 200 or (
            name not in ("redirect", "cookie")
            and (protocol not in ("h1", "h2", "h3") or expected and expected != protocol)
        ):
            raise ValueError(f"{client} {name} returned {status} {row.get('error', protocol)}")
    if required != observed:
        raise ValueError(f"missing {required - observed}, unexpected {observed - required}")


def command(*args, timeout=60, **kwargs):
    return subprocess.check_output(args, timeout=timeout, text=True, **kwargs).strip()


def local(platform, target, proxy_port=None, *, quic_ca=None):
    if platform == "ios":
        sim = ["xcrun", "simctl"]
        udid = os.environ.get("UDID", "booted")
        data = command(*sim, "get_app_container", udid, PACKAGE, "data")
        path = Path(data, "Documents/receipt.json")
        path.unlink(missing_ok=True)
        env = {**os.environ, "SIMCTL_CHILD_RAMA_TARGET": target}
        if proxy_port:
            env["SIMCTL_CHILD_RAMA_PROXY_PORT"] = str(proxy_port)
        progress = path.with_name("progress.txt")
        progress.unlink(missing_ok=True)

        # A fresh simulator can finish booting well before the first app
        # launch returns. The proxy checks run before the timed direct journey.
        launched = command(
            *sim,
            "launch",
            "--terminate-running-process",
            udid,
            PACKAGE,
            env=env,
            timeout=240 if proxy_port else 60,
        )

        # simctl reports "bundle-id: pid". A simulator app is a host process.
        pid = launched.rpartition(":")[2].strip()

        def last_step():
            return progress.read_text() if progress.exists() else "before first request"

        def read():
            if path.exists():
                return path.read_text()
            if pid.isdecimal():
                try:
                    os.kill(int(pid), 0)
                except ProcessLookupError as error:
                    raise RuntimeError(f"iOS probe exited ({last_step()})") from error
            return ""
    else:
        command("adb", "shell", "am", "force-stop", PACKAGE)
        command("adb", "shell", "run-as", PACKAGE, "rm", "-f", "files/receipt.json")
        if quic_ca:
            command("bash", ROOT / "android/fixture/quic.sh", PACKAGE, quic_ca, timeout=120)
        command(
            "adb",
            "shell",
            "am",
            "start",
            *(["--activity-multiple-task", "--ez", "quic", "true"] if quic_ca else []),
            "-n",
            PACKAGE + "/org.ramaproxy.fp.MainActivity",
            "--es",
            "target",
            target,
            "--ei",
            "proxyPort",
            str(proxy_port or 0),
        )

        def read():
            return command("adb", "exec-out", "run-as", PACKAGE, "cat", "files/receipt.json")

    for _ in range(180):
        time.sleep(1)
        value = read()
        if value.startswith("{"):
            receipt = json.loads(value)
            if quic_ca:
                receipt["quic_hint"] = True
            return receipt
        if value == "Failed":
            raise RuntimeError("native probe failed")
    if platform == "ios":
        raise TimeoutError(f"no receipt from iOS ({last_step()})")
    raise TimeoutError("no receipt")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=CLIENTS)
    parser.add_argument("origin")
    parser.add_argument("output", type=Path)
    parser.add_argument("--expect", choices=("h1", "h2", "h3"))
    parser.add_argument("--browserstack", type=Path, help="APK or IPA to upload")
    args = parser.parse_args()
    url = urlsplit(args.origin)
    if (
        url.scheme not in ("http", "https")
        or not url.hostname
        or url.username
        or url.path not in ("", "/")
        or url.query
        or url.fragment
    ):
        parser.error("provide a collector origin only")
    if args.browserstack:
        from appium_runner import remote

        receipt = remote(args.platform, args.origin, args.browserstack)
    else:
        receipt = local(args.platform, args.origin)
    publish(args.platform, args.origin, args.output, receipt, args.expect, args.browserstack)


def publish(platform, origin, output, receipt, expected=None, browserstack=None, *, journey=None):
    receipt.update(
        platform=platform,
        origin=origin,
        provider="browserstack" if browserstack else "local",
    )
    output.parent.mkdir(exist_ok=True, parents=True)
    output.write_text(json.dumps(receipt, indent=2) + "\n")
    validate(platform, receipt, expected, journey=journey)
    print(platform, receipt["os"], len(receipt["results"]), "observations")


if __name__ == "__main__":
    main()
