"""Run every installed iOS runtime without leaving an unbounded simctl process."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def simctl(*arguments, timeout=120, capture=False):
    print("simctl " + " ".join(arguments), flush=True)
    return subprocess.run(
        ["xcrun", "simctl", *arguments], check=True, timeout=timeout,
        capture_output=capture, text=True,
    ).stdout


def simctl_listing(*arguments):
    # A fresh runner starts CoreSimulator on the first listing, which can stall for minutes.
    for attempt in range(1, 4):
        try:
            return json.loads(simctl("list", *arguments, "--json", timeout=300, capture=True))
        except subprocess.TimeoutExpired:
            if attempt == 3:
                raise
            print(f"simctl list {' '.join(arguments)} stalled; retrying", flush=True)


def devices_by_runtime(devices, runtimes):
    versions = {runtime["identifier"]: runtime["version"] for runtime in runtimes
                if runtime.get("isAvailable") and ".iOS-" in runtime["identifier"]}
    selected = []
    for runtime, version in versions.items():
        iphones = [device for device in devices.get(runtime, [])
                   if device.get("isAvailable") and device["name"].startswith("iPhone")]
        if iphones:
            selected.append((version, [device["udid"] for device in iphones[:2]]))
    if not selected:
        raise RuntimeError("no available iPhone simulator runtimes")
    return selected


def transition(command, udid, expected):
    for attempt in range(2):
        try:
            simctl(command, udid)
            return
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
            # simctl can hang after CoreSimulator has completed the transition.
            # Accept only the requested device's observed terminal state.
            devices = json.loads(simctl("list", "devices", "--json", capture=True))["devices"]
            if any(device["udid"] == udid and device["state"] == expected
                   for group in devices.values() for device in group):
                return
            if attempt:
                raise


# A first boot migrates data for minutes on a hosted runner, and Safari accepts automation
# only some minutes after that; restarting a simulator in that state starts it over.
BOOTSTATUS_TIMEOUT = 600
SAFARI_READY_TIMEOUT = 600


def probe_safari(version, timeout=SAFARI_READY_TIMEOUT):
    """Wait for an automation session, not just a booted OS or a launched app.

    Run in a child process: the parent also bounds blocked WebDriver commands.
    No capture origin is visited, so readiness retries cannot hide flow failures.
    """
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from selenium.common.exceptions import WebDriverException
    from urllib3.exceptions import HTTPError as TransportError
    from browser_automation.drivers import device_session

    deadline = time.monotonic() + timeout
    attempt = 0
    while True:
        attempt += 1
        try:
            with device_session("ios-simulator", version) as driver:
                driver.set_page_load_timeout(30)
                driver.get("about:blank")
                if driver.execute_script("return document.readyState") != "complete":
                    raise WebDriverException("Safari document is not ready")
            print(f"READY iOS {version}: Safari probe {attempt}", flush=True)
            return
        except (WebDriverException, TransportError) as error:
            # The driver runs on this host and no capture origin was visited: its own
            # message names what the simulator is still missing.
            reason = " ".join(str(getattr(error, "msg", None) or "").split())[:200]
            print(f"WAIT iOS {version}: Safari probe {attempt}: {type(error).__name__}"
                  + (": " + reason if reason else ""), flush=True)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Safari automation did not become ready") from None
            time.sleep(min(10, remaining))


def run_bounded(arguments, timeout, env=None):
    """Bound the child and its driver processes, including a blocked probe/quit."""
    with subprocess.Popen(arguments, start_new_session=True, env=env) as process:
        try:
            returncode = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
        if returncode:
            raise subprocess.CalledProcessError(returncode, arguments)


def run_device(version, udids, output):
    udid = udids[0]
    output.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    receipt = {"version": version, "udid": udid, "status": "failed",
               "failure_stage": None, "error_type": None, "shutdown_error": None,
               "bootstatus_timed_out": False}
    stage = "boot"
    try:
        # A wedged Safari can survive a reboot. Spend the existing second
        # attempt on a different iPhone on the same runtime when available.
        for startup_attempt, udid in enumerate((udids[0], udids[-1])):
            receipt["udid"] = udid
            environment = {**os.environ, "RAMA_FP_IOS_SIMULATOR_UDID": udid}
            receipt["startup_attempts"] = startup_attempt + 1
            stage = "boot"
            transition("boot", udid, "Booted")
            stage = "bootstatus"
            try:
                simctl("bootstatus", udid, "-b", timeout=BOOTSTATUS_TIMEOUT)
            except subprocess.TimeoutExpired:
                receipt["bootstatus_timed_out"] = True
                # The status client can stall without output. Require this device
                # to report Booted, then let the bounded Safari
                # probe below establish readiness before any capture journey runs.
                devices = json.loads(simctl("list", "devices", "--json", capture=True))["devices"]
                if not any(device["udid"] == udid and device["state"] == "Booted"
                           for group in devices.values() for device in group):
                    raise
                print(f"WAIT iOS {version}: bootstatus timed out; checking Safari readiness",
                      flush=True)
            stage = "safari_ready"
            try:
                run_bounded(
                    [sys.executable, str(Path(__file__).resolve()), "--probe-safari", version],
                    # A session start begun just before the deadline takes over two minutes.
                    timeout=SAFARI_READY_TIMEOUT + 150, env=environment,
                )
                break
            except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
                if startup_attempt:
                    raise
                print(f"RESTART iOS {version}: Safari readiness probe failed", flush=True)
                stage = "shutdown"
                transition("shutdown", udid, "Shutdown")
        stage = "journeys"
        run_bounded(
            [sys.executable, str(Path(__file__).with_name("main.py")),
             "--output", str(output / ("ios-" + version)),
             "--device", "ios-simulator:" + version, "--defer-h3-gate"],
            timeout=1200, env=environment,
        )
        receipt["status"] = "passed"
    except Exception as error:
        receipt.update(failure_stage=stage, error_type=type(error).__name__)
        raise
    finally:
        try:
            transition("shutdown", udid, "Shutdown")
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
            receipt["shutdown_error"] = type(error).__name__
            # A cleanup fault must fail a successful run without replacing the
            # original startup/journey fault when both failed.
            if receipt["failure_stage"] is None:
                receipt.update(status="failed", failure_stage="shutdown",
                               error_type=type(error).__name__)
                raise
        finally:
            receipt["elapsed_seconds"] = round(time.monotonic() - started, 3)
            (output / ("ios-" + version + "-simulator.json")).write_text(
                json.dumps(receipt, indent=2) + "\n"
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--probe-safari", metavar="VERSION", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.probe_safari:
        probe_safari(args.probe_safari)
        return 0
    if args.output is None:
        parser.error("output is required")
    devices = simctl_listing("devices", "available")["devices"]
    runtimes = simctl_listing("runtimes")["runtimes"]
    failed = False
    journeys = []
    for version, udids in devices_by_runtime(devices, runtimes):
        journeys.append(str(args.output / ("ios-" + version)))
        try:
            run_device(version, udids, args.output)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
            print(f"FAILED iOS {version}: {error}", file=sys.stderr, flush=True)
            failed = True
    # One runtime missing its Alt-Svc switch is that Safari's timing; all of them is the origin.
    try:
        run_bounded(
            [sys.executable, str(Path(__file__).with_name("main.py")),
             "--h3-gate", *journeys],
            timeout=60,
        )
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
        failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
