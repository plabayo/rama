#!/usr/bin/env python3
"""Compare Winch, Cranelift and Pulley PAC startup and evaluation in fresh processes.

Run from anywhere: python3 scripts/bench-pac.py --runs 3 --output /tmp/pac.json
Only the Python standard library and Cargo are needed. Builds use bench profile.
"""

import argparse
import csv
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def capture(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def build(features):
    result = subprocess.run(
        ["cargo", "bench", "--locked", "-p", "rama-pac", "--bench", "pac",
         "--no-default-features", "--features", features, "--no-run",
         "--message-format=json"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE,
    )
    executable = None
    for line in result.stdout.splitlines():
        artifact = json.loads(line)
        if artifact.get("reason") == "compiler-message":
            print(artifact["message"].get("rendered", ""), file=sys.stderr, end="")
        if (artifact.get("reason") == "compiler-artifact"
                and artifact["target"]["name"] == "pac"
                and artifact.get("executable")):
            executable = artifact["executable"]
    result.check_returncode()
    if executable:
        return executable
    raise RuntimeError("Cargo did not report the PAC benchmark executable")


def measure(binary, backend, cache, mode, run):
    env = dict(os.environ)
    # Cold-start measurements expect the single representative row.
    for option in ("CACHE", "SCAN", "SERIAL", "DIRECT", "DISPATCH", "SCOPED", "TASK"):
        env.pop(f"RAMA_PAC_BENCH_{option}", None)
    env["RAMA_PAC_BENCH_BACKEND"] = "default" if backend == "winch" else backend
    if cache is not None:
        env["RAMA_PAC_BENCH_CACHE"] = str(cache)
    result = subprocess.run([binary], cwd=ROOT, env=env, text=True,
                            stdout=subprocess.PIPE, check=True, timeout=300)
    row, = csv.DictReader(io.StringIO(result.stdout))
    if row["backend"] != backend:
        raise RuntimeError(f"Expected {backend}, measured {row['backend']}")
    return {"backend": backend, "mode": mode, "run": run,
            **{key: float(value) for key, value in row.items() if key != "backend"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    metadata = {
        "os": platform.platform(), "architecture": platform.machine(),
        "rustc": capture("rustc", "--version"),
        "revision": capture("git", "rev-parse", "HEAD"),
        "dirty": bool(capture("git", "status", "--porcelain")),
    }
    if platform.system() == "Darwin":
        metadata["cpu"] = capture("sysctl", "-n", "machdep.cpu.brand_string")
    rows = []
    # Feature flags only make backends available. Select one explicitly
    # per process and rotate their order between runs.
    binary = build("js-disk-cache,js-cranelift,js-interpreter")
    backends = ["winch", "cranelift", "pulley"]
    for run in range(1, args.runs + 1):
        offset = (run - 1) % len(backends)
        for backend in backends[offset:] + backends[:offset]:
            with tempfile.TemporaryDirectory(prefix="rama-pac-bench-") as cache:
                for mode in ["disabled", "empty", "warm"]:
                    if mode == "warm" and not any(path.is_file() and path.stat().st_size
                                                  for path in Path(cache).rglob("*")):
                        raise RuntimeError("The empty-cache run did not populate its cache")
                    row = measure(binary, backend, None if mode == "disabled" else cache, mode, run)
                    rows.append(row)
                    print(f"{row['backend']} {mode} run {run}: {row['mean_us']:.1f} us/request", file=sys.stderr)
                    # Preserve every completed measurement if a later run fails.
                    args.output.write_text(json.dumps({"metadata": metadata, "results": rows}, indent=2) + "\n")
    print(args.output)


if __name__ == "__main__":
    main()
