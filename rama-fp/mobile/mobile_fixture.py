"""Local process, trust and database lifetimes for native fingerprint fixtures."""

import base64
import errno
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager

import fixture_process
import native_postgres
from run import ROOT, command


def local_port(*, quic=False):
    # HTTP/3 shares the TCP listener's port. Avoid picking a number that
    # already belongs to an unrelated UDP service on the runner.
    for _ in range(10):
        with socket.socket() as tcp:
            tcp.bind(("127.0.0.1", 0))
            address = tcp.getsockname()
            if quic:
                with socket.socket(type=socket.SOCK_DGRAM) as udp:
                    try:
                        udp.bind(address)
                    except OSError as error:
                        if error.errno == errno.EADDRINUSE:
                            continue
                        raise
            return address[1]
    raise RuntimeError("no common loopback port available for TCP and UDP")


@contextmanager
def collector(rama, root, env, versions, *, wire=None):
    port = local_port(quic="h3" in versions)
    addr = f"127.0.0.1:{port}"
    # The discovery and QUIC launches share one collector. Slow hosted runners
    # can still be persisting both journeys when the device publishes its receipt.
    drain_seconds = 90
    args = [
        rama,
        "serve",
        "fp",
        "--bind",
        addr,
        "--graceful",
        str(drain_seconds),
        "--http-version",
        versions or "h1",
    ]
    if versions:
        args.append("--secure")
    log = root / f"{port}.log"
    if wire is not None:
        env = dict(env, SSLKEYLOGFILE=str(root / f"{port}.keys"))
    with fixture_process.running(args, log, env, shutdown_timeout=drain_seconds + 10) as process:
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if process.poll() is not None:
                busy = "address already in use" in log.read_text().lower()
                raise RuntimeError(
                    f"collector {versions} exited, status {process.returncode}, port {port}, "
                    f"address in use={busy}"
                )
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise TimeoutError("collector did not start")
        origin = ("https" if versions else "http") + "://" + addr
        if wire is None:
            yield origin
        else:
            import packets

            with packets.record("lo0" if sys.platform == "darwin" else "lo", root, port):
                yield origin
            wire.update(packets.requests_on_wire(root, port))
        stopping = time.monotonic()
    if process.returncode:
        elapsed = time.monotonic() - stopping
        raise RuntimeError(
            f"collector {versions or 'http'} exited {process.returncode} after {elapsed:.1f}s of shutdown"
        )


def install(platform, root, ca, inspector_ca):
    """Trust the two disposable origins only in the fixture app or simulator."""
    if platform == "android":
        raw = root / "res/raw"
        raw.mkdir(parents=True)
        (raw / "local.crt").write_bytes(ca.read_bytes())
        (raw / "inspector.crt").write_bytes(inspector_ca.read_bytes())
        # This is the first APK of each library row. Cronet changes native
        # library names between releases, invalidating incremental packaging.
        subprocess.run(
            ["gradle", f"-PfixtureRes={root / 'res'}", "clean", "assembleDebug", "--stacktrace"],
            cwd=ROOT / "android",
            check=True,
            timeout=600,
        )
        command("adb", "install", "-r", ROOT / "android/build/outputs/apk/debug/RamaFP-debug.apk")
    else:
        for certificate in (ca, inspector_ca):
            command(
                "xcrun",
                "simctl",
                "keychain",
                os.environ["UDID"],
                "add-root-cert",
                certificate,
                timeout=240,
            )


def fixture_env(root):
    env = dict(os.environ)
    env.pop("SSLKEYLOGFILE", None)
    env.update(
        RAMA_TLS_KEY=base64.b64encode((root / "key.pem").read_bytes()).decode(),
        RAMA_TLS_CRT=base64.b64encode((root / "cert.pem").read_bytes()).decode(),
    )
    return env


def fresh_database(env, name):
    native_postgres.create_database(env, name)
    dsn = env["DATABASE_URL"].replace("dbname=rama_fp_capture", "dbname=" + name)
    return dict(env, DATABASE_URL=dsn, RAMA_FP_DATABASE_URL=dsn)
