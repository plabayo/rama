"""Local release-mode proxy exercise. Requires h2load and openssl on PATH.

Build with cargo build --release -p rama-cli, then run
python3 scripts/bench/roto_gateway.py --seconds 10 --output load.json
Each case uses the same worker and two loopback origins. Results include
client, proxy and origin scheduling on one machine.
"""

import argparse
from collections import Counter
import contextlib
import http.client
import json
import math
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


def addresses(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [f"127.0.0.1:{sock.getsockname()[1]}" for sock in sockets]


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def wait_ready(process, address, count):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"server exited with {process.returncode}")
        conn = http.client.HTTPConnection(address, timeout=1)
        try:
            conn.request("GET", "/")
            metrics = conn.getresponse().read().decode()
            if len(re.findall(r"^rama_backend_ready\{.*\} 1$", metrics, re.M)) == count:
                return
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
        time.sleep(0.02)
    raise RuntimeError(f"expected {count} ready origins")


def measure(args, root, name, url, *, upload=False, outage=None):
    secure = url.startswith("https:")
    command = [
        "h2load", "-D", f"{args.seconds}s", "-c", str(args.clients),
        "-m", "4" if secure else "1", "--log-file=load.tsv",
    ]
    if upload:
        command.extend(["-d", "upload.txt"])
    if not secure:
        command.append("--h1")
    log = root / "load.tsv"
    log.unlink(missing_ok=True)
    with subprocess.Popen(command + [url], cwd=root, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as child:
        try:
            if outage:
                time.sleep(args.seconds / 3)
                outage()
            output = child.communicate(timeout=args.seconds + 20)[0]
        finally:
            stop(child)
        if child.returncode:
            raise RuntimeError(output)
    if secure and "Application protocol: h2" not in output:
        raise RuntimeError(f"expected HTTP/2\n{output}")

    codes = Counter()
    timings = []
    with log.open() as rows:
        for line in rows:
            _, status, elapsed, *_ = line.split()
            codes[status] += 1
            if status.startswith("2"):
                timings.append(int(elapsed))
    if not timings:
        raise RuntimeError(f"{codes}\n{output}")
    timings.sort()
    result = {
        "case": name,
        "success_per_second": round(len(timings) / args.seconds, 1),
        "status": dict(codes),
        "success_us": {f"p{p}": timings[math.ceil(len(timings) * p / 100) - 1]
                       for p in (50, 95, 99)},
    }
    if url.endswith("/asset"):
        result["completed_mib_per_second"] = len(timings) / (4 * args.seconds)
    print(json.dumps(result), flush=True)
    return result


def exercise(args, root, stack):
    a, b, clear, tls, relay, monitor, limited, hooked = addresses(8)
    (root / "small.json").write_text('{"status":"ok"}\n')
    (root / "asset.bin").write_bytes(bytes(256 * 1024))
    (root / "upload.txt").write_bytes(b"x" * (16 * 1024))
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem",
    ], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def serve(name, source):
        script = root / f"{name}.roto"
        script.write_text(source)
        child = subprocess.Popen([args.binary, "serve", "--file", script.name],
                                 cwd=root, stdout=subprocess.DEVNULL)
        stack.callback(stop, child)
        return child

    def origin(addr):
        return serve("origin-" + addr.split(":")[1], f'''
fn main() {{
    let app = http.router()
        .get("/ready", http.status(204))
        .get("/small", http.file("small.json"))
        .get("/asset", http.file("asset.bin"))
        .post("/upload", serve.echo_endpoint());

    http.listen("{addr}").serve(app);
}}
''')

    origin(a)
    secondary = origin(b)
    worker = serve("gateway", f'''
const PRIVATE: String = "/private";

const GATEWAY: Header = http.header("x-gateway", "rama");

const ORIGIN: Header = http.header("x-origin", "edge");

filtermap handle_request(req: Request) {{
    if req.uri().has_path_prefix(PRIVATE) {{
        reject http.response(403)
    }}

    accept req.set_header(GATEWAY)
}}

fn handle_response(res: Response) -> Response {{
    res.set_header(ORIGIN)
}}

fn main() {{
    let origin = tcp.pool(["{a}", "{b}"])
        .http()
        .health_check("/ready")
        .health_check_interval(time.millis(100));

    let app = origin.reverse_proxy();
    let budget = net.bandwidth(octets.mib(8), time.seconds(1)).burst(octets.kib(256)).shared();

    let shaped = app.layers([
        http.rate_limit_per_client(net.rate(1000000, time.seconds(1))),
        http.concurrency_limit(256),
        http.download(budget)
    ]);

    http.listen("{monitor}").serve(origin.prometheus());
    http.listen("{clear}").serve(app);
    http.listen("{hooked}").serve(app.layers([http.middleware()]));
    http.listen("{tls}").tls("cert.pem", "key.pem").serve(app);
    tcp.listen("{relay}").serve(tcp.pool(["{tls}"]));
    http.listen("{limited}").max_connections(512).serve(shaped);
}}
''')
    wait_ready(worker, monitor, 2)
    results = []

    def case(*params, **kwargs):
        results.append(measure(args, root, *params, **kwargs))

    # Verify both branches before comparing identical traffic on the same pool.
    with contextlib.closing(http.client.HTTPConnection(hooked, timeout=5)) as client:
        for path, status in [("/private", 403), ("/small", 200)]:
            client.request("GET", path)
            response = client.getresponse()
            response.read()
            if response.status != status:
                raise RuntimeError(f"unexpected hook status for {path}: {response.status}")
            if status == 200 and response.getheader("x-origin") != "edge":
                raise RuntimeError("response hook did not run")

    case("http1", f"http://{clear}/small")
    case("http1_prepared_hooks", f"http://{hooked}/small")
    case("http2_tls", f"https://{tls}/small")
    case("tcp_tls_relay", f"https://{relay}/small")
    case("http2_upload_16KiB", f"https://{tls}/upload", upload=True)
    case("http2_download_256KiB", f"https://{tls}/asset")
    case("shared_download_8MiB_s", f"http://{limited}/asset")
    case("origin_loss", f"http://{clear}/small", outage=lambda: stop(secondary))
    wait_ready(worker, monitor, 1)
    origin(b)
    wait_ready(worker, monitor, 2)
    case("recovered", f"http://{clear}/small")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/rama"))
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    if args.seconds < 1 or not 1 <= args.clients <= 256:
        parser.error("use positive seconds and 1 to 256 clients")
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        rows = exercise(args, Path(tmp), stack)
    if args.output:
        args.output.write_text(json.dumps({
            "seconds_per_case": args.seconds, "clients": args.clients, "results": rows
        }, indent=2) + "\n")
    for row in rows:
        if row["case"] == "shared_download_8MiB_s":
            # 256 KiB initial credit plus refill over the measurement window.
            if row["completed_mib_per_second"] > 8 + 0.25 / args.seconds:
                raise SystemExit("shared download cap exceeded")
        if row["case"] != "origin_loss" and any(
            not code.startswith("2") for code in row["status"]
        ):
            raise SystemExit(f"unexpected response in {row['case']}")


if __name__ == "__main__":
    main()
