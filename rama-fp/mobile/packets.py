"""Compare ordered native HTTPS requests to CLI replays with the browser wire decoders."""

import json
import socket
import subprocess
from contextlib import contextmanager

from capture_drops import capture_drops
from fixture_process import running, wait_ready
from pdml import identity, one, pdml_packets
from read_form import project_tcp_offer, tls_read_form
from tls_wire import client_hellos
from wire import PDML_OUTPUT, http_decode_args, parse_pdml, pdml_header_lines


@contextmanager
def record(interface, root, port):
    log = root / f"{port}.dumpcap"
    capture = root / f"{port}.pcapng"
    # BPF buffers linger after short CLI runs. Wait until the trailing loopback
    # datagram is present in the file before stopping dumpcap.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as marker:
        marker.bind(("127.0.0.1", 0))
        endpoint = marker.getsockname()
        cmd = [
            "dumpcap",
            "-i",
            interface,
            "-f",
            f"tcp port {port} or udp port {endpoint[1]}",
            "-w",
            capture,
        ]
        with running(cmd, log) as proc:
            wait_ready(proc, log, lambda text: "File:" in text)
            yield
            marker.sendto(b"rama-finished", endpoint)
            wait_ready(proc, log, lambda _: b"rama-finished" in capture.read_bytes(), timeout=10)
    if proc.returncode or capture_drops(capture)["reported_drops"]:
        raise RuntimeError("packet capture failed or dropped packets")


def requests_on_wire(root, port):
    capture = root / f"{port}.pcapng"
    data = subprocess.check_output(
        [
            "tshark",
            "-r",
            capture,
            *http_decode_args(port, root / f"{port}.keys"),
            "-Y",
            "tls.handshake.type == 1 || http.request.method || http2.headers.method",
            *PDML_OUTPUT,
        ],
        timeout=60,
    )
    hellos = {h.connection: h.capture for h in client_hellos(data, "Tcp")}
    packets = pdml_packets(data)
    requests = {}

    def add(protocol, connection, headers):
        # The fixture address changes between runs. Keep its header position.
        fields = [(k, "<origin>" if k.lower() in ("host", ":authority") else v) for k, v in headers]
        ua = next(v for k, v in fields if k.lower() == "user-agent")
        rows, _ = requests.setdefault((ua, protocol), ([], hellos[connection]))
        rows.append(fields)

    for packet in packets:
        for message in packet.findall("proto[@name='http']"):
            if message.find(".//field[@name='http.request.method']") is None:
                continue
            if one(message, "http.request.uri") == "/report":
                lines = pdml_header_lines(message, "http.request.line")
                headers = [(k, v.lstrip(" \t")) for k, v in (line.split(":", 1) for line in lines)]
                add(
                    "h1",
                    identity(packet, "tcp.stream"),
                    [(":method", one(message, "http.request.method")), *headers],
                )

    for block in parse_pdml(data, "h2", port, packets=packets, allow_empty=True):
        if not block.from_server and (":path", "/report") in block.headers:
            add("h2", block.connection, block.headers)
    return requests


def compare(reference, observed, profiles, path, cases):
    checks = []
    for client, ua in profiles.items():
        for protocol in ["h1"] if client == "Dalvik" else ["h1", "h2"]:
            before, after = reference[ua, protocol], observed[ua, protocol]
            hello = tls_read_form(before[1], {})
            expected = project_tcp_offer(hello, list(b"http/1.1")) if protocol == "h1" else hello
            # Standalone cases precede the redirect and stateful probes.
            fields = before[0][: len(cases)]
            mismatches = [
                case["name"]
                for index, case in enumerate(cases)
                if index >= len(fields)
                or index >= len(after[0])
                or fields[index] != after[0][index]
            ]
            checks.append(
                {
                    "client": client,
                    "protocol": protocol,
                    "requests": len(after[0]),
                    "mismatches": mismatches,
                    "headers": fields == after[0] and len(fields) == len(cases),
                    "alpn_narrowed": expected != hello,
                    "tls": expected == tls_read_form(after[1], {}),
                }
            )
    path.write_text(json.dumps(checks, indent=2) + "\n")
    if not all(row["headers"] and row["tls"] for row in checks):
        raise ValueError(f"wire comparison failed, see {path}")
