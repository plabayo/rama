"""Verify retained QUIC first-flight facts using independent tshark decoding.

Tshark removes Initial protection and reassembles ClientHello. Raw varints and
frame extents supply layout facts; no QUIC crypto implementation lives here.
Transport-parameter bodies stay transient: compare retained literals exactly and
redacted bindings by length, without returning connection identifiers in reports.
"""

from capture_fields import connection_user_agents
from collections import Counter, defaultdict
from connection_fields import check_variant_flow_matrix, integer
from dataclasses import dataclass, field as data_field
import json
from flows import FLOWS, operation_flow
from pdml import field, identity, one, pdml_packets
from qpack_bootstrap_wire import verify_bootstrap
from quic_stream_wire import requestless_connections, stream_prefixes, varint, varint_field
from read_form import tls_read_form
from tls_wire import Reader, byte_span

VERSION_1 = 1
VERSION_2 = 0x6B3343CF
INITIAL_PACKET_TYPES = {VERSION_1: 0, VERSION_2: 1}
QUIC_PADDING = 0
QUIC_PING = 1
QUIC_ACK = 2
QUIC_ACK_ECN = 3
QUIC_CRYPTO = 6
QUIC_CONNECTION_CLOSE = 28
QUIC_APPLICATION_CLOSE = 29
H3_SETTINGS = 4
UDP_HEADER_LEN = 8
INITIAL_AEAD_TAG_LEN = 16
TRANSPORT_PARAMETERS = 57
VERSION_INFORMATION = 17


@dataclass(frozen=True)
class QuicFlight:
    connection: int
    flight: dict
    parameters: tuple[tuple[int, bytes], ...] = data_field(repr=False)


def parameters(extension):
    raw = Reader(byte_span(extension))
    if raw.integer(2) != TRANSPORT_PARAMETERS:
        raise ValueError("expected QUIC transport parameters")
    body = Reader(raw.vector(2))
    raw.finish()
    result, seen = [], set()
    while body.remaining():
        identifier, length = varint(body), varint(body)
        if identifier in seen or len(result) >= 256:
            raise ValueError("duplicate or excessive QUIC transport parameters")
        seen.add(identifier)
        result.append((identifier, body.take(length)))
    return tuple(result)


def initial_frames(proto):
    """Keep complete frame shapes; encrypted packet-number bytes are not plaintext."""
    frames, payload_size = [], 0
    for node in proto.findall("field[@name='quic.frame']"):
        kind, width = varint_field(node, "quic.frame_type")
        size = int(node.get("size", "-1"))
        if size < width:
            raise ValueError("incomplete QUIC frame extent")
        if kind == QUIC_PADDING:
            length = identity(node, "quic.padding_length")
            if length != size or length < 1:
                raise ValueError("QUIC padding extent mismatch")
            observed = {"Padding": {"len": length}}
        elif kind == QUIC_PING:
            if size != width:
                raise ValueError("QUIC PING extent mismatch")
            observed = "Ping"
        elif kind in (QUIC_ACK, QUIC_ACK_ECN):
            observed = "Ack"
        elif kind == QUIC_CRYPTO:
            offset, offset_width = varint_field(node, "quic.crypto.offset")
            length, length_width = varint_field(node, "quic.crypto.length")
            if size != width + offset_width + length_width + length:
                raise ValueError("QUIC CRYPTO extent mismatch")
            observed = {"Crypto": {"offset": offset, "len": length}}
        elif kind in (QUIC_CONNECTION_CLOSE, QUIC_APPLICATION_CLOSE):
            observed = {"Other": {"ty": kind}}
        else:
            raise ValueError("unmodeled Initial frame type")
        frames.append(observed)
        payload_size += size
    if not frames:
        raise ValueError("missing decrypted Initial frames")
    length, _ = varint_field(proto, "quic.length")
    # Length includes the protected packet number and AEAD's 16-byte tag. The
    # remaining sizes come from authenticated, completely decoded frame extents.
    number_width = length - payload_size - INITIAL_AEAD_TAG_LEN
    number = field(proto, "quic.packet_number")
    if not 1 <= number_width <= 4 or int(number.get("size", "-1")) != number_width:
        raise ValueError("incomplete QUIC packet-number extent")
    packet_number = int(number.get("show", "-1"))
    if not 0 <= packet_number < (1 << 62):
        raise ValueError("invalid decrypted QUIC packet number")
    return frames, packet_number, number_width


def _client_hello_boundaries(packets, server_port):
    """Find each complete ClientHello and its transient parameter bodies."""
    boundaries, parameter_lists = {}, {}
    for packet in packets:
        if not packet.findall("proto[@name='quic']"):
            continue
        if int(one(packet, "udp.dstport")) != server_port:
            continue
        for hello in packet.iter("field"):
            if hello.get("name") != "tls.handshake":
                continue
            kind = hello.find("field[@name='tls.handshake.type']")
            if kind is None or kind.get("show") != "1":
                continue
            connection = identity(packet, "quic.connection.number")
            if connection in boundaries:
                raise ValueError("multiple ClientHellos in one QUIC connection")
            extensions = [
                node
                for node in hello.iter("field")
                if any(
                    child.get("name") == "tls.handshake.extension.type"
                    and child.get("show") == str(TRANSPORT_PARAMETERS)
                    for child in node
                )
            ]
            if len(extensions) != 1:
                raise ValueError("missing or ambiguous QUIC transport parameters")
            boundaries[connection] = identity(packet, "frame.number")
            parameter_lists[connection] = parameters(extensions[0])

    return boundaries, parameter_lists


def initial_packet_protos(protos, datagram_size):
    """Exclude only tshark's explicit, terminal random-padding diagnostic.

    Firefox can append padding outside the protected Initial packet. Tshark
    represents that tail as a second QUIC proto without packet header fields.
    Its positive diagnostic and exact contiguous extent distinguish it from an
    incomplete real packet, which must still fail the ordinary packet checks.
    """
    padding = [
        proto
        for proto in protos
        if any(
            node.get("name") == "quic.coalesced_padding_data"
            for node in proto.iter("field")
        )
    ]
    if not padding:
        return protos
    allowed = {
        "_ws.expert",
        "quic.coalesced_padding_data",
        "_ws.expert.message",
        "_ws.expert.severity",
        "_ws.expert.group",
    }
    tail = padding[0]
    if (
        len(padding) != 1
        or tail is not protos[-1]
        or len(protos) < 2
        or any(node.get("name") not in allowed for node in tail.iter("field"))
        or one(tail, "_ws.expert.message")
        != "(Random) padding data appended to the datagram"
        or len(
            [
                node
                for node in tail.iter("field")
                if node.get("name") == "quic.coalesced_padding_data"
            ]
        )
        != 1
    ):
        raise ValueError("ambiguous QUIC datagram-tail diagnostic")
    start = cursor = int(protos[0].get("pos", "-1"))
    for proto in protos[:-1]:
        length = identity(proto, "quic.packet_length")
        if (
            int(proto.get("pos", "-1")) != cursor
            or int(proto.get("size", "-1")) != length
        ):
            raise ValueError("noncontiguous QUIC packet before datagram tail")
        cursor += length
    size = int(tail.get("size", "-1"))
    if (
        size <= 0
        or int(tail.get("pos", "-1")) != cursor
        or cursor + size != start + datagram_size
    ):
        raise ValueError("QUIC datagram-tail extent mismatch")
    return protos[:-1]


def first_flights(data, server_port):
    """Include every client datagram through the complete first ClientHello."""
    packets = pdml_packets(data)
    boundaries, parameter_lists = _client_hello_boundaries(packets, server_port)
    flights, seen_numbers = {}, defaultdict(set)
    for packet in packets:
        protos = packet.findall("proto[@name='quic']")
        if not protos or int(one(packet, "udp.dstport")) != server_port:
            continue
        # Only Initials form a first flight, and their long headers always attribute.
        long_header = any(
            node.get("name") in ("quic.long.packet_type", "quic.long.packet_type_v2")
            for proto in protos
            for node in proto.iter("field")
        )
        if not long_header and not any(
            node.get("name") == "quic.connection.number" for node in packet.iter("field")
        ):
            continue
        connection = identity(packet, "quic.connection.number")
        if (
            connection not in boundaries
            or identity(packet, "frame.number") > boundaries[connection]
        ):
            continue
        datagram_size = integer(packet, "udp.length", 2) - UDP_HEADER_LEN
        protos = initial_packet_protos(protos, datagram_size)
        packet_sizes = [identity(proto, "quic.packet_length") for proto in protos]
        trailing = datagram_size - sum(packet_sizes)
        if not 1200 <= datagram_size <= 65527 or not 0 <= trailing <= datagram_size:
            raise ValueError("invalid Initial datagram extent")
        for proto, packet_size in zip(protos, packet_sizes):
            version = integer(proto, "quic.version", 4)
            initial_type = INITIAL_PACKET_TYPES.get(version)
            if initial_type is None:
                raise ValueError("unsupported QUIC wire version")
            # Tshark exposes the v2 bit mapping under its own dissector field.
            type_field = (
                "quic.long.packet_type_v2"
                if version == VERSION_2
                else "quic.long.packet_type"
            )
            packet_type = int(one(proto, type_field))
            if any(
                node.get("name")
                in ("quic.long.packet_type", "quic.long.packet_type_v2")
                and node.get("name") != type_field
                for node in proto.iter("field")
            ):
                raise ValueError("ambiguous QUIC packet-type representation")
            if packet_type != initial_type:
                if connection not in flights:
                    raise ValueError("first QUIC packet is not Initial")
                flights[connection]["coalesced"] = True
                continue
            frames, number, width = initial_frames(proto)
            length, length_width = varint_field(proto, "quic.length")
            length_position = int(field(proto, "quic.length").get("pos"))
            if (
                packet_size
                != length_position - int(proto.get("pos")) + length_width + length
            ):
                raise ValueError("QUIC packet extent mismatch")
            if connection not in flights:
                token_length, _ = varint_field(proto, "quic.token_length")
                flights[connection] = dict(
                    datagram_sizes=[],
                    trailing_bytes=[],
                    version=version,
                    dcid_len=integer(proto, "quic.dcil", 1),
                    scid_len=integer(proto, "quic.scil", 1),
                    token_len=token_length,
                    first_packet_number=number,
                    packet_number_len=width,
                    packet_number_lengths=[],
                    frames=[],
                    padding="Frames",
                    coalesced=False,
                    parameters=[
                        identifier for identifier, _ in parameter_lists[connection]
                    ],
                    chosen_version=None,
                    available_versions=[],
                    packet_numbers=[],
                    complete=True,
                )
            flight = flights[connection]
            flight["packet_numbers"].append(number)
            flight["packet_number_lengths"].append(width)
            if number not in seen_numbers[connection]:
                flight["frames"].append(frames)
                seen_numbers[connection].add(number)
        flight = flights[connection]
        flight["datagram_sizes"].append(datagram_size)
        flight["trailing_bytes"].append(trailing)
        if trailing:
            flight["padding"] = "DatagramTail"

    result = []
    for connection, flight in flights.items():
        for identifier, body in parameter_lists[connection]:
            if identifier == VERSION_INFORMATION:
                if len(body) < 4 or len(body) % 4:
                    raise ValueError("invalid QUIC version information")
                versions = [
                    int.from_bytes(body[start : start + 4], "big")
                    for start in range(0, len(body), 4)
                ]
                flight["chosen_version"], flight["available_versions"] = (
                    versions[0],
                    versions[1:],
                )
        result.append(QuicFlight(connection, flight, parameter_lists[connection]))
    if not result:
        raise ValueError("no complete QUIC first flight")
    return result


def parameters_match(captured, observed):
    if (
        captured.get("completeness") != "Complete"
        or captured.get("namespace") != "QuicParameter"
    ):
        return False
    fields = captured["fields"]
    if len(fields) != len(observed):
        return False
    for retained, (identifier, body) in zip(fields, observed):
        if retained["id"] != identifier:
            return False
        value = retained["value"]
        if set(value) == {"Literal"}:
            if bytes(value["Literal"]) != body:
                return False
        elif set(value) == {"ConnectionLength"}:
            if value["ConnectionLength"] != len(body):
                return False
        else:
            raise ValueError("unknown retained QUIC parameter binding")
    return True


def control_streams(data, server_port, groups, *, from_server):
    """Yield one control stream per peer that progressed to HTTP/3 requests."""
    requestless = None
    for (connection, server), prefixes in groups.items():
        if server != from_server:
            continue
        controls = [stream for stream in prefixes if stream.stream_type == 0]
        if not controls:
            # A peer can abandon a speculative connection after opening only QPACK.
            if requestless is None:
                requestless = requestless_connections(data, server_port)
            if connection in requestless:
                continue
        if len(controls) != 1:
            raise ValueError("missing or multiple HTTP/3 control streams")
        yield connection, prefixes, controls[0]


def client_settings(data, server_port, *, from_server=False):
    """Count logical SETTINGS once from one complete native control-stream prefix."""
    result, logical = {}, {}
    groups = stream_prefixes(data, server_port)
    for connection, _, control in control_streams(
        data, server_port, groups, from_server=from_server
    ):
        source, frames = Reader(control.payload), 0
        while source.remaining():
            start = source.offset
            kind, length = varint(source), varint(source)
            body = Reader(source.take(length))
            frames += 1
            if frames == 1 and kind != H3_SETTINGS:
                raise ValueError("HTTP/3 control stream must begin with SETTINGS")
            if kind != H3_SETTINGS:
                continue
            if connection in result:
                raise ValueError("multiple HTTP/3 SETTINGS frames")
            settings, seen = [], set()
            while body.remaining():
                identifier, value = varint(body), varint(body)
                if identifier in seen or len(settings) >= 256:
                    raise ValueError("duplicate or excessive HTTP/3 SETTINGS")
                seen.add(identifier)
                settings.append(
                    dict(
                        id=identifier, value={"Literal": list(value.to_bytes(8, "big"))}
                    )
                )
            result[connection] = dict(
                completeness="Complete", namespace="Http3Setting", fields=settings
            )
            logical[(connection, control.stream_id)] = control.payload[
                start : source.offset
            ]
        if connection not in result:
            raise ValueError("missing HTTP/3 control SETTINGS")

    witnessed = set()
    for packet in pdml_packets(data):
        frames = [
            node for node in packet.iter("field") if node.get("name") == "http3.frame"
        ]
        if not frames:
            continue
        source, destination = int(one(packet, "udp.srcport")), int(
            one(packet, "udp.dstport")
        )
        if (source == server_port) == (destination == server_port):
            raise ValueError("ambiguous HTTP/3 fixture endpoint")
        if (source == server_port) != from_server:
            continue
        connection = identity(packet, "quic.connection.number")
        for frame in frames:
            kind, type_width = varint_field(frame, "http3.frame_type")
            if kind != H3_SETTINGS:
                continue
            length, length_width = varint_field(frame, "http3.frame_length")
            payload = byte_span(field(frame, "http3.frame_payload"))
            if (
                length != len(payload)
                or int(frame.get("size", "-1")) != type_width + length_width + length
            ):
                raise ValueError("HTTP/3 SETTINGS extent mismatch")
            stream = identity(frame, "http3.frame_streamid")
            key = connection, stream
            raw = bytes.fromhex(field(frame, "http3.frame_type").get("value", ""))
            raw += (
                bytes.fromhex(field(frame, "http3.frame_length").get("value", ""))
                + payload
            )
            if key not in logical or logical[key] != raw:
                raise ValueError("HTTP/3 SETTINGS native stream witness differs")
            witnessed.add(key)
    if witnessed != set(logical):
        raise ValueError("missing HTTP/3 SETTINGS decoded stream witness")
    return result


def same_bootstrap_projection(candidates, matches):
    """Only independent stream publication order may differ."""
    _, _, first, _, scope = candidates[matches[0]]

    def projection(slots):
        sequence = slots["Http3Sequence"]
        events = sequence["events"]
        return {
            **slots,
            "Http3Sequence": {
                **sequence,
                "events": [event for event in events if "Control" in event],
                "streams": sorted(
                    (event["Stream"] for event in events if "Stream" in event),
                    key=lambda stream: stream["stream_id"],
                ),
            },
        }

    def context(scope):
        # The structural digest and scope ID include publication order.
        return {
            key: value
            for key, value in scope.get("context", {}).items()
            if key != "structure"
        }

    expected = projection(first)
    return all(
        candidates[i][3] is candidates[matches[0]][3]
        and candidates[i][4].get("domain") == scope.get("domain")
        and context(candidates[i][4]) == context(scope)
        and candidates[i][2] != first
        and projection(candidates[i][2]) == expected
        for i in matches[1:]
    )


def check_collector_counts(groups, weights):
    """A fresh replay archive counts each connection once, including assets."""
    for group, count in groups.items():
        if len(group) == 1:
            continue
        remaining = 0
        for i in group:
            exact = weights[i].get("Counted", {}).get("Exact")
            # An echoed response already identifies its exact native sequence.
            witnessed = groups[(i,)]
            if type(exact) is not int or exact <= 0 or witnessed > exact:
                raise ValueError("invalid native H3 collector weight")
            remaining += exact - witnessed
        if remaining != count:
            raise ValueError("native H3 collector count mismatch")


def compare_quic_captures(
    archive,
    observed,
    hellos,
    settings,
    requests,
    sequences,
    *,
    expected_per_variant_flow=None,
    expected_flows=FLOWS,
    native_sequences=None,
    collector_bootstrap=False,
    operations=None,
    replay=False,
):
    """Correlate native slots, sequence contents and initial-field associations."""
    if archive.get("format_version") != 1:
        raise ValueError("unsupported inspection format")
    requests = [request for request in requests if request.protocol == "h3"]
    agents = {
        connection: agent
        for (_transport, connection), agent in connection_user_agents(requests).items()
    }
    tls = defaultdict(list)
    flights = defaultdict(list)
    for hello in hellos:
        if hello.capture["transport"] == "Quic":
            tls[hello.connection].append(hello.capture)
    for flight in observed:
        flights[flight.connection].append(flight)
    candidates = []
    weights = []
    for profile in archive["profiles"]:
        if profile["key"]["user_agent"] not in agents.values():
            continue
        for scope in profile["scopes"]:
            for variant in scope["variants"]:
                if variant["capture"].get("level") != "Connection":
                    continue
                slots = {
                    slot["kind"]: slot["capture"]
                    for slot in variant["capture"]["slots"]
                }
                if "TcpTls" in slots and "QuicTls" not in slots:
                    continue  # TCP joints have their own wire checks.
                required = {
                    "QuicTls",
                    "QuicParameters",
                    "QuicFirstFlight",
                    "Http3Settings",
                    "Http3Sequence",
                }
                if set(slots) - {"Http3Bootstrap"} != required or len(slots) != len(
                    variant["capture"]["slots"]
                ):
                    raise ValueError("unverified QUIC connection slots")
                raw_id = variant["id"]
                if len(raw_id) != 32 or any(
                    type(value) is not int or not 0 <= value <= 255 for value in raw_id
                ):
                    raise ValueError("invalid retained connection variant ID")
                weights.append(variant.get("weight", {}))
                candidates.append(
                    (
                        profile["key"]["user_agent"],
                        bytes(raw_id).hex(),
                        slots,
                        profile,
                        scope,
                    )
                )
    if native_sequences is not None and set(native_sequences) - set(agents):
        raise ValueError("native H3 attribution has an unknown connection")
    if collector_bootstrap and (
        replay or native_sequences is None or expected_per_variant_flow is not None
    ):
        raise ValueError("Bootstrap projection requires same-traffic collector evidence")
    groups = Counter()
    checked = set()
    connections = {}
    bootstrap_connections = bootstrap_insertions = 0
    for connection, agent in agents.items():
        if (
            len(tls[connection]) != 1
            or len(flights[connection]) != 1
            or connection not in settings
            or connection not in sequences
        ):
            raise ValueError("missing or ambiguous QUIC connection evidence")
        flight = flights[connection][0]
        matches, mismatches = [], []
        for index, (identity, _variant, slots, _profile, scope) in enumerate(candidates):
            if identity != agent:
                continue
            checks = {
                "QuicTls": slots["QuicTls"] == tls_read_form(tls[connection][0], scope),
                "QuicFirstFlight": slots["QuicFirstFlight"]
                == {"completeness": "Complete", "flight": flight.flight},
                "QuicParameters": parameters_match(slots["QuicParameters"], flight.parameters),
                "Http3Settings": slots["Http3Settings"] == settings[connection],
                "Http3Sequence": sequences[connection].matches(slots["Http3Sequence"]),
                "NativeHttp3Sequence": (
                    native_sequences is None
                    or connection not in native_sequences
                    or slots["Http3Sequence"] == native_sequences[connection]
                ),
            }
            failed = [name for name, matched in checks.items() if not matched]
            if failed:
                # Component names only: never expose TLS, parameter or request values.
                detail = f"candidate {index}: {', '.join(failed)}"
                if not checks["QuicFirstFlight"]:
                    # First-flight metadata contains shapes/counts, not packet payloads
                    # or connection IDs. Keep these differences for intermittent flights.
                    retained = slots["QuicFirstFlight"]["flight"]
                    differences = {
                        key: {"retained": retained.get(key), "observed": value}
                        for key, value in flight.flight.items()
                        if retained.get(key) != value
                    }
                    detail += " flight differences=" + json.dumps(differences, sort_keys=True)
                mismatches.append(detail)
            else:
                matches.append(index)
        if not matches:
            detail = "; ".join(mismatches) or "no candidate for observed user agent"
            raise ValueError(
                "QUIC TLS/parameters/first flight have no matching retained joint: " + detail
            )
        # A fresh collector can publish concurrent streams in either order.
        # Only the Bootstrap lookup may use an equivalent representative.
        # Source selection and the replay policy still require exact identities.
        if len(matches) != 1 and not (
            collector_bootstrap
            and connection not in native_sequences
            and same_bootstrap_projection(candidates, matches)
        ):
            # Variant IDs, slot kinds and scope context only: never captured values.
            first = candidates[matches[0]][2]
            detail = "; ".join(
                f"candidate {index}: variant={candidates[index][1][:16]}"
                f" slots={sorted(candidates[index][2])}"
                f" differs_from_first={sorted(kind for kind in set(first) | set(candidates[index][2]) if first.get(kind) != candidates[index][2].get(kind))}"
                f" domain={candidates[index][4].get('domain')}"
                f" context={json.dumps(candidates[index][4].get('context', {}).get('connection'), sort_keys=True)}"
                for index in matches
            )
            raise ValueError("ambiguous retained QUIC joint projection: " + detail)
        _identity, variant, slots, profile, scope = candidates[matches[0]]
        if "Http3Bootstrap" in slots:
            bootstrap_insertions += verify_bootstrap(
                slots["Http3Bootstrap"],
                slots["Http3Sequence"],
                sequences[connection],
                profile,
                scope,
                [request for request in requests if request.connection == connection],
                rebind_stream=replay,
            )
            bootstrap_connections += 1
        groups[tuple(matches)] += 1
        checked.update(matches)
        connections[connection] = variant
    if len(checked) != len(candidates):
        raise ValueError("retained QUIC joint has no wire observation")
    if collector_bootstrap:
        check_collector_counts(groups, weights)
        return {"bootstrap_joints": connections}
    matrix = Counter(
        (connections[request.connection], flow)
        for request in requests
        if not request.from_server
        and (flow := operation_flow(request, operations)) is not None
    )
    variants = {variant for _identity, variant, _slots, _profile, _scope in candidates}
    if expected_per_variant_flow is not None:
        check_variant_flow_matrix(
            matrix, variants, expected_per_variant_flow, flows=expected_flows
        )
    return dict(
        connection_joints=connections,
        variant_flow_counts={
            variant: {flow: matrix[variant, flow] for flow in expected_flows}
            for variant in sorted(variants)
        },
        expected_per_variant_flow=expected_per_variant_flow,
        connections_checked=len(agents),
        retained_joints_checked=len(checked),
        verified_slots=[
            "QuicTls",
            "QuicParameters",
            "QuicFirstFlight",
            "Http3Settings",
        ]
        + (["Http3Bootstrap"] if bootstrap_connections else []),
        native_attribution=(
            dict(
                response_snapshot_connections=len(native_sequences),
                wire_only_connections=len(connections) - len(native_sequences),
                scope="Same-traffic native snapshot attribution; independent wire contents checked separately. Native publication order remains unverified.",
            )
            if native_sequences is not None
            else None
        ),
        bootstrap_connections_checked=bootstrap_connections,
        bootstrap_stream_policy="fresh first-request binding" if replay else "exact source stream",
        bootstrap_insertions_checked=bootstrap_insertions,
        partially_verified_slots={
            "Http3Sequence": "local decoder context, stream identities/types, control and QPACK encoder prefix contents"
        },
        unverified_slots=["Http3Sequence"],
        sequence_limits="first-request freeze and cross-stream event order remain unverified",
    )
