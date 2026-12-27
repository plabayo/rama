# Userspace TCP

Run `cargo run -p rama-tcp --example userspace_tcp` for the lossy IPv4 and
IPv6 demo. Run `cargo test -p rama-tcp userspace` for the [protocol tests](../src/userspace/tests/)
and [packet replay](../src/userspace/tests/lab.rs). See also [fingerprints](../../rama-net/specifications/fingerprint/README.md).

## [RFC Editor](https://www.rfc-editor.org/rfc/) references

| Area | Sections | Representative test |
| --- | --- | --- |
| State and wire | [9293](rfc9293.txt) §§3.1–3.6, 3.10 replaces [6528](rfc6528.txt) and [6691](rfc6691.txt), updates [5961](rfc5961.txt) §§3–5 | `reset_challenge_and_exact_match` |
| IPv4 identification | [6864](rfc6864.txt) §4.3 | `fixed_ipv4_ids_require_df_for_every_packet_class` |
| TIME-WAIT | [6191](rfc6191.txt) §2 | `newer_timestamp_reopens_overlapping_sequence_space_after_wrap` |
| Windows and timestamps | [9293](rfc9293.txt) §3.8.6, [7323](rfc7323.txt) §§2–5 | `peer_declines_each_extension` |
| SACK and D-SACK | [2018](rfc2018.txt) §§3–5, [2883](rfc2883.txt) §3, [6675](rfc6675.txt) §§4–5 | `duplicate_prefix_sack` |
| Retransmission | [6298](rfc6298.txt) §§2–5, [8985](rfc8985.txt) §§5–7 | `rack_and_tail_fire_before_rto` |
| Congestion | [5681](rfc5681.txt) §3, [6582](rfc6582.txt) §3, [6928](rfc6928.txt) §2 (experimental), [9438](rfc9438.txt) §4 updates 5681 | `newreno_cubic_rack_and_tail_traces` |
| Classic ECN | [3168](../../rama-udp/specifications/rfc3168.txt) §6.1 | `ecn_negotiation_feedback_and_cwr` |
| Path MTU | [1191](rfc1191.txt) §§3–4, [8201](../../rama-net/specifications/ip/rfc8201.txt) §5, [4821](rfc4821.txt) §§7–8 | `black_hole_resegments_and_probes_upward` |

## Passive observation

[RFC 9768](rfc9768.txt) §§3.1.1, 3.1.4 and 3.3.1 updates RFC 3168.
The [RFC Editor text](https://www.rfc-editor.org/rfc/rfc9768.txt) explains
the AE flag and changing negotiation bits across retries. The
[tcp1 key](../src/fingerprint/mod.rs) keeps the low nibble of TCP byte 12
alongside the eight flags. Observing AE does not enable AccECN negotiation.
See the [comparison and vectors](../../rama-net/specifications/fingerprint/transport.md).
