# Passive transport fingerprints

| Format | Input | Reference | Licence |
| --- | --- | --- | --- |
| [tcp1](../../../rama-tcp/src/fingerprint/native.rs) | SYN or SYN-ACK | Rama TCP v1 | MIT or Apache-2.0 |
| [udp1](../../../rama-udp/src/fingerprint/mod.rs) | One datagram on a selected path | Rama UDP v1 | MIT or Apache-2.0 |
| [p0f](../../../rama-tcp/src/fingerprint/p0f.rs) | SYN or SYN-ACK | [3.09b raw_sig][p0f] | [LGPL 2.1][lgpl] upstream, independent formatter |
| [JA4T / JA4TS](../../../rama-tcp/src/fingerprint/ja4t.rs) | Client SYN / server SYN-ACK | [FoxIO Zeek][zeek] | [FoxIO License 1.1][foxio] |

## Native keys

| Field | tcp1 | udp1 |
| --- | --- | --- |
| Example | `tcp1:c:4df:002:64240:2.4=1460,4.2,8.10,1.1,3.3=10:00` | `udp1:6:0.17:1:-` |
| Order | sender, IP, flags, window, options, quirks | IP, IP options, checksum, UDP options |
| IP | `4`, `4df` or `6` | Same |
| Header | Low nibble of byte 12 and byte 13 in hex, unscaled window | IP option bytes, IPv6 adds `.first_next_header`. Checksum present `1` or omitted `0` |
| Options | Ordered `kind.length`, append `=value` for each MSS and scale. EOL includes padding | `-` absent, `+` followed by ordered `kind.length`. Excludes OCS and trailing padding |
| Sender | `c` client, `s` server | Excluded |
| Quirks | Hex bits 0–4 for unexpected ACK number, zero ACK with ACK set, unexpected urgent pointer, unexpected timestamp echo, nonzero padding | Excluded |

Fields use colons, option lists use commas. Numbers are decimal unless marked hex.
Both keys exclude endpoints, payloads, sequence numbers, clocks, IP identifiers,
flow labels, traffic class and hop limit. The tcp1 key ignores IP options
and IPv6 extensions. The udp1 key includes their length and, for IPv6,
the first Next Header value.

## Named TCP signatures

| Format | Normalization | Example |
| --- | --- | --- |
| JA4T / JA4TS | Window, ordered kinds up to but excluding EOL, last MSS (minimum two digits), last raw scale. Empty or zero fields use `00`. Zero window suppresses output | `64240_2-4-8-1-3_1460_10` |
| p0f | IP version, TTL plus distance to 32/64/128/255 (`?` above 35 hops), IP option bytes, last MSS, window and scale, options, quirks, payload class | `4:64+0:0:1460:mss*44,10:mss,sok,ts,nop,ws:df,id+:0` |

- Rama follows [Zeek][zeek]. Padded SYNs omit EOL, unlike [Wireshark][wireshark]
  and the [FoxIO Apple mapping][mapping] which include trailing zeros.
  Single-packet JA4TS omits retry and reset intervals.
- [p0f][p0f] tests MSS multiples before MTU multiples. The SYN-ACK fallback
  needs the initiating MSS. [3.09b][reader] stops after 24 options, tests
  ACK bit 24 on little-endian hosts and skips the final padding byte.
  [huginn-net][huginn] saturates window arithmetic. Rama uses wide divisors.

## Inputs and vectors

- [TCP](../../../rama-tcp/src/fingerprint/mod.rs) reads the current connection’s
  peer handshake or saved SYN. [UDP](../../../rama-udp/src/fingerprint/mod.rs)
  selects the latest capture by path, binding and generation.
- [Errors](../../src/fingerprint.rs) distinguish local reassembly, missing
  headers, disabled processing and discarded options. Ancillary UDP data
  alone cannot supply a key.
- [TCP vectors](../../../rama-tcp/src/fingerprint/vectors.txt) contain sender,
  IP packet in hex and [3.09b][p0f] output on a little-endian host. Rows 2 and 5 repeat SYNs. Row 14 has
  a malformed MSS that Rama rejects. [TCP tests](../../../rama-tcp/src/fingerprint/tests.rs)
  also cover the [IPv4][v4] and [IPv6][v6] Zeek baselines.
- [UDP tests](../../../rama-udp/src/fingerprint/tests.rs) use [Linux fixtures](../../../rama-udp/src/userspace/fixtures.rs)
  and synthetic [RFC 9868](../../../rama-udp/specifications/rfc9868.txt) options.

## Exclusions

| Candidate | Licence | Reason |
| --- | --- | --- |
| [Satori](https://github.com/xnih/satori/blob/c5dfcfbff31620e35248aa86da0c67f2ad4982f5/satori.py) | GPL-2.0 | DNS, DHCP and NTP require application data |
| [JA4 over QUIC and JA4D/D6][formats] | BSD-3-Clause and FoxIO 1.1 respectively | TLS and DHCP fingerprints |
| [Nmap U1](https://nmap.org/book/osdetect-methods.html) | [NPSL](https://nmap.org/npsl/) | Active probe and ICMP reply |

[p0f]: https://github.com/p0f/p0f/blob/4abbd20ecd7421461e360c77a98dff98e08a8b10/fp_tcp.c
[reader]: https://github.com/p0f/p0f/blob/4abbd20ecd7421461e360c77a98dff98e08a8b10/process.c
[lgpl]: https://github.com/p0f/p0f/blob/4abbd20ecd7421461e360c77a98dff98e08a8b10/docs/COPYING
[huginn]: https://github.com/biandratti/huginn-net/blob/4b2268a45ebd67e30d1c802c7bf1ed0b13122cac/huginn-net-tcp/src/tcp/window_size.rs
[foxio]: https://github.com/FoxIO-LLC/ja4/blob/97a6b51e0ca1d8b0ee9861c7a43e7501940724ef/LICENSE
[formats]: https://github.com/FoxIO-LLC/ja4/tree/97a6b51e0ca1d8b0ee9861c7a43e7501940724ef/technical_details
[mapping]: https://github.com/FoxIO-LLC/ja4/blob/97a6b51e0ca1d8b0ee9861c7a43e7501940724ef/ja4plus-mapping.csv
[zeek]: https://github.com/FoxIO-LLC/ja4/blob/97a6b51e0ca1d8b0ee9861c7a43e7501940724ef/zeek/scripts/fingerprints/ja4t/main.zeek
[wireshark]: https://github.com/FoxIO-LLC/ja4/blob/97a6b51e0ca1d8b0ee9861c7a43e7501940724ef/wireshark/source/packet-ja4.c
[v4]: https://github.com/FoxIO-LLC/ja4/blob/97a6b51e0ca1d8b0ee9861c7a43e7501940724ef/zeek/testing/Baseline/tests.ja4t-tls/output
[v6]: https://github.com/FoxIO-LLC/ja4/blob/97a6b51e0ca1d8b0ee9861c7a43e7501940724ef/zeek/testing/Baseline/tests.ja4-conn-ipv6/output
