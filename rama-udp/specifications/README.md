# UDP specifications

Official RFC Editor texts used by `rama-udp`:

- [`rfc768.txt`](rfc768.txt): UDP datagrams (`packet`, `packet_socket`).
- [`rfc3168.txt`](rfc3168.txt) and [`rfc8311.txt`](rfc8311.txt): Explicit
  Congestion Notification (ECN) codepoints and ECT(1) experimentation
  (`rama-net::ip`, `meta`, `packet`, `sys`).
- [`rfc8085.txt`](rfc8085.txt): UDP usage requirements (`packet`, `service`).

RFC 4301 and RFC 6040 update tunnel handling; RFC 9768 updates TCP feedback.

Userspace UDP follows [IPv6 §8.1](../../rama-net/specifications/ip/rfc8200.txt)
and [path MTU discovery](../../rama-net/specifications/ip/rfc8201.txt).
[RFC 9868](rfc9868.txt) is opt-in via \`SocketOptions::udp_options\`.
EOL and NOP frame the options. APC reports CRC32C failures without
dropping user data. MDS is a hint. MRDS limits explicit UDP FRAG sends,
defaulting to two fragments (§11.6). Applications choose whether to
echo the latest REQ token in RES. Unknown SAFE options remain observable.
Unsupported UNSAFE options and overlapping fragment sets are rejected.

Kernel sockets use plain UDP. [RFC 6864 §4.3](../../rama-tcp/specifications/rfc6864.txt)
governs ID reuse when IPv4 DF is clear.

[Passive UDP fingerprints](../src/fingerprint/mod.rs) distinguish a zero IPv4
checksum from missing ancillary evidence and use the RFC 9868 §§8–12
receive walk for option order. See [comparison and vectors](../../rama-net/specifications/fingerprint/transport.md).
