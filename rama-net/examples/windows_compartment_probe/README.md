# Windows socket fixtures

Run from the workspace on native Windows. Use the same Windows versions and service identity as the proxy. The regular hosted Windows library test job exercises loopback Winsock options and worker lifecycle. The commands below require an explicitly provisioned fixture.

```powershell
$env:CARGO_TARGET_DIR = "$env:TEMP/utaimp-8/target"
cargo test -p rama-net --all-features socket::windows
cargo build --release -p rama-net --example windows_compartment_probe
cargo build --release -p rama-udp --example windows_packet_route
$probe = "$env:CARGO_TARGET_DIR/release/examples/windows_compartment_probe.exe"
$packet = "$env:CARGO_TARGET_DIR/release/examples/windows_packet_route.exe"
```

## Foreign compartment

Provision a second network compartment via HCN with an attached IP endpoint. Use `Get-NetCompartment` and `Get-NetIPAddress -IncludeAllCompartments` to check the fixture and find the family-specific interface index. Pick an address present only in that compartment. Use a unicast IPv4 address or a non-link-local IPv6 address and repeat for both families.

```powershell
& $probe direct $compartment $foreignIp
& $probe worker $compartment $foreignIp
& $packet factory $foreignIp $foreignEchoPeer $foreignIndex $compartment
& $packet connector $foreignIp $foreignEchoPeer $foreignIndex $compartment
```

Run `direct` first. The ordinary bind is a negative control. A successful direct probe must bind a foreign-only address and pass UDP and TCP round trips. Capture the setter status and readback even if the option fails. `worker` also opens again after the idle interval and verifies that the original UDP sockets still exchange packets.

Run `& $probe worker-removal $compartment $foreignIp` to test a stale worker. When prompted, use a second terminal or fixture controller to remove the endpoint and compartment, then press Enter within 25 seconds. The probe checks for a native failure while the old worker is still active.

## Two adapters

Use distinct IPv4 and IPv6 routes for adapters A and B. Run a UDP echo peer reachable through each adapter. Capture both adapters and verify the egress NIC and the peer's observed source. The direct probe sends `prebind` and `postbind` payloads so either order can be identified in a capture. Pass the expected echo outcome for each order.

```powershell
& $probe route $sourceA $peerA true true $indexA
& $probe route '0.0.0.0' $peerA true true $indexA
& $probe route $linkLocalA $scopedPeerA true true $ipv6IndexA
& $probe route $linkLocalA $unscopedPeerA true true $ipv6IndexA
& $probe route $linkLocalA $peerWithScopeB false false $ipv6IndexA
& $packet factory $linkLocalA $unscopedPeerA $ipv6IndexA 0
& $packet connector $sourceA $peerA $indexA 0
```

Repeat the wildcard case for IPv6 (`::`). Run the IPv4 source-A/index-B case with weak-host send disabled and enabled on B, using a B-side peer with a return route to A. Record the first failing call and native error or the selected NIC and observed source. Compare pre-bind and post-bind outcomes before adopting the worker socket path. A time-out by itself does not establish how Windows routed the datagram.

## Origin open benchmark

Use the correct family-specific index and a foreign-only source. Use `inline` and `inline-baseline` with the caller's compartment, local IP, and local index. Run `direct` only if the direct probe passed. `spawn-join` and `inline-baseline` mirror the Aikido baseline. `worker-cold` measures the first batch in a fresh process, so repeat across independent invocations for cold percentiles. Use `worker` for a warmed queue.

```powershell
foreach ($callers in 1, 8, 32) {
    & $probe bench spawn-join $compartment $foreignIp $foreignIndex $callers 2000
    & $probe bench worker $compartment $foreignIp $foreignIndex $callers 2000
    & $probe bench worker-cold $compartment $foreignIp $foreignIndex $callers 1
    & $probe bench inline-baseline $callerCompartment $localIp $localIndex $callers 2000
    & $probe bench inline $callerCompartment $localIp $localIndex $callers 2000
}
```

Repeat with `$env:RAMA_COUNT_ALLOC = '1'` to collect process-wide Rust allocation counts and requested bytes, including allocations on compartment worker threads. Keep timing from the runs without allocator counting. Use a Windows Performance Recorder CPU trace for process CPU, context switches, thread counts, and native allocations. Capture established UDP reply latency and drops during cold-origin churn in the Aikido WFP end-to-end VM.
