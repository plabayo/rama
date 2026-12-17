# Transparent Proxy (MacOS) Example

This example shows how to link a Rust staticlib that implements the
Rama NetworkExtension C ABI into a macOS Transparent Proxy extension.

The sysext generates and stores the demo MITM root CA in the macOS System
Keychain (`/Library/Keychains/System.keychain`) using Rama's built-in boring TLS
support. The CA is created on first startup and reused on subsequent starts.

The container app can delete the stored CA material via the `Clear CA` menu
command (while the proxy is running) or the `--clean-secrets` launch flag; the
sysext then creates a fresh CA the next time it initialises. The container app
does not create or read the CA.

## Live network rules

Open **Network Rules…** to edit the running proxy’s include and exclude
rules by protocol, destination IP or CIDR, and port. **Save** applies the
full list for this session. Restarting restores the startup rules.

On macOS 26.5.2 (25F84), an established TCP stream and UDP socket kept
exchanging loopback traffic while we excluded their port and restored it.
New flows followed the updated rules after each reply. The provider saw
all 763 TCP and 763 UDP flows on an unchanged control port. We observed
no WireGuard reassertion. This run cannot rule out a brief bypass window
or guarantee that policy changes take effect by the time Save returns.

## Upstream certificate verification and demo denylist

**Verify Upstream Certificates** in the menu enables Apple's platform verifier for new
intercepted TCP TLS handshakes and QUIC associations. It defaults to off. Changes are applied
live over XPC, and the checkmark follows the provider's acknowledgement. Existing connections
retain their policy. The setting is saved with the other demo settings when stopped through
the GUI. An unexpected provider/app restart before that save restores the last saved setting.
CA rotation preserves the current live setting. It verifies the upstream server, independently of whether the client
trusts this example's MITM CA.

The shared interception limiter bounds active TCP/QUIC flows. Native platform-verifier
jobs can outlive a cancelled handshake; this demo has no separate admission bound for
those outstanding jobs. The TLS verifier's concurrency guidance still applies.

Every intercepted TLS/QUIC handshake also uses the example's fixed SPKI SHA-256 denylist,
even when verification is off. It includes the eight compromised eMudhra intermediate keys
reported in [Mozilla bug 2083449](https://bugzilla.mozilla.org/show_bug.cgi?id=2083449),
including cross-signed copies, and a separate private test CA. This is an illustrative list,
not an automatically maintained revocation service. The public certificate fixtures come
from incident attachments [9664066](https://bugzilla.mozilla.org/attachment.cgi?id=9664066)
and [9664067](https://bugzilla.mozilla.org/attachment.cgi?id=9664067); no compromised private
keys are included. `denied-ca.key.pem` is a public test-only key and must never
be used for real trust or signing.

For a public demo, visit [g3.emsign.filippo.io](https://g3.emsign.filippo.io/) or
[aaa.emsign.filippo.io](https://aaa.emsign.filippo.io/) through the running proxy. Both
presented a denied intermediate on 2026-10-26. With verification off they should still fail
through interception. Public sites can change or disappear, and browsers may already reject
them independently; they are not automated test dependencies. Use a fresh connection after
changing the menu setting.

With verification off, the policy can check only certificates the upstream presents. A
withheld issuer cannot be inferred from the leaf alone. With verification on, the policy
also checks the platform-verified chain, including its trust anchor. Excluded/pass-through
connections are not decrypted and cannot be checked. A rejection does not create a
certificate-trust bypass exception.

The deterministic FFI regression covers TCP and QUIC, both verification modes, trusted and
untrusted CAs, hostname mismatch, expiry, denied issuers, and an omitted-issuer control:

```sh
cd tproxy_ffi_e2e
cargo test --test e2e ffi_contract_upstream_certificate_policy_tcp_and_quic
```

Its additional trust anchor is gated behind the Rust `e2e` feature and does not install
anything in the system trust store. The harness builds that feature automatically; a custom
`RAMA_TPROXY_EXAMPLE_LIB_DIR` archive must also enable it. Production builds omit it.

## A client's own MASQUE session

The example relays an intercepted client's CONNECT-UDP session to that client's MASQUE
proxy over HTTP/1.1, HTTP/2, HTTP/3 capsules or HTTP/3 native datagrams. Exclusions continue
to forward the encrypted connection untouched. URI templates are forwarded without local
target parsing. The carrier version is preserved and inner UDP payloads are opaque; this
does not perform nested QUIC interception.

Intercepted QUIC connections use the shared MASQUE transport settings (1350-byte initial
MTU and three-minute idle timeout) and HTTP/3 receive budgets. These are negotiated before
HTTP requests reveal whether a connection is used for MASQUE, so they also apply to ordinary
intercepted QUIC traffic. The larger initial MTU makes room for an inner QUIC Initial in a
native datagram; reducing it to 1200 prevents those tunnels from establishing.

The selected datagram relay uses bounded reads and queues, a two-minute idle timeout and a
five-second half-close drain, and aborts on engine shutdown. `just test-e2e` includes
`ffi_contract_own_masque_session_on_every_carrier`, which performs an inner HTTP/3 request
on every carrier, trusts the MITM CA for intercepted cases, checks excluded cases, and
checks prompt engine release.

## Build

```sh
cd ffi/apple/examples/transparent_proxy
just build-tproxy-dev
```

This builds the Rust staticlib and the developer-signed macOS container app + system extension.
Clean signed builds compile both Rust architectures from a pinned source archive.
Developer builds default to Debug. For on-device performance measurements, set
`RAMA_TPROXY_CONFIGURATION=Release` to optimize both Rust and Swift; the app is
then under `.xcode-derived/tproxy-app-dev/Build/Products/Release/`. Developer ID
distribution builds always use Release for both languages.

To build and install an optimized developer-signed app:

```sh
RAMA_TPROXY_CONFIGURATION=Release just install-tproxy-app-dev
```

For a standalone universal Rust library, run `just build-tproxy-rs`. It produces:

```
ffi/apple/examples/transparent_proxy/tproxy_rs/target/universal/librama_tproxy_example.a
```

## Xcode

`/RamaTransparentProxyExample.xcodeproj` is generated using `xcodegen generate`.

This example supports two modes:

- Developer mode: system extension packaging with `Apple Development` signing. This is the default path and is intended for normal developers working locally.
- Distribution mode: system extension packaging with `Developer ID` signing. This is the direct-distribution path an admin or release process uses.

Default local developer commands:

```sh
cd ffi/apple/examples/transparent_proxy
just install-tproxy-dev-reset-profile
```

Developer ID distribution commands:

```sh
cd ffi/apple/examples/transparent_proxy
just install-tproxy-dist-reset-profile
```

That distribution command now performs the full shipping flow: build, sign, notarize, staple, install, then launch.
Before replacing the installed app, the install helper uninstalls both the developer and distribution system-extension bundle IDs first, so switching between Apple Development and Developer ID signing does not leave the old extension active.

Developer mode uses the default Xcode spec at [Project.yml](./tproxy_app/Project.yml).
Developer ID distribution mode uses [Project.dist.yml](./tproxy_app/Project.dist.yml).
The example now follows a Proton-style layout: one transparent proxy system-extension implementation is shared by both modes, and the entitlement difference is controlled by `NE_ENTITLEMENT_SUFFIX` in the Xcode spec. To avoid local code-signature collisions when switching between Apple Development and Developer ID on the same Mac, the developer and distribution modes use different bundle IDs.
The build helpers are:

- [build_tproxy_app_with_signing.sh](./scripts/build_tproxy_app_with_signing.sh) for developer mode
- [build_tproxy_app_with_developer_id_signing.sh](./scripts/build_tproxy_app_with_developer_id_signing.sh) for the raw Developer ID signed build
- [notarize_tproxy_app_with_developer_id_signing.sh](./scripts/notarize_tproxy_app_with_developer_id_signing.sh) for the full Developer ID distribution flow

Both modes use the real system-extension product type. Developer mode uses the plain `app-proxy-provider` entitlement payload, while distribution mode switches the same entitlement template to `app-proxy-provider-systemextension`.

At runtime, the container app menu includes `Rotate CA` — which mints a fresh
CA and swaps it in live over XPC without restarting the proxy (falling back to
wiping the stored blobs, so the next start regenerates, when the proxy is
inactive) — and `Clear CA`, which uninstalls trust and wipes the stored CA
material so the sysext regenerates a fresh CA on its next startup.

## Signing Setup

Apple docs relevant to this demo:

- System extensions overview: https://developer.apple.com/system-extensions/
- Enable app capabilities: https://developer.apple.com/help/account/identifiers/enable-app-capabilities/
- Supported macOS capabilities: https://developer.apple.com/help/account/reference/supported-capabilities-macos/
- Create a development provisioning profile: https://developer.apple.com/help/account/provisioning-profiles/create-a-development-provisioning-profile/
- Apple Developer account roles: https://developer.apple.com/help/account/access/roles/
- Developer ID certificates: https://developer.apple.com/help/account/certificates/create-developer-id-certificates

### Capability Model

This demo uses two different Apple capability/signing models.

Developer mode:

- packaging: system extension (`.systemextension`)
- signing: `Apple Development` with Xcode automatic signing
- Network Extension entitlement payload: `app-proxy-provider`
- intended for local developer builds without requiring Developer ID distribution access

Distribution mode:

- packaging: system extension (`.systemextension`)
- signing: `Developer ID`
- Network Extension sysext entitlement payload: `app-proxy-provider-systemextension`
- container app also has `com.apple.developer.system-extension.install`
- intended for direct distribution outside the Mac App Store

For the App IDs, the practical setup is:

- developer container App ID: enable `Network Extensions` and `System Extension`
- developer sysext App ID: enable `Network Extensions`
- distribution container App ID: enable `Network Extensions` and `System Extension`
- distribution sysext App ID: enable `Network Extensions`

The container app and sysext now share one entitlement template each, with the Network Extension sysext payload switched by `NE_ENTITLEMENT_SUFFIX`:

- developer mode uses `NE_ENTITLEMENT_SUFFIX = ""`
- distribution mode uses `NE_ENTITLEMENT_SUFFIX = "-systemextension"`

### What an admin needs to create

A team `Account Holder` or `Admin` needs to do the one-time Apple Developer portal setup.

1. Create or verify the four App IDs:
   - `org.ramaproxy.example.tproxy.dev`
   - `org.ramaproxy.example.tproxy.dev.provider`
   - `org.ramaproxy.example.tproxy.dist`
   - `org.ramaproxy.example.tproxy.dist.provider`
2. Enable `Network Extensions` on the container app' and sysext App IDs for both developer and distribution modes.
3. Enable `System Extension` on the container app's App ID used for direct distribution.
4. Register the shared app-group identifiers. The entitlement value is
   `$(APP_GROUP_ID)` = `$(AppIdentifierPrefix)` + the bundle base, i.e. prefixed
   with your `<TEAMID>`:
   - `<TEAMID>.org.ramaproxy.example.tproxy.dev`
   - `<TEAMID>.org.ramaproxy.example.tproxy.dist`

   The group is reused as the `NEMachServiceName` prefix; it is not an app-group
   keychain — the CA material lives in the file-based System Keychain.
5. Enable the App Groups capability for the container app and sysext App IDs.
6. Create the Developer ID distribution profiles for the direct-distribution container app and sysext.

### What a normal developer needs locally

A normal developer should use developer mode.

1. Sign in to Xcode with the team account.
2. Let Xcode manage the developer's own `Apple Development` certificate and automatic signing state.
3. Use the developer-mode command:

```sh
just install-tproxy-dev-reset-profile
```

This mode is designed to work for developers who do not have admin-level access to create or distribute `Developer ID` identities. No explicit provisioning-profile selection is documented for this mode. It uses the developer-only bundle IDs `org.ramaproxy.example.tproxy.dev` and `org.ramaproxy.example.tproxy.dev.provider`.

### What an admin or release engineer uses

For the real direct-distribution system extension path, use Developer ID mode. This helper builds the Xcode project in `Release`, lets Xcode perform the final signing pass with hardened runtime and secure timestamps, notarizes the built app, staples the result, and only then installs it:

```sh
just install-tproxy-dist-reset-profile
```

After launch, the app may report that system extension approval is required. The most reliable place to find the approval UI is:

- `System Settings` -> `General` -> `Login Items & Extensions` -> `Network Extensions`

A useful diagnostic command is:

```sh
systemextensionsctl list
```

When approval is pending, macOS prints a hint like:

```text
Go to "System Settings > General > Login Items & Extensions > Network Extensions" to modify these system extension(s)
```

If you only want the signed `Release` app without notarization, use:

```sh
just build-tproxy-dist
```

For distribution mode, the example expects these Developer ID profile names for the distribution bundle IDs `org.ramaproxy.example.tproxy.dist` and `org.ramaproxy.example.tproxy.dist.provider`:

- `Rama Transparent Proxy Example (Host)` (the container app)
- `Rama Transparent Proxy Example (Extension)`

Only for distribution mode, if you intentionally renamed those profiles, should you override:

- `RAMA_TPROXY_CONTAINER_PROFILE_SPECIFIER`
- `RAMA_TPROXY_EXTENSION_PROFILE_SPECIFIER`

If Xcode still fails to find the freshly downloaded Developer ID profiles, you can point the helper at the exact files and let it install them into the standard provisioning-profile directory before building:

- `RAMA_TPROXY_CONTAINER_PROFILE_PATH=/absolute/path/to/Rama_Transparent_Proxy_Example_Container.provisionprofile`
- `RAMA_TPROXY_EXTENSION_PROFILE_PATH=/absolute/path/to/Rama_Transparent_Proxy_Example_Extension.provisionprofile`

Distribution mode also requires a locally available `Developer ID Application` certificate with private key for team `ADPG6C355H`, unless your company uses an equivalent managed-signing service.

It also requires notarization credentials for `notarytool`. Recommended setup:

```sh
xcrun notarytool store-credentials rama-tproxy-notary \
  --apple-id <apple-id> \
  --team-id ADPG6C355H \
  --password <app-specific-password>

export RAMA_TPROXY_NOTARY_KEYCHAIN_PROFILE=rama-tproxy-notary
```

The distribution helper also supports direct environment variables instead of a stored keychain profile:

- `RAMA_TPROXY_NOTARY_APPLE_ID`
- `RAMA_TPROXY_NOTARY_PASSWORD`

### How an admin creates the Developer ID certificate

An Apple Developer `Account Holder` or `Admin` can create the distribution signing certificate using Apple's official Developer ID flow:

- Apple doc: https://developer.apple.com/help/account/certificates/create-developer-id-certificates

The practical steps are:

1. On macOS, prefer generating the Certificate Signing Request (CSR) from `Keychain Access`, not OpenSSL.
   This is the recommended path for this example because the private key stays in the login keychain and the issued certificate can pair with it automatically.
2. In `Keychain Access`, use:
   `Keychain Access` -> `Certificate Assistant` -> `Request a Certificate From a Certificate Authority...`
3. Enter the Apple Developer account email address, choose `Saved to disk`, and generate the CSR on the machine that should hold the private key.
4. Open `Certificates, Identifiers & Profiles` in Apple Developer.
5. Go to `Certificates`.
6. Create a new `Developer ID Application` certificate using that CSR.
7. Download the issued certificate from Apple and open it on the same machine that generated the CSR. Keychain Access should pair it with the private key automatically.
8. If another machine needs to sign, export that identity as a `.p12` from Keychain Access and import it into the login keychain on the signing machine.

Important: Apple lets you download the certificate again later, but not the private key. A usable `.p12` can only be exported from a keychain that already contains both the certificate and its private key.

An OpenSSL-based CSR is possible, but it is easier to end up with a `.crt`/`.cer` file that is not attached to a keychain private key. For this macOS example, Keychain Access is the safer default.

To verify the certificate is available locally:

```sh
security find-identity -p codesigning -v | grep -E 'Developer ID Application|ADPG6C355H'
```

If that command shows no matching identity, Xcode will not be able to perform the Developer ID distribution build.

### Cloud Signing

Teams do not have to distribute the `Developer ID Application` private key to every developer machine. A common alternative is cloud signing or another managed-signing workflow. In that model:

- developers use the normal developer mode locally
- CI or a managed signing service performs the Developer ID signing
- the private key stays in restricted infrastructure rather than being copied to all laptops

This example does not implement a specific cloud-signing provider, but the distribution mode is compatible with that workflow: the important requirement is that the final distribution build is signed with the correct `Developer ID Application` identity and the matching distribution provisioning profiles.

### Sanitizer coverage

`just test-e2e-sanitizers` runs two complementary passes. Rust AddressSanitizer
exercises the FFI stress cases for memory errors such as use-after-free; ASan
does not detect data races. Swift ThreadSanitizer covers instrumented Swift-side
code, but it does not instrument the linked Rust static library. The combined
recipe therefore does not claim complete Rust race coverage.

### Why the split exists

A non-admin developer cannot usually rely on self-service `Developer ID` signing the way they can rely on `Apple Development` signing in Xcode.

So this example demonstrates both:

- the local-developer workflow companies need for day-to-day development
- the Developer ID system-extension workflow companies need for shipping a directly distributed macOS L4 proxy

## Logs

### UDP diagnostics

Run the Swift and Rust FFI regression suites with `just test-e2e`. The standalone
protocol probe supports DNS, NTP, HTTP/3, and controlled UDP echo workloads:

```sh
just udp-probe --help
```

The example's marker/hold/sink path requires the explicit Rust `e2e` feature and
`udp_e2e_mode` launch configuration. Ordinary builds reject that configuration.
Use that feature only for a diagnostic build; it is disabled by default.

UDP overload is bounded and lossy. Swift retains an admissible prefix of each
Apple read completion; excess datagrams are dropped with sampled diagnostics.
Under Rust global-byte exhaustion, one FIFO probe lease admits one datagram.
The remainder of that completion competes for ordinary capacity and can be
rejected while other flows wait. ACKs identify the exact probe owner and do not
reserve a whole read batch. These bounds protect memory and fair recovery;
heavy QUIC throughput still needs signed, on-device qualification.

UDP has no idle timer by default: closing a UDP flow ends the app's socket for
good. UDP counts toward the shared 450-flow soft cap and 500-flow hard cap, and
the pressure reaper evicts idle UDP flows (longest idle first) once no idle TCP
flow is left to evict. Both reaps use the same idle floor.

UDP the example passes through (DNS on port 53, `udp_passthrough_ports`) is
relayed untouched by the engine rather than declined, since declining a UDP
flow can panic the kernel. Those flows count toward the same caps.

## Troubleshooting

`NEVPNConnectionErrorDomainPlugin code=6` is usually a follow-up to either
stale registration or a previous provider crash, not the root cause. A
"works after reinstall" outcome only proves the registration/profile
layer was reset — it does *not* prove the original runtime bug is fixed.

### Decision tree

1. `systemextensionsctl list | grep 'org\.ramaproxy\.example\.tproxy'`:
   if nothing is registered or the state is not `[activated enabled]`,
   run `just install-tproxy-dev` and approve in System Settings.
2. Replay logs (`log show --last 5m ...`, see commands below) and
   inspect for these patterns:
   - `code=7`, `Plugin failed`, `Plugin was disabled`: provider crashed:
     check `/Library/Logs/DiagnosticReports/` for a fresh `.ips`.
   - `failed activation: error = 1: Operation not permitted` on the XPC
     service: launchd rejected the Mach service registration. Run
     `just install-tproxy-dev-reset-profile` to force `sysextd` to
     regenerate the launchd job from `Info.plist`'s `NEMachServiceName`,
     then verify `MachServices` is present (commands below).
   - `Found 0 extension(s) with identifier ...`: registration missing,
     reinstall.
3. Only when registration is fine *and* the saved
   `NETransparentProxyManager` profile is stale (or you changed
   entitlements / Info.plist keys read at install time): run
   `just install-tproxy-dev-reset-profile`.

### Useful commands

```sh
# Logs for the extension + NE daemons
log show --last 5m --style compact --info --debug \
  --predicate 'subsystem BEGINSWITH "org.ramaproxy.example.tproxy" OR process == "neagent" OR process == "nesessionmanager" OR process == "sysextd"'

# Recent provider crash reports (system-level, NOT ~/Library/...)
ls -lt /Library/Logs/DiagnosticReports/ \
  | grep 'org\.ramaproxy\.example\.tproxy\.dev\.provider' | head -5

# launchd job's MachServices block — should list the NEMachServiceName,
# i.e. <TEAM>.org.ramaproxy.example.tproxy.dev.provider.<version> => 0
sudo launchctl print system/org.ramaproxy.example.tproxy.dev.provider \
  | grep -A 5 -i machservices

# Installed-binary entitlements + Info.plist (rules out signing / plist drift)
codesign -d --entitlements - \
  /Library/SystemExtensions/*/org.ramaproxy.example.tproxy.dev.provider \
  2>&1 | grep -A2 -E 'mach-register|NEMach|networkextension'
plutil -p /Library/SystemExtensions/*/\
org.ramaproxy.example.tproxy.dev.provider.systemextension/Contents/Info.plist \
  | grep -E 'NEMach|TProxy|XpcService|BundleVersion'
```

### TCP payload view sizing

`TransparentProxyConfig::with_tcp_payload_view_max_bytes(bytes)` controls the
maximum Swift TCP read/promotion/write view, independently of the per-writer
queue and aggregate retained-payload budget. The default remains 64 KiB.
The example accepts `"tcp_payload_view_max_bytes": 262144` in its opaque JSON
config to request 256 KiB when creating a new engine. This is a deployment
setting, not a live per-flow control or a TCP socket/window size.

The effective value is clamped to at least one byte, the configured writer cap
(default 256 KiB), and headroom beside one writer retry plus the minimum UDP
reserve. Increasing it does not increase the default 64 MiB aggregate envelope
or preallocate that many bytes per flow. Swift retains and charges the complete
backing allocation until its last owner releases it. At the minimum aggregate
budget with an 8 MiB writer, even a requested 256 KiB view is clamped to 64 KiB.
Rust and Swift artifacts must be rebuilt together for the added FFI getter.

Keep 64 KiB as the general default: local loopback comparisons found 256 KiB
improved download throughput and CPU use, but increased CPU use for concurrent
uploads without improving throughput. Use the setting for deployment-specific
measurements before raising it. Run `just bench-tcp-payload-views --out PATH`
from this directory to compare 64/128/256 KiB; local result artifacts belong in
`benchmarks/`, which is excluded from git.

### Allocator memory snapshot

The signed container can query the already-running provider without launching
the menu app, activating the extension, changing a profile, or requiring sudo:

```sh
/Applications/RamaTransparentProxyExampleContainer.app/Contents/MacOS/RamaTransparentProxyExampleContainer \
  --allocator-stats > /tmp/rama-allocator-stats.json
```

Use this flag alone. The command uses the existing XPC peer checks (same signing
team and exact container/provider identifiers), prints one JSON reply, and exits
nonzero on unavailable statistics, connection errors, or a 10-second deadline.
The container must match the installed provider's versioned Mach service name.
It does not start an inactive proxy.

Default builds enable jemalloc statistics. A snapshot refreshes the statistics
epoch once, then reads byte counts (`allocated`, `active`, `resident`, `metadata`,
`mapped`, `retained`), all-arena dirty/muzzy page counts, page size, arena limit
(`narenas`), and
background/decay settings. Each optional setting has a `value` or an `error`;
unsupported settings are not reported as zero. `arenas_*_decay_ms` are defaults
for new arenas, not an assertion about each existing arena. System-allocator
builds (`--no-default-features`, including ASan) explicitly report unavailable.

Compare snapshots from the same provider PID at baseline, load, and idle tail.
`allocated` estimates live jemalloc allocations, `active` includes fragmentation,
and `resident` estimates resident pages including allocator metadata and dirty
pages. `mapped` counts mapped active extents; `retained` is reserved virtual
memory and is not an RSS count. These readings exclude Swift/Apple malloc
and are not an atomic snapshot of a busy process; thread caches and collection
timing also affect accounting. Pair them with RSS/`vmmap`, alongside measured workload latency and throughput. The diagnostic never purges arenas, flushes caches,
or changes decay/background-thread policy; enabling statistics adds accounting
overhead that belongs in the subsequent performance qualification. Refreshing
statistics also takes allocator locks and has a cost; use occasional diagnostic
samples rather than treating this as a per-flow or high-frequency monitor.

The example keeps jemalloc's default decay policy. Measure live allocations,
fragmentation, and process footprint before changing that policy. A whole-process
RSS limit must account for the configured Swift writer and UDP staging envelopes,
Rust retained payloads, runtime overhead, and Apple framework allocations.

### Wire capture (for diagnosing TLS / handshake issues)

`tcpdump` on `en0` captures the **egress** side (provider ->
upstream). The **ingress** side (browser -> provider) lives in
the kernel's NECP pipe — no interface, not visible to
`tcpdump`. Egress is usually enough to spot a malformed
ClientHello, missing SNI, wrong ALPN, or an upstream alert.

```sh
sudo tcpdump -i en0 -s 0 -C 100 -W 5 -w /tmp/rama-tproxy.pcap
```

To decrypt the egress TLS in Wireshark, enable the `Log TLS Session Keys`
menu toggle (a runtime XPC command). The sysext then writes NSS-format key-log
lines to `<storage_dir>/keylog/sslkeylog*`; point Wireshark's TLS dissector at
that file and the egress handshake becomes plaintext.

### Reinstall recipes

- `just install-tproxy-dev` — rebuilds + reinstalls everything, leaves
  the saved `NETransparentProxyManager` profile in place. Fixes stale
  registration.
- `just install-tproxy-dev-reset-profile` — same, plus launches with
  `--reset-profile-on-launch` so the saved profile is recreated and
  `sysextd` re-reads `Info.plist`. Required when changing
  `NEMachServiceName`, entitlements, or other install-time keys.

### Diagnosing sleep/wake connectivity loss

Symptom: after the machine sleeps and wakes, internet stops — apps hang,
nothing loads — and it stays broken until the proxy is restarted. The
provider is still alive (same PID) and still *intercepts* flows; the
egress side just moves no data.

Reproduce deterministically (locks the screen for ~100s — detach the
Xcode debugger first, an attached debugger keeps the machine awake):

```sh
for i in $(seq 1 20); do
  echo "===== cycle $i — $(date) ====="
  sudo pmset schedule wakeorpoweron "$(date -v+60S '+%m/%d/%y %H:%M:%S')"
  sudo pmset sleepnow
  # script resumes on wake; fire fresh flows to two destinations
  sleep 1
  curl -sS -o /dev/null --max-time 5 -w 'curl1 %{http_code} t=%{time_total}\n' https://example.com/ &
  curl -sS -o /dev/null --max-time 5 -w 'curl2 %{http_code} t=%{time_total}\n' https://cloudflare.com/ &
  wait
  sleep 5
done
```

Capture **while still broken** (within minutes — `log show` only keeps
`.info`/`.debug` for a short rolling window). Note the predicate adds
`com.apple.network`, which logs the egress `NWConnection` / NECP path
detail the standard bundle predicate omits:

```sh
DEST=$(mktemp -d /tmp/rama-tproxy-wake.XXXXXX)
log show --last 8m --style ndjson --info --debug \
  --predicate 'subsystem BEGINSWITH "org.ramaproxy.example.tproxy"
            OR subsystem == "com.apple.networkextension"
            OR subsystem == "com.apple.network"' \
  > "$DEST/system.ndjson"
echo "$DEST"
```

TCP establishment and close logs join on `flow_id`. Establishment records include
`ready`, errors, requested `allow_proxy`, applied `proxy_policy`, and actual
`used_proxy`. Failed establishment normally has no report: policy, timing, error
and flow metadata remain available; proxy use stays unknown.

`NwEgressParameters.allow_proxy` defaults to `false`:

| Configuration | `proxy_policy` | Behavior |
| --- | --- | --- |
| Proxy allowed | `allowed` | System proxy selection permitted |
| Proxy denied, trait enabled and symbol available | `no_proxy_applied` | Apply no-proxy and prefer-direct controls |
| Proxy denied, trait disabled or symbol unavailable | `prefer_direct_only` | Prefer direct; proxy fallback remains possible |

The example opts into the `PrivateNetworkProxyControl` SwiftPM trait. Library
consumers must enable it explicitly (Swift 6.1+):

```swift
// Add to the existing Rama .package(...) dependency:
traits: ["PrivateNetworkProxyControl"]
```

With XcodeGen 2.46+, add `traits: [PrivateNetworkProxyControl]` under the Rama
package reference; direct SwiftPM builds use `--traits PrivateNetworkProxyControl`.
Keep Rust and Swift dependencies on the same Rama revision. Traits are additive
across the dependency graph: another dependency can enable this trait too.

Without the trait, the private lookup and call are excluded from production code.
`just test-private-api-trait` verifies both builds. The private control is
unsupported by Apple and unsuitable for App Store submissions; validate deployed
OS versions. Neither control bypasses VPNs or other NE providers.
`preserve_original_meta_data` keeps stamping on by default. Disabled establishment
logging skips report collection; enabled logging retains full flow metadata
without separate per-flow warnings.

Run from this directory:

```sh
just test-egress-policy
just test-egress-policy-deep Wi-Fi
```

CI covers Debug, Release, ASan and TSan without system changes, reusing full-suite
coverage. The focused harness rejects skipped required tests and uploads evidence.
On macOS 12-13, it reports the proxy-configuration tests that require macOS 14.

`just test-private-api-availability` checks private API exports in the newest
installed Xcode's macOS/iOS SDKs and calls them on macOS and an iOS simulator.
Pass `--stable` to use the runner's system-selected Xcode. Daily unstable CI discovers GitHub's
newest Xcode runner, selects its newest Xcode (including betas), and downloads a
matching iOS runtime. It also runs
Apple FFI/NE tests, Release and sanitizer egress tests, XPC checks, and an unsigned
extension build. Reports name the exact versions; this follows GitHub's image
updates, not Apple's release day. It does not verify physical iOS devices,
system PAC behavior, or signed attribution.

`test-egress-policy-deep` needs `sudo` on an isolated development Mac. It runs
Debug, Release, ASan and TSan adapter tests, then verifies live PAC selection and proxy
contacts for all three policies. It restores proxy settings after failures and
interrupts, and prints a recovery command for power loss or forced termination.
Send back the printed `report.zip`; it excludes the saved settings snapshot.
Skipped required tests fail validation. Signed NE interception and downstream
identity stamping require a separate signed observer; this harness does not
verify them. If the allowed case stalls, check the recorded connection path:
a VPN may route outside the service whose PAC was configured.

Promoted relays emit `transparent proxy tcp bridge handed off` with
`mode=promoted`, `counters_scope=until_handoff`, and
`bytes_received_until_handoff` / `bytes_sent_until_handoff`. These describe the
Rust bridge only, not final connection totals or the time of transport closure.
Use Swift terminal diagnostics to investigate the relay's actual teardown.

Failure signature of intercept-but-no-forward on the Rust data path:

1. `transparent proxy tcp flow closed` with `bytes_sent=0` (client request
   received, nothing returned), and many closes with `age_ms < 50` (flows
   torn down almost immediately).
2. Apple `... Closing reads ... closed by plugin` immediate-EOFs.

The lifecycle lines are just `system sleep` / `system wake`: sleep is a
brief pause-and-return (no engine drain, no flow teardown), and flows
that don't survive the suspend are reaped post-wake by the per-flow
`.failed` path. The historical root cause here was a blocking on-sleep
engine drain that wedged on a non-yielding task and left the proxy
intercepting traffic it could no longer forward — do not reintroduce a
blocking drain on the sleep path.

Triage one-liners over the captured bundle:

```sh
B="$DEST/system.ndjson"
# egress health: client requests that got a reply (bytes_sent>0) vs total
grep 'tcp flow closed ' "$B" | grep direction=ingress \
  | grep -oE 'bytes_sent=[0-9]+' | awk -F= '{t++; if($2>0)o++} END{printf "%d/%d replied\n",o,t}'
# immediate-EOF count (sub-50ms closes)
grep 'tcp flow closed ' "$B" | grep -oE 'age_ms=[0-9]+' | awk -F= '$2<50{n++} END{print n" closes <50ms"}'
```

Confirm it's the proxy, not the link: while broken, restarting **only**
the proxy (`just install-tproxy-dev`, or toggling the profile) restores
connectivity without a reboot. (For the consuming product, replace the
`org.ramaproxy.example.tproxy` ids with that product's subsystem /
provider ids.)

## Stress and resource measurements

With the proxy installed and active, run:

```sh
just stress-traffic --duration 120 --concurrency 32
just stress-traffic --help
just test-tools
```

The load tool cycles through HTTP, HTTPS HTTP/1.1, HTTP/2, large downloads, and
POST uploads. Use `--http-url` and `--https-url` to target a controlled HTTP test
server implementing `/method`, `/bytes?size=N`, and `/octet-stream`. Requests
stop starting at the duration limit; in-flight requests get up to 20 seconds to
finish. Interrupting stops new requests and waits for that bounded drain.

JSON results report request counts, failures, downloaded bytes, throughput, and
an upper bound on p95 latency from power-of-two millisecond buckets. Curl errors,
truncated responses, and HTTP failures produce a nonzero exit. The tool does not
change proxy configuration or infer a memory threshold from traffic results.
Compare equivalent workloads with and without the proxy and measure the provider
separately using the tools below.

`just test-tools` runs ShellCheck (`brew install shellcheck`) and the pressure-parser,
protocol-probe, and HTTP-load regressions. A skipped test fails the gate. `just test-pressure-telemetry` runs the native
Swift/Rust pressure tests and checks their emitted events with the parser.
The full `just run-tproxy-ffi-e2e-swift` suite includes this check. Parse retained os_log
records with the command below. It reports malformed telemetry and sampled drops;
a successful parse does not prove a workload or pressure recovery was exercised.

```sh
just pressure-log provider.ndjson --pid 12345 \
    --subsystem org.ramaproxy.example.tproxy.dev.provider
```

### Apple-native resource and leak inspection

The sysext runs as root, so most of the inspection commands need
`sudo`. Resolve the PID once and reuse:

```sh
PID=$(pgrep -f org.ramaproxy.example.tproxy.dev.provider)
echo "$PID"
```

| Tool | Command | Use for |
|---|---|---|
| `ps` | `ps -o pid,rss,vsz,%cpu,state -p $PID` | Snapshot RSS / VM size / CPU. |
| `top` | `top -pid $PID -stats pid,rsize,vsize,csw,faults` | Live RSS, context switches, page-faults. |
| `vmmap` | `sudo vmmap --summary $PID` | VM region totals (look for unbounded MALLOC_TINY / MALLOC_LARGE growth). |
| `heap` | `sudo heap $PID` | Heap snapshot — counts and total bytes per allocation class. Diff two snapshots after stress to find unbounded growth. |
| `leaks` | `sudo leaks $PID` | Walks the heap, reports cycles. The textbook signal for retain-cycle leaks (Swift dispatcher, ObjC cycle through `NWConnection.stateUpdateHandler`). |
| `sample` | `sudo sample $PID 10 -file /tmp/sample.txt` | 10-second sampling stack profile — find tight loops or wedged threads. |
| `lsof` | `sudo lsof -p $PID \| grep -E "TCP\|UDP"` | Open kernel socket count — should not climb monotonically across long runs. |

A typical leak-hunt loop while stress is running:

```sh
PID=$(pgrep -f org.ramaproxy.example.tproxy.dev.provider)
sudo heap $PID > /tmp/heap.before.txt
just stress-traffic --duration 180
sudo heap $PID > /tmp/heap.after.txt
diff /tmp/heap.before.txt /tmp/heap.after.txt | head -60
sudo leaks $PID
```

For richer analysis use **Instruments.app**:

- `Leaks` template — graphs retain cycles. Open Instruments, choose
  the `Leaks` template, attach to the sysext PID, run `just
  stress-traffic` in another terminal. Cycle-detected allocations
  appear in the Leaks track with their full retain graph.
- `Allocations` template — show allocation counts over time per
  type. Useful for finding "this kind of object grows linearly with
  flow count and never deallocates".
- `Time Profiler` template — sample-based CPU profile while stress
  runs. Catches busy-waits / runaway loops.

Instruments needs the `com.apple.security.get-task-allow`
entitlement on the target binary or admin attach permission. The
demo's Apple-Development-signed dev sysext has it during developer
mode; the Distribution build does not (the entitlement is stripped
at notarisation).

### Cross-checking with the structured event stream

Per-flow byte counts and close reasons land in the unified system
log (`subsystem BEGINSWITH "org.ramaproxy.example.tproxy"`). For a single
flow id, ingress and egress events are emitted separately —
`bytes_received` / `bytes_sent` on each event are RELATIVE to the
side the bridge is on (use the `direction` field to interpret).

```sh
log show --last 5m --predicate 'subsystem BEGINSWITH "org.ramaproxy.example.tproxy"' \
  --info --debug | grep -E 'flow_id|tproxy.+flow closed'
```

If the dial9 runtime is wired (it is in this demo), each intercept
also produces a `TproxyFlowOpened` / `TproxyFlowClosed` pair in the
trace. `dial9-viewer` plots the per-flow lifecycle alongside Tokio
runtime events.

## Observability with dial9

This example always builds with [dial9](https://github.com/dial9-rs/dial9)
runtime telemetry on. Wiring + tuning knobs live in
[`tproxy_rs/src/dial9.rs`](./tproxy_rs/src/dial9.rs); a misconfigured
build falls back to a plain runtime rather than failing the engine
build. Traces land at `<storage_dir>/dial9-traces/` — for this demo
that resolves to `/var/root/Library/Application Support/rama/tproxy/dial9-traces/`.
The test harness wires no storage directory through, so it stays plain.

### Reading traces

The trace is a self-describing binary stream from
[`dial9`](https://github.com/dial9-rs/dial9).
Triage with `dial9-viewer` (GUI timeline), or decode programmatically
with [`dial9-trace-format`](https://docs.rs/dial9-trace-format/latest/dial9_trace_format/). Follow
the upstream docs for current install + command surface.

The extension emits structured `tracing` events on the
`org.ramaproxy.example.tproxy` subsystem with field names that match
the dial9 events. Typical workflow: spot a problem in the system log,
lift `flow_id` or similar, then filter the dial9 trace by it.

```sh
log stream --level debug --style compact \
  --predicate 'subsystem BEGINSWITH "org.ramaproxy.example.tproxy"'
log show --last 1h --style compact --info --debug \
  --predicate 'subsystem BEGINSWITH "org.ramaproxy.example.tproxy"'
```

Widen to Apple's subsystems for NetworkExtension-side issues:

```sh
log show --predicate '(subsystem BEGINSWITH "org.ramaproxy.example.tproxy") || \
                      (subsystem == "com.apple.networkextension") || \
                      (subsystem == "com.apple.network")' \
  --info --debug --last 30m
```

### Bundle everything for offline triage

For an application-integrated export, use the completed-segment copy shown in
[the local recording example](../../../../examples/src/dial9_local.rs). It reports
files missed during eviction and omits active files. The manual live-directory
copy below can race rotation and include an incomplete active segment.

Hand a single tmp dir to a teammate, an LLM, or `dial9-viewer` —
pulls the dial9 traces from the sysext storage (sudo), the last fifteen minutes
of relevant `log show` output, and any recent provider crash reports:

```sh
DEST=$(mktemp -d /tmp/rama-tproxy-bundle.XXXXXX) && \
sudo cp -R "/var/root/Library/Application Support/rama/tproxy/dial9-traces" "$DEST/"

log show --last 15m --style ndjson --info --debug \
  --predicate 'subsystem BEGINSWITH "org.ramaproxy.example.tproxy" OR subsystem == "com.apple.networkextension"' \
  > "$DEST/system.ndjson"

sudo log collect --last 15m --output "$DEST/system.logarchive" \
  --predicate 'subsystem BEGINSWITH "org.ramaproxy.example.tproxy" OR subsystem == "com.apple.networkextension"'

setopt NULL_GLOB
sudo cp /Library/Logs/DiagnosticReports/org.ramaproxy.example.tproxy.dev.provider*.ips "$DEST/" 2>/dev/null || true
unsetopt NULL_GLOB

sudo chown -R "$(id -u):$(id -g)" "$DEST"
echo "$DEST"
```

Open the directory with `dial9-viewer serve --local-dir "$DEST/dial9-traces"`, point an
agent at it, or grep the NDJSON log alongside the binary trace.

### Caveats

- ~1 MiB buffer per OS thread. Fine for this demo; reconsider for
  high-thread workloads.
- Profiling sources are configured separately. Linux supports additional kernel
  and CPU diagnostics; consult dial9 for platform requirements.
- Runtime handles preserve telemetry when spawning from Swift dispatch queues.
  The provider identity and flow id identify the native flow; trace flow and
  operation ids connect its policy and protocol work.

### See also

[dial9 book chapter](https://ramaproxy.org/book/dial9.html),
[Netstack.FM⁠® ep. 37](https://netstack.fm/episodes/dial9-from-black-box-to-insight-in-tokio), and
[`production_use.rs`](https://github.com/dial9-rs/dial9/blob/HEAD/dial9/examples/production_use.rs)
for operator knobs (CPU profiling, S3 upload, schedule-event capture)
the demo keeps off by default.

### QUIC interception policy and browser testing

The demo uses `QuicPeekFallbackPolicy::ALL`: every un-inspectable association is
forwarded untouched, including malformed flights, exhausted peek budgets and
expired deadlines. This is best-effort interception. A client can intentionally
avoid inspection; do not treat this configuration as an enforcement boundary.
The `tproxy quic fail-open fallback:` log message records the rejection class
without client metadata.

To reject malformed, over-budget and stalled flights while allowing unsupported
versions to reach a server for version negotiation, use
`QuicPeekFallbackPolicy { unsupported_version: true, ..QuicPeekFallbackPolicy::NOT_QUIC }`
at the policy call in `tproxy_rs/src/quic.rs`. `NOT_QUIC` also rejects unsupported
versions. These policies still forward non-QUIC traffic; applications enforcing
an all-traffic rule must configure that separately.

When NE supplies the application's audit token and a concrete local socket address,
the demo registers independent MITM endpoints within that process's policy domain. A new
flow carrying an existing connection ID is routed during the inspector's first receive,
without repeating inspection or creating another origin connection. QUIC still
authenticates the packet and validates the path; the connection and HTTP/3 relay belong
to the provider scope, so closure of the original flow does not end them. Replies retain
the original server address through NE's `sentBy` mechanism. Other processes and
other destinations remain separate routing keys. Missing identity/address metadata
keeps the existing isolated-flow behavior rather than guessing which process owns a path.

Each connection's path adapter polls transports directly without another payload queue. The existing
demux still uses the engine's global queued-byte budget. `QuicMitmIngressByIdentity` bounds
process identities and their registered connections; the platform supplies the trusted identity key. Unknown connection IDs retain the configured fallback policy;
a matched connection never falls back to raw forwarding on a later error. This is local
application socket migration: ordinary router NAT rebinding affects the proxy's upstream
connection and does not require joining NE ingress flows.

Firefox can trust the interception CA yet abandon HTTP/3 because of its
third-party-root policy. For an explicit interception test, import the demo CA
into a disposable Firefox profile and set
`network.http.http3.disable_when_third_party_roots_found=false` there. Keep
certificate verification enabled. See [Mozilla's explanation](https://bugzilla.mozilla.org/show_bug.cgi?id=1985341).
A later successful page load alone does not prove HTTP/3 interception: check
`HTTP/3` and the `x-rama-mitm: h3` response header.

On macOS, Chromium QUIC currently encounters [Apple FB23636906](https://developer.apple.com/forums/thread/770707):
IP-level socket options on NE-diverted UDP sockets fail with `ECONNRESET`, causing
Chromium to close before sending its Initial. Ordinary browsing can fall back to
TCP; forcing QUIC prevents that fallback. Use the local QUIC MITM example for
Chromium relay tests. This limitation also occurs with the QUIC inspector disabled.

Any on-device test that enables the transparent proxy must install/open, test and
quit the app in one bounded script with an exit trap, so a failed run restores
connectivity. Do not leave a diagnostic build running after the test.

### QUIC migration resource settings

The startup JSON `quic_migration` object accepts `max_process_identities` (default 128),
`max_registered_connections_per_process` (256), `max_paths_per_connection` (4), and
`path_validation_timeout_ms` (5000, at most 60000). Process identities include their generation,
not just PID. These defaults are bookkeeping budgets, not measured concurrency ceilings;
registration is allocated on demand, independently of flow admission. At capacity new
connections continue without cross-flow migration registration. Idle identities are evicted.
A registration lasts until its connection ends; obsolete paths are evicted while the active
validated path (or original handshake path) is protected. At least two path slots are required.
The validation deadline removes a new path unless it becomes the active validated path.

Provider network observations trigger an egress policy through `QuicMigrationLayer`. The
factory reuses the initial UDP connector target and extensions. Failure keeps the existing
transports in this example; deployments forbidding the old route can configure Close instead.
See the [migration guide](https://ramaproxy.org/book/proxies/quic_migration.html).
