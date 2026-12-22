# Native app profiles

Run the [Android](android/src/main/java/org/ramaproxy/fp/Probe.kt) or
[iOS](ios/Sources/Probe.swift) probe against a collector, or capture a test app
through a proxy. Use your own device, emulator, automation or device farm.
`rama serve fp` and `rama serve proxy` are reference implementations. A custom
Rama service can use the same [capture and export APIs](../../docs/book/src/intro/user_agent_capture.md).

| Platform | Exported client | Implementation | WebSocket echo | Session proxy test |
| --- | --- | --- | --- | --- |
| Android | Dalvik | HttpURLConnection / HttpsURLConnection | No | Yes |
| Android | OkHttp | OkHttp | Yes | Yes |
| Android | Cronet | Embedded Chromium Cronet | No | No |
| iOS | UrlSession | URLSession, identified by CFNetwork | Yes | Yes |
| iOS | Alamofire | Alamofire over URLSession | Yes | Yes |

Keep exports separate when a library sends the same User-Agent on different
OS versions. The receipt records the OS. A custom User-Agent can hide the library.

## Reproduce the checks

From the repository root, put OpenSSL 3, PostgreSQL 17 tools, curl, jq and Python 3.9+
on PATH. Use a fresh output directory and disposable devices. For packet checks,
use the browser suite's locked Python environment and allow `dumpcap` to capture
loopback traffic. Install Wireshark CLI tools including `tshark`.

```sh
cargo build --locked -p rama-cli
uv sync --frozen --project examples/tests
export PATH="$PWD/examples/tests/.venv/bin:$PATH"

# Android, with a running emulator and adb on PATH
bash rama-fp/mobile/matrix.sh android /tmp/android-evidence "$PWD/target/debug/rama" --wire

# macOS with Xcode, XcodeGen and an installed iOS simulator runtime
bash rama-fp/mobile/matrix.sh ios /tmp/ios-evidence "$PWD/target/debug/rama" --wire
```

Omit `--wire` to skip packet tools and the uv environment. Android needs
the JDK, Gradle and SDK versions in [gradle.properties](android/gradle.properties).
Use a disposable Android 14+ Google APIs emulator with `su` and `nsenter`.
Set `ANDROID_SERIAL` if multiple devices are connected. The test APK trusts
temporary certificates only for the two loopback fixture addresses. Remove it
after testing. The iOS script creates a simulator and deletes it on exit.

The [workflow](../../.github/workflows/browser-fingerprinting.yml) selects
the newest three Google APIs emulator levels and up to three installed
iOS majors, using the newest available patch on each runner. Only the
newest OS runs all three library rows.

[versions.py](versions.py) reads live release metadata from Maven and GitHub
(`gh` required for iOS). It pairs the newest two SDK-compatible OkHttp 5.x
lines and the latest 4.x with three embedded Cronet milestones. iOS uses
the latest three stable Alamofire minor lines. Preview versions are excluded.

Gradle prefers [Google’s Maven Central mirror](https://docs.cloud.google.com/docs/buildpacks/java#google_cloud_hosted_maven_central_mirror)
for cold builds. Version discovery queries Central first and falls back to
the mirror. Manual CI runs can populate the branch’s Gradle cache.

Local runs use row zero by default. Set `MOBILE_ROW=1` or `2` for an earlier
row, or `MOBILE_HISTORY=true` for all three. Each output directory contains
the OS receipts, exports and `libraries.json`. Set `MOBILE_LIBRARIES` to an
absolute path to that file to repeat a row without querying release catalogs.

Start the scheduled jobs manually on the selected branch with

```sh
gh workflow run browser-fingerprinting.yml --ref main -f only=mobile-apps
```

### Read the evidence

- **Proxy** — Each supported SDK sends a fresh HTTP and HTTPS GET. The inspector
  exports those connections, the CLI uses the exports, and the inspector exports
  the new connections separately. Both `proxy-*-comparison.json` reports require
  complete coverage. Cronet uses system proxy settings, which the probe leaves alone.
- **Direct** — The probe runs cleartext, TLS with HTTP/1.1 only, negotiated
  HTTP/2 or HTTP/1.1, then two launches for Alt-Svc discovery and QUIC.
  `h1-comparison.json` and `comparison.json` compare the CLI replays with
  their respective native archives. Inspect unexercised scopes. Stateful
  cookie, redirect and concurrent probes are capture checks. The CLI repeats
  the secure WebSocket handshake and checks the echo with a fresh cookie.
  Cronet and at least one iOS client must negotiate HTTP/3. For the last
  Android launch, the probe supplies a QUIC hint for the collector. Cronet
  requires a known system root for QUIC, so [the fixture](android/fixture/quic.sh)
  adds the disposable CA to a temporary copy of the trust store inside the
  probe process only. Stopping the process discards it. Standalone app runs
  use ordinary discovery and need no privileged setup.
  HTTP/3 replays the same ten requests in order on one connection. The three
  POSTs select their captured QPACK variants by content-type encoding.
- **Packets** — `wire-comparison.json` compares the first TCP ClientHello's
  retained fields and ordered HTTP/1.1 and HTTP/2 request headers for the
  replay cases. It substitutes the changing fixture authority.
  **HTTP/1.1 exception** — A single-version archive narrows ALPN to HTTP/1.1.
  When the native offer also included h2, the TLS check compares the narrowed
  offer and sets `alpn_narrowed` to true. The raw ClientHellos differ.
  Packet files and TLS keys stay in the
  temporary fixture directory. The report contains no raw header values.

## Capture your own app

For a configurable test app, send requests to your collector. The reference
server accepts the supported methods at `/report` and returns HTML. For TLS,
terminate it at the collector so it sees the device handshake. See the
[direct setup](../../docs/book/src/intro/user_agent_capture.md) for certificate,
database and export commands. Enter the origin in the probe UI or run
`python3 rama-fp/mobile/run.py android https://fp.example.org receipt.json`
against an installed debug probe. Use `ios` with `UDID` for the simulator.

To keep the app's API unchanged, use a test build that honors an HTTP proxy
and trusts a temporary CA. Use only a test target you control. A pinned app
may need a dedicated test configuration. HTTP CONNECT covers TCP traffic.

1. Start a [scoped inspector](../../docs/book/src/intro/user_agent_capture.md#with-the-mitm-proxy).
   Choose a bind address reachable from the test device. Keep the inspector private.

   ```sh
   rama serve proxy --bind 127.0.0.1:8080 --mitm=127.0.0.1:0 \
     --mitm-scope none --mitm-ca-cert rama-ca.pem
   ```

2. Trust the CA in the test build and configure its proxy. On the Android
   emulator the host is `10.0.2.2`, on the iOS simulator use `127.0.0.1`.
   Use the app, select only the test hosts in **Hosts**, then reconnect.
3. Exercise a request. Confirm the inspector shows its method, User-Agent
   and, for HTTPS, the device handshake. Export the selected exchanges to
   `sample-1.json`. Automation can use the [inspector API](../../rama-cli/src/cmd/serve/proxy/dashboard/inspector-api.md).
4. Inspect the archive and replay the same operation through the inspector.
   Substitute your exact UA and target. Supply request-owned fields such as
   cookies, body type and connection headers when present.

   ```sh
   rama ua view sample-1.json
   rama --emulate=sample-1.json --proxy http://127.0.0.1:8080 \
     --cacert rama-ca.pem -H "User-Agent: $UA" "$TEST_URL"
   ```

5. Export **only the new exchanges** as `replay-1.json`. Repeat with five
   independent samples of your choice. Compare each pair locally. A mismatch
   exits nonzero and the JSON identifies the differing fields or missing scopes.

   ```sh
   for i in 1 2 3 4 5; do
     rama ua compare --native-replay "sample-$i.json" "replay-$i.json" \
       > "comparison-$i.json" || exit 1
   done
   ```

6. Stop the proxy and remove temporary trust and proxy settings. Keep all
   private samples, exports and inspector tokens out of source control.

## Optional BrowserStack example

Use an App Automate account with upload access. For your own app, upload its
APK or IPA and run your own UI test. For step 2 above, use BrowserStack Local
with [an upstream proxy](https://www.browserstack.com/docs/app-automate/appium/test-on-internal-network/test-behind-proxy/configure-settings)
at `localProxyHost=127.0.0.1`, `localProxyPort=8080`. Route the test host through
Local, disable provider network logs and confirm the handshake at the inspector.

For the bundled probes, set `BROWSERSTACK_USERNAME` and `BROWSERSTACK_ACCESS_KEY`
and point the driver at a reachable collector with a trusted certificate.

```sh
gradle -p rama-fp/mobile/android assembleDebug
bash rama-fp/mobile/ios/device.sh
python3 rama-fp/mobile/run.py android https://fp.example.org android.json \
  --browserstack rama-fp/mobile/android/build/outputs/apk/debug/RamaFP-debug.apk
python3 rama-fp/mobile/run.py ios https://fp.example.org ios.json \
  --browserstack rama-fp/mobile/ios/build/RamaFP.ipa
```

Export with `rama ua export --output profiles.json` on the collector host.
The nightly jobs use the [same public origins](../browserstack/matrix.py)
on real phones, Android emulators and iOS simulators. The runner obtains a
short-lived site grant over HTTPS. For HTTP it signs a separate five-minute
grant for each host immediately before each attempt. Only the
runner needs `RAMA_FP_STORAGE_COOKIE`. The app sends the grant and
`rama-fp-platform` in the query so libraries such as OkHttp retain their default
headers. An authorized hint only fills an unknown, compatible platform.
Without a valid grant the HTTP observations stay in the public partition.

Only set the cookie for `matrix.sh` when you intend to collect against the
hosted origins after the isolated replay checks. The isolated fixture exports
`mobile-http.json` before TLS and verifies plaintext HTTP/1.1 methods for
every client, including WebSocket upgrades where supported.

The `mobile-browserstack` artifact records each build's libraries, requested
phone, actual OS and per-request protocols. The H2 origin runs every client
except Dalvik. The H3 origin runs Cronet and both Apple clients. A TCP
bootstrap response advertises QUIC and contributes no H3 evidence. WebSocket
upgrades run on H1 and auto. App Automate uses WSS because its cleartext
proxy stalls upgrades. Direct runners exercise both WS and WSS.

Run just the real-device job with the following command.

```sh
gh workflow run browser-fingerprinting.yml --ref main -f only=mobile-browserstack
```

## Maintain the probes

- [scenarios.json](assets/scenarios.json) is packaged into both apps and read by
  the Python validator. Its order is the journey. Give each case a unique name,
  method and optional headers, body, media type, path or parallel count.
  Keep `replay: true` cases first and the plain GET first of all. New operations
  such as WebSockets need an adapter in both clients. Rebuild both apps after edits.
  Browser journeys use the report page's own controls and browser flow definitions.
- The standalone device builds have their own defaults in Gradle and [device.sh](ios/device.sh).
  Keep Android tools in [gradle.properties](android/gradle.properties), plugins in
  [build.gradle.kts](android/build.gradle.kts) and the iOS deployment minimum
  in [project.yml](ios/project.yml).
  Xcode selects the installed runtime. Override the simulator with `MOBILE_SIMULATOR`.
  Appium selects a real phone for each of the three newest stable OS majors
  from App Automate's inventory. Historical library rows run on the newest major.
  Set both `MOBILE_DEVICE` and `MOBILE_OS` to select a different device.
- After updates, rerun both jobs and review the comparison reports. Inspect
  the Android graph with `gradle -p rama-fp/mobile/android dependencies --configuration debugRuntimeClasspath`.

The test apps use Alamofire (MIT), OkHttp, Okio, Kotlin, JetBrains annotations,
AndroidX, Guava ListenableFuture and jsr305 (Apache-2.0), Protobuf Java Lite
(BSD-3-Clause) and [Cronet with bundled notices](https://storage.googleapis.com/chromium-cronet/android/143.0.7445.0/Release/cronet/LICENSE).

### Application products

The [probe manifest](../../rama-cli/src/cmd/serve/fp/identities.json) supplies both builds and the collector.
The native SDK constructs its own User-Agent. Hosted reports identify the installed package in
the query. The collector checks authorization and the complete expected product before storing
a template with the original header. A second local build changes all app fields on the same
device and library row. The matrix rejects differences in the remaining text and publishes
the paired layouts in `app-templates.json`. The second build never uploads observations.

All products use `{name}` and `{version}`. An extra bundle identifier or build number uses
`{package}` or `{build}`. The probe may report a package as its name and a numeric build as its
version. To reproduce such a product pass those two values directly. OkHttp and Dalvik
retain their literal values because the probes supply no app fields.

Use `rama::ua::layer::emulate::AppIdentity::try_new("Maps", "2.1")?` with
`ProfileEmulateLayer::with_app_identity` or insert it into request extensions to override the
layer. Optional `try_with_package` and `try_with_build` default to the name and version.
Without an identity the layer uses Rama’s configured HTTP product. Each template is compiled
once and replay selects among alternatives using the request seed.
