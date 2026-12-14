#!/usr/bin/env bash
# Usage: browserstack.sh <android|ios> <apk|ipa>
# Run from the repo root on an isolated macOS runner. Never expose the inspector
# or an existing capture database to the BrowserStack Local session.
set -euo pipefail

# The shared fixture owns PostgreSQL and re-enters this script with its private DSN.
if [[ -z "${RAMA_BROWSER_TEST_PG_NATIVE:-}" ]]; then
    exec env PYTHONPATH=examples/tests/browser_profile python3 -c '
import native_postgres, sys
sys.exit(native_postgres.run(["bash", *sys.argv[1:]]))
' "$0" "$@"
fi

platform="${1:?expected android or ios}"
app="${2:?expected APK or IPA path}"
out="$RUNNER_TEMP/real-device"
port=58089
rama=target/ci/rama
export BROWSERSTACK_LOCAL_IDENTIFIER="rama-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-$platform"

# Only route the disposable HTTP collector. TLS profiles need a direct,
# trusted origin because an intermediary can replace the handshake.
tunnel() {
    "$RUNNER_TEMP/BrowserStackLocal" \
        --key "$BROWSERSTACK_ACCESS_KEY" \
        --local-identifier "$BROWSERSTACK_LOCAL_IDENTIFIER" \
        --only "localhost,$port,0,bs-local.com,$port,0,127.0.0.1,$port,0" \
        --only-automate --daemon "$1"
}

stop_collector() {
    kill -INT "$collector"
    wait "$collector"
}

mkdir -p "$out"
curl -fsSL --retry 3 https://www.browserstack.com/browserstack-local/BrowserStackLocal-darwin-x64.zip \
    -o "$RUNNER_TEMP/local.zip"
unzip -qo "$RUNNER_TEMP/local.zip" -d "$RUNNER_TEMP"

# Confirm readiness before opening the tunnel. Clean up after failed uploads too.
"$rama" serve fp --graceful 20 --bind "127.0.0.1:$port" >"$RUNNER_TEMP/collector.log" 2>&1 &
collector=$!
trap 'stop_collector' EXIT
curl -fsS --retry 10 --retry-connrefused "http://127.0.0.1:$port/consent" >/dev/null

tunnel start
trap 'tunnel stop; stop_collector' EXIT
python3 rama-fp/mobile/run.py "$platform" "http://bs-local.com:$port" "$out/$platform.json" \
    --browserstack "$app" --expect h1

# Flush queued observations before exporting. A device receipt alone cannot
# establish that every native library was persisted.
trap 'tunnel stop' EXIT
stop_collector
"$rama" ua export --output "$out/$platform-profiles.json"

PYTHONPATH=rama-fp/mobile python3 - "$platform" "$out/$platform-profiles.json" <<'PY'
import json
import sys
from run import CLIENTS

with open(sys.argv[2]) as source:
    clients = {entry["analysis"]["key"]["client"] for entry in json.load(source)["profiles"]}
if not set(CLIENTS[sys.argv[1]]) <= clients:
    raise SystemExit("missing native profiles in BrowserStack export")
PY
