#!/usr/bin/env bash
# Build each release once. The authenticated runner reuses the newest build
# across OS versions and runs historical builds only on the latest OS.
set -euo pipefail

platform=$1
output=$2
cd "$(dirname "$0")"
mkdir -p "$output"
rows=${MOBILE_ROWS:-$(python3 versions.py "$platform")}

count=$(jq length <<<"$rows")
for ((i=0; i<count; i++)); do
    libraries=$(jq -ce ".[$i]" <<<"$rows" | tee "$output/$i.json")
    echo "$libraries"

    if [[ $platform == ios ]]; then
        ALAMOFIRE_VERSION=$(jq -er .alamofire <<<"$libraries") bash ios/device.sh
        cp ios/build/RamaFP.ipa "$output/$i.ipa"
    else
        # Cronet changes native library names between rows. Start each APK
        # with fresh packaging state after copying the previous one out.
        gradle -p android clean assembleDebug --stacktrace \
            -PokhttpVersion="$(jq -er .okhttp <<<"$libraries")" \
            -PcronetVersion="$(jq -er .cronet <<<"$libraries")"
        cp android/build/outputs/apk/debug/RamaFP-debug.apk "$output/$i.apk"
    fi
done
