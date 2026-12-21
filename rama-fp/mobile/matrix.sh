#!/usr/bin/env bash
# One runner per emulator image or Mac. Reuse its CLI build and keep each library pair's
# database, receipts and exports separate, even when the UA is identical.
set -euo pipefail

platform=$1
output_root=$2
rama=$3
shift 3
cd "$(dirname "$0")"

# Keep the storage credential out of build tools and local fixtures.
storage_cookie=${RAMA_FP_STORAGE_COOKIE:-}
unset RAMA_FP_STORAGE_COOKIE

# Both Mac images include the current iOS major. The newer runner covers
# that one and the older runner covers up to two earlier installed majors.
ios_runtimes() {
    xcrun simctl list runtimes available -j | jq -r --argjson offset "${MOBILE_OFFSET:-0}" '
        [.runtimes[] | select(.identifier | contains(".iOS-"))
         | .parts = (.version | split(".") | map(tonumber))]
        | group_by(.parts[0]) | map(max_by(.parts)) | reverse
        | if $offset == 0 or length == 1 then .[:1] else .[1:3] end
        | .[].identifier'
}

# Overlap the first boot with compilation. Reinstall after each build so
# unrelated app state cannot leak across library versions.
install_ios() (
    cd ios
    source identity.sh
    ALAMOFIRE_VERSION=$(jq -er .alamofire <<<"$libraries") xcodegen generate
    xcodebuild -project RamaFP.xcodeproj -scheme RamaFP -sdk iphonesimulator \
        -destination 'generic/platform=iOS Simulator' -derivedDataPath build \
        CODE_SIGNING_ALLOWED=NO
    xcrun simctl bootstatus "$UDID" -b
    xcrun simctl install "$UDID" "build/Build/Products/Debug-iphonesimulator/$PROBE_NAME.app"
)

# Resolve once per run or reproduce the exact versions from an artifact.
if [[ -n ${MOBILE_LIBRARIES:-} ]]; then
    rows=$(jq -e '[.]' "$MOBILE_LIBRARIES")
else
    rows=${MOBILE_ROWS:-$(python3 versions.py "$platform")}
fi

if [[ ${MOBILE_OFFSET:-1} != 0 && ${MOBILE_HISTORY:-false} != true ]]; then
    rows=$(jq -e ".[${MOBILE_ROW:-0}] | select(. != null) | [.]" <<<"$rows")
fi

# Keep the simulator and its temporary trust store scoped to one runtime.
run_rows() (
    local target=$1
    shift
    if [[ $platform == ios ]]; then
        export UDID
        UDID=$(xcrun simctl create RamaFingerprinting "${MOBILE_SIMULATOR:-iPhone 15}" "$target")
        trap 'xcrun simctl delete "$UDID"' EXIT
        xcrun simctl boot "$UDID"
    fi

    count=$(jq length <<<"$rows")
    for ((i=0; i<count; i++)); do
        output="$output_root/$target/$i"
        mkdir -p "$output"
        libraries=$(jq -e ".[$i]" <<<"$rows" | tee "$output/libraries.json")
        echo "$libraries"

        if [[ $platform == ios ]]; then
            install_ios
        else
            export ORG_GRADLE_PROJECT_okhttpVersion ORG_GRADLE_PROJECT_cronetVersion
            ORG_GRADLE_PROJECT_okhttpVersion=$(jq -er .okhttp <<<"$libraries")
            ORG_GRADLE_PROJECT_cronetVersion=$(jq -er .cronet <<<"$libraries")
        fi

        python3 verify.py "$platform" "$output" --rama "$rama" "$@"

        # A second identity runs only on loopback. Compare the same device and
        # library row before sending the primary build to any hosted origin.
        (
            export RAMA_PROBE=calibration
            if [[ $platform == ios ]]; then
                install_ios
            else
                gradle -p android assembleDebug
                adb install -r android/build/outputs/apk/debug/RamaFP-debug.apk
            fi
            python3 calibration.py "$platform" "$output" "$rama"
        )

        if [[ -n $storage_cookie ]]; then
            # The Android fixture only permits cleartext on loopback.
            if [[ $platform == android ]]; then
                gradle -p android assembleDebug
                adb install -r android/build/outputs/apk/debug/RamaFP-debug.apk
            fi
            RAMA_FP_STORAGE_COOKIE=$storage_cookie python3 cloud.py "$platform" "$output/cloud"
        fi

        if [[ $platform == ios ]]; then
            for package in $(jq -r '.[].package' ../../rama-cli/src/cmd/serve/fp/identities.json); do
                xcrun simctl uninstall "$UDID" "$package"
            done
        fi
    done
)

if [[ $platform == ios ]]; then
    runtimes=$(ios_runtimes)
    : "${runtimes:?No matching installed iOS simulator runtime}"
    while read -r runtime; do
        run_rows "$runtime" "$@" </dev/null
    done <<<"$runtimes"
else
    run_rows android "$@"
fi
