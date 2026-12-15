#!/usr/bin/env bash
# App Automate re-signs the device app when installing it.
set -euo pipefail
cd "$(dirname "$0")"
ALAMOFIRE_VERSION=${ALAMOFIRE_VERSION:-5.12.2} xcodegen generate
xcodebuild -project RamaFP.xcodeproj -scheme RamaFP -sdk iphoneos \
    -destination 'generic/platform=iOS' -configuration Release -derivedDataPath build \
    CODE_SIGNING_ALLOWED=NO
cd build
staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
mkdir "$staging/Payload"
ditto Build/Products/Release-iphoneos/RamaFP.app "$staging/Payload/RamaFP.app"
ditto -c -k --keepParent "$staging/Payload" RamaFP.ipa
