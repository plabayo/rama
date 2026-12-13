#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tag=${1:?expected rama-X.Y.Z}
version=$(bash "$here/release.sh" "$tag")
out=${2:-target/distribution}

if [[ -n "${GITHUB_ACTIONS:-}" && -z "${SNAPCRAFT_STORE_CREDENTIALS:-}" ]]; then
    echo "::warning::Configure SNAPCRAFT_STORE_CREDENTIALS and retry distribution."
    exit 0
fi
if [[ "$(gh api "repos/${GH_REPO:-plabayo/rama}/releases/latest" --jq .tag_name)" != "$tag" ]]; then
    echo "Only the latest release can update Snap stable" >&2
    exit 1
fi
channels=$(curl -fsS --retry 3 -H 'Snap-Device-Series: 16' https://api.snapcraft.io/v2/snaps/info/rama)
for arch in amd64 arm64; do
    # A previous attempt may already have released one architecture.
    if jq -e --arg arch "$arch" --arg version "$version" '
        any(."channel-map"[]; .channel.architecture == $arch and
            .channel.name == "stable" and .version == $version)' <<< "$channels" >/dev/null; then
        echo "Already published $tag for $arch"
        continue
    fi
    snapcraft upload "$out/rama_${version}_$arch.snap" --release=stable
done
