#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tag=${1:?expected rama-X.Y.Z}
version=$(bash "$here/release.sh" "$tag")
out=${2:-target/distribution}

case "${3:-$(uname -m)}" in
    x86_64|amd64) arch=amd64; cpu=x86_64 ;;
    aarch64|arm64) arch=arm64; cpu=aarch64 ;;
    *) echo "Unsupported architecture" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out" "$tmp/stage/bin" "$tmp/stage/meta"
file="rama.$cpu-unknown-linux-musl.tar.xz"
gh release download "$tag" --repo "${GH_REPO:-plabayo/rama}" -D "$tmp" -p "$file" -p "$file.sha256"
hash=$(awk 'NR==1 {print $1}' "$tmp/$file.sha256")
[[ "$hash" =~ ^[[:xdigit:]]{64}$ ]]
echo "$hash  $tmp/$file" | shasum -a 256 -c -
tar -xOf "$tmp/$file" rama > "$tmp/stage/bin/rama"
chmod 755 "$tmp/stage/bin/rama"
sed -e "s/@VERSION@/$version/g" -e "s/@ARCH@/$arch/g" "$here/snap.yaml" > "$tmp/stage/meta/snap.yaml"
snap pack "$tmp/stage" "$out"
