#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tag=${1:?expected rama-X.Y.Z}
version=$(bash "$here/release.sh" "$tag")
out=${2:-target/distribution}

export GH_REPO=${GH_REPO:-plabayo/rama}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gh release download v1.28.1.0 -R microsoft/winget-create -D "$tmp" -p wingetcreate.exe
echo '63d980ba79e97042395bd6eb5992c2db9e01e9e7a8a22958a95c288f27310413  wingetcreate.exe' | (cd "$tmp" && sha256sum -c -)
base="https://github.com/$GH_REPO/releases/download/$tag"
x64=rama.x86_64-pc-windows-msvc.zip
arm64=rama.aarch64-pc-windows-msvc.zip
"$tmp/wingetcreate.exe" update Plabayo.Rama --version "$version" --out "$out" \
  --urls "$base/$x64|x64" "$base/$arm64|arm64"
manifest="$out/manifests/p/Plabayo/Rama/$version/Plabayo.Rama.installer.yaml"
for file in "$x64" "$arm64"; do
  gh release download "$tag" -D "$tmp" -p "$file.sha256"
  hash=$(awk 'NR==1 {print $1}' "$tmp/$file.sha256")
  [[ "$hash" =~ ^[[:xdigit:]]{64}$ ]]
  grep -Fi "InstallerSha256: $hash" "$manifest"
  grep -F "InstallerUrl: $base/$file" "$manifest"
done
grep -F 'RelativeFilePath: rama.exe' "$manifest"
grep -F 'PortableCommandAlias: rama' "$manifest"
