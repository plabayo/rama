#!/bin/bash

# When piping (curl ... | bash), pass flags as: bash -s -- --edge
set -eo pipefail

usage() {
    cat <<'EOF'
Usage: install.sh [--from-source] [--pre] [--version <version>]
       install.sh --edge

By default, install the latest stable binary in /usr/local/bin.
  --pre                include prereleases when selecting the latest release
  --version <version>  select a release, e.g. 0.5.0 or rama-0.5.0
  --from-source        build the selected release with Cargo
  --edge               build the main branch with Cargo

Source builds install in Cargo's bin directory (usually ~/.cargo/bin).
EOF
}

edge=false
from_source=false
include_prereleases=false
requested_version=""

while [ $# -gt 0 ]; do
    case "$1" in
        --edge) edge=true ;;
        --from-source) from_source=true ;;
        --pre|--prerelease) include_prereleases=true ;;
        --version|-v)
            shift
            requested_version="${1:-}"
            if [[ -z "$requested_version" || "$requested_version" == -* ]]; then
                echo "--version requires an argument"
                usage
                exit 1
            fi
            ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1"; usage; exit 1 ;;
    esac
    shift
done

if [[ "$edge" == true && ( "$include_prereleases" == true || -n "$requested_version" ) ]]; then
    echo "--edge builds main and cannot be combined with --pre or --version" >&2
    exit 1
fi

install_from_source() {
    for tool in cargo rustc cmake; do
        if ! command -v "$tool" >/dev/null; then
            echo "Missing $tool. Source builds require Rust, Cargo, CMake, C/C++ tools and libclang." >&2
            echo "See https://ramaproxy.org/book/deploy/rama-cli.html#build-from-source" >&2
            exit 1
        fi
    done

    echo "Building rama from $2. The first build can take a while."
    # Cargo otherwise discards intermediate files after every Git install.
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/rama-cli/target}"
    exec cargo install --locked --git https://github.com/plabayo/rama "$@" rama-cli
}

# Edge builds do not need the GitHub releases API or jq.
if [ "$edge" = true ]; then
    install_from_source --branch main
fi

if [ -n "$requested_version" ]; then
    case "$requested_version" in
        rama-*) tag="$requested_version" ;;
        *) tag="rama-$requested_version" ;;
    esac
    if ! curl --silent --fail "https://api.github.com/repos/plabayo/rama/releases/tags/$tag" > /dev/null; then
        echo "No release found for version: $requested_version (tag: $tag)"
        exit 1
    fi
else
    tag=$(curl -fsSL https://api.github.com/repos/plabayo/rama/releases |
        jq -r --argjson pre "$include_prereleases" 'first(.[] | select($pre or (.prerelease | not))) | .tag_name')
fi

if [ -z "$tag" ] || [ "$tag" = "null" ]; then
    echo "Could not resolve a release tag." >&2
    exit 1
fi

if [ "$from_source" = true ]; then
    install_from_source --tag "$tag"
fi

echo "Installing rama release: $tag"

# Get system architecture and OS
ARCH=$(uname -m)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')

# Select the appropriate filename based on the system architecture and OS
case "$ARCH-$OS" in
    "aarch64-darwin") FILENAME="rama.aarch64-apple-darwin.tar.xz" ;;
    "arm64-darwin") FILENAME="rama.aarch64-apple-darwin.tar.xz" ;;
    "aarch64-linux") FILENAME="rama.aarch64-unknown-linux-gnu.tar.xz" ;;
    "arm-linux") echo "ARMv6 Linux binaries are not published."; exit 1 ;;
    "armv7l-linux") FILENAME="rama.armv7-unknown-linux-gnueabihf.tar.xz" ;;
    "i686-linux") echo "i686 Linux binaries are not published."; exit 1 ;;
    "x86_64-darwin") FILENAME="rama.x86_64-apple-darwin.tar.xz" ;;
    "x86_64-linux") FILENAME="rama.x86_64-unknown-linux-musl.tar.xz" ;;
    *) echo "Unknown system architecture: $ARCH-$OS"; exit 1 ;;
esac

SHA256_FILENAME="$FILENAME.sha256"

# Construct the download URLs
download_url="https://github.com/plabayo/rama/releases/download/$tag/$FILENAME"
sha256_url="https://github.com/plabayo/rama/releases/download/$tag/$SHA256_FILENAME"

echo "Download URL: $download_url"
echo "SHA256 URL: $sha256_url"
if [ -z "$download_url" ]; then
    echo "Could not find a suitable package for your system architecture."
    exit 1
fi

# Download the binary package and its SHA256 checksum
curl -fL -o "$FILENAME" "$download_url"
curl -fL -o "$SHA256_FILENAME" "$sha256_url"

echo "Download complete: $FILENAME"

if [[ "$OS" == "darwin" ]]; then
    computed_sha256=$(shasum -a 256 $FILENAME | cut -d' ' -f1)
else
    computed_sha256=$(sha256sum $FILENAME | cut -d' ' -f1)
fi

expected_sha256=$(cat $SHA256_FILENAME | cut -d' ' -f1)

if [ "$computed_sha256" != "$expected_sha256" ]; then
    echo "SHA256 checksum verification failed!"
    echo "Expected: $expected_sha256"
    echo "Got: $computed_sha256"
    rm -f $FILENAME $SHA256_FILENAME
    exit 1
fi

echo "SHA256 checksum verified successfully as $computed_sha256"

# Extract the binary package
tar -xJf $FILENAME
rm -f $FILENAME $SHA256_FILENAME

echo "Extraction complete: $FILENAME"

# Move the extracted files to the installation path
# Assuming the binary file is named `rama`
sudo mv rama /usr/local/bin/rama
echo "Installation complete: /usr/local/bin/rama"
