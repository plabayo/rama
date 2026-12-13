#!/usr/bin/env bash
set -euo pipefail

# Only run on disposable native Linux runners. This installs the local snap.
tag=${1:?expected rama-X.Y.Z}
version=${tag#rama-}
file="${2:-target/distribution}/rama_${version}_$(dpkg --print-architecture).snap"
sudo snap install core24
sudo snap install --dangerous "$file"
snap run rama --version | grep -F "$version"
