#!/usr/bin/env bash
set -euo pipefail

# Validate the selected release and print its plain version for packagers.
tag=${1:?expected rama-X.Y.Z}
if [[ ! "$tag" =~ ^rama-[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    # Automatic release jobs skip prereleases. Explicit requests fail.
    if [[ "${2:-true}" == false ]]; then exit 0; fi
    echo "Expected a stable rama-X.Y.Z release, got $tag" >&2
    exit 1
fi
gh release view "$tag" --repo "${GH_REPO:-plabayo/rama}" --json isDraft,isPrerelease,tagName |
    jq -e --arg tag "$tag" '.tagName == $tag and (.isDraft or .isPrerelease | not)' >/dev/null
echo "${tag#rama-}"
