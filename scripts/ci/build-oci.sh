#!/usr/bin/env bash
# Keep the same BuildKit builder and its cached layers across registry retries.
set -euo pipefail

log=$(mktemp)
trap 'rm -f "$log"' EXIT
for attempt in 1 2 3; do
    if docker buildx build --progress=plain "$@" . 2>&1 | tee "$log"; then
        exit 0
    fi

    # Match the final BuildKit diagnostic, not output from Dockerfile commands.
    if [[ $attempt == 3 ]] || ! grep -Eq '^ERROR: .*https://registry-1\.docker\.io/.*: (429|5[0-9]{2})( |$)' "$log"; then
        exit 1
    fi
    echo "::warning::Docker Hub request failed on attempt $attempt of 3, retrying"
    sleep "$((attempt * 15))"
done
