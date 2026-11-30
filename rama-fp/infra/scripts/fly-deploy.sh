#!/usr/bin/env bash
# Run `flyctl deploy` with the given arguments, falling back to another image builder on failure.
# Builder pushes to registry.fly.io can hang or fail for all apps at once, so each retry
# takes a different path: Depot, then Fly's own remote builder, then Docker on this runner.
# Normal deploys take under two minutes; each attempt is bounded by a watchdog.
set -euo pipefail

limit="${RAMA_FLY_DEPLOY_TIMEOUT_SECS:-360}"
pause="${RAMA_FLY_DEPLOY_RETRY_PAUSE_SECS:-20}"

builders=(
    "--remote-only --depot=true"
    "--remote-only --depot=false"
    "--local-only"
)

status=0
for i in "${!builders[@]}"; do
    builder="${builders[$i]}"
    if [ "$i" -gt 0 ]; then
        echo "::warning::flyctl deploy failed (exit $status); retrying with: $builder"
        sleep "$pause"
    fi
    status=0
    # shellcheck disable=SC2086 # builder holds several flags
    timeout --kill-after=30s "${limit}s" flyctl deploy $builder "$@" || status=$?
    if [ "$status" -eq 0 ]; then
        exit 0
    fi
done

echo "::error::flyctl deploy failed with every builder (last exit $status)"
exit "$status"
