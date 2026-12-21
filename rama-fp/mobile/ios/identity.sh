# Source from the ios directory before running XcodeGen.
identity=$(jq -ce --arg probe "${RAMA_PROBE:-primary}" '.[$probe]' ../../../rama-cli/src/cmd/serve/fp/identities.json)
export PROBE_NAME PROBE_PACKAGE PROBE_VERSION PROBE_BUILD
PROBE_NAME=$(jq -er .name <<<"$identity")
PROBE_PACKAGE=$(jq -er .package <<<"$identity")
PROBE_VERSION=$(jq -er .version <<<"$identity")
PROBE_BUILD=$(jq -er .build <<<"$identity")
