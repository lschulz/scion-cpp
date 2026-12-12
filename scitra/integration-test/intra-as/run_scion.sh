#!/bin/bash

set -e
set -o pipefail

if [ -z "$SCION_ROOT" ]; then
  echo "SCION_ROOT is not set"
  exit 1
fi

# Create SCION configuration
topofile=$(mktemp /tmp/topology.XXXXXXXXXX)
cat > "$topofile" << EOF
# Tiny topology with BGP-compatible ASNs and IPv6 underlays
ASes:
  "1-64512":
    core: true
    voting: true
    authoritative: true
    issuing: true
    underlay: UDP/IPv6
    mtu: 1452
EOF

set +e
(cd "$SCION_ROOT" && ./scion.sh topology -c "$topofile")
err=$?
rm "$topofile"
if [ $err -ne 0 ]; then
  exit 1
fi
set -e

# Edit configuration
jq '.control_service["cs1-64512-1"].addr |= sub("\\[(.*)\\]"; "[fd00:10fc::1]") |
    .discovery_service["cs1-64512-1"].addr |= sub("\\[(.*)\\]"; "[fd00:10fc::1]")' \
    "$SCION_ROOT/gen/AS64512/topology.json" | sponge "$SCION_ROOT/gen/AS64512/topology.json"
sed -iE 's/"\[.*\]/"[fd00:10fc::1]/' "$SCION_ROOT/gen/AS64512/sd.toml"

# Bypass dispatcher on all destination ports
for as in $SCION_ROOT/gen/AS*/; do
    topo=${as}topology.json
    jq '.dispatched_ports = "1-65535"' $topo | sponge $topo
done

# Run local SCION network
(cd "$SCION_ROOT" && ./scion.sh run)
