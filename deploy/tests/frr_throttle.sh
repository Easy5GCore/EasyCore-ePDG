#!/usr/bin/env bash
# Tests that the rendered frr.conf originates changed LSAs within 100 ms (an HA release's withdrawal must not
# wait for FRR's 5 s default). Renders with --print: no root, no host changes.
#   deploy/tests/frr_throttle.sh
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
sed -e 's/^# *NODE_LOOPBACK=/NODE_LOOPBACK=/' "$D/site.env.example" >"$T/site.env"
out=$(EASYCORE_MANAGED_BY=easymanager "$D/network.sh" --site "$T/site.env" --print 2>&1) || { echo "FAIL: network.sh --print: $out" >&2; exit 1; }
awk '/^router ospf$/{i=1;next} /^exit/{i=0} i' <<<"$out" | grep -qx ' timers throttle lsa all 100' || { echo "FAIL: router ospf has no 'timers throttle lsa all 100'" >&2; exit 1; }
echo "ok"
