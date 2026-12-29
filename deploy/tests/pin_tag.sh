#!/bin/bash
# Tests ha_tag_ok (deploy/lib.sh): the EasyCore-HA tags deploy/pair.pin may name. A pre-release tag such as v0.6.0-aa.1
# was refused as "names no EASYCORE_HA_TAG" by pair.sh controller, so a feature branch could not pin one.
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
export PROG=pin_tag # read by die() in lib.sh
# shellcheck source=../lib.sh
. "$D/lib.sh"
fail=0
for t in v0.5.7 v1.0.0 v10.20.30 v0.6.0-aa.1 v0.6.0-rc.2 v1.2.3-beta v1.2.3-x-y.4; do
	ha_tag_ok "$t" || { echo "FAIL: $t refused" >&2; fail=1; }
done
for t in "" v0.5 0.5.7 v0.5.7- v0.5.7-aa..1 "v0.5.7 " main a5d121c6f5ca640dbdfd507ed12333bc195f5bcb "v0.5.7;rm" v0.5.7-aa/1; do
	if ha_tag_ok "$t"; then echo "FAIL: '$t' accepted" >&2; fail=1; fi
done
[ "$fail" = 0 ] && echo "pin_tag: ok"
exit "$fail"
