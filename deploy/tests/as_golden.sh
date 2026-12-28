#!/usr/bin/env bash
# Golden test: in active-standby mode (the default, no EPDG_MODE and no SWU_BUCKETS) the kit renders exactly what it
# rendered before dual-active existed: network.sh (single node and --ha), pair.sh render (the controller's epdg.yaml,
# compose and env files) and the ePDG's epdg.yaml from install.sh. Renders with --print: no root, no host changes.
#   deploy/tests/as_golden.sh [--update]
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
G=$D/tests/golden
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
export OWNER_FILE=$T/none-owner.json PREFIX=/opt/epdg EASYCORE_MANAGED_BY=easymanager
UPDATE=0
[ "${1:-}" != --update ] || UPDATE=1
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p "$T/dist"
printf '# compose.ha.yml of the controller dist\n' >"$T/dist/compose.ha.yml"
ex=$D/site.env.example
sed -e '/^NODE_ID=/d' -e '/^PEER_/d' -e '/^MGMT_IP=/d' -e '/^LINK_IP=/d' -e '/^UPSTREAM_RID=/d' "$ex" >"$T/single.env"
cp "$ex" "$T/pair.env"
{
	cat "$ex"
	echo 'S2B_SOURCE=node'
	echo 'SWM_IDENTITY=node'
	echo 'OSPF_AUTH_KEY="s3cretKey"'
	echo 'OSPF_COST=25'
	echo 'SERVICE_IPS_EXTRA="203.0.113.20"'
} >"$T/pairnode.env"
check() { # check NAME: stdin against golden/NAME
	if [ "$UPDATE" = 1 ]; then cat >"$G/$1"; return; fi
	diff -u "$G/$1" - || fail "$1 differs from tests/golden/$1: active-standby must render as before"
}
section() { awk -v p="$1" '$0 ~ "^### " p {f=1; print; next} /^### /{f=0} f'; }
for s in single pair pairnode; do
	ha=(--ha)
	[ "$s" != single ] || ha=()
	"$D/network.sh" --site "$T/$s.env" --print "${ha[@]}" 2>&1 | check "as_network_$s.golden"
	"$D/install.sh" --site "$T/$s.env" --print "${ha[@]}" 2>&1 | section '/opt/epdg/epdg/epdg.yaml' | check "as_epdg_$s.golden"
done
for s in pair pairnode; do
	"$D/pair.sh" --site "$T/$s.env" --dist "$T/dist" --print render 2>&1 | check "as_pair_$s.golden"
done
echo "as_golden: ok"
