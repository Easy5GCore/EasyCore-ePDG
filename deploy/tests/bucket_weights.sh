#!/usr/bin/env bash
# Tests the load-balancing keys of dual-active (SWU_WEIGHT_A/B, BUCKET_*, CALL_*): the preferred split of the buckets, what
# reaches the controller's epdg.yaml, the per-node SWm address of the ePDG's file, and the refusals. --print renders: no root.
#   deploy/tests/bucket_weights.sh
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
export OWNER_FILE=$T/none-owner.json PREFIX=/opt/epdg EASYCORE_MANAGED_BY=easymanager
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p "$T/dist"
printf '# compose.aa.yml\n' >"$T/dist/compose.aa.yml"
printf '# compose.ha.yml\n' >"$T/dist/compose.ha.yml"
with() {
	local o=$T/$RANDOM$RANDOM.env kv
	cp "$D/site.env.example" "$o"
	for kv in "$@"; do echo "$kv" >>"$o"; done
	echo "$o"
}
B4='SWU_BUCKETS="203.0.113.10 203.0.113.14 203.0.113.15 203.0.113.16"'
B8='SWU_BUCKETS="203.0.113.10 203.0.113.14 203.0.113.15 203.0.113.16 203.0.113.17 203.0.113.18 203.0.113.19 203.0.113.20"'
AA=(EPDG_MODE=dual-active S2B_SOURCE=node SWM_IDENTITY=node)
ctl() { "$D/pair.sh" --site "$1" --dist "$T/dist" --print render 2>&1 | awk '/^### .*\/ha\/epdg.yaml$/{p=1;next} /^### /{p=0} p'; }
prefs() { ctl "$1" | sed -n 's/^    - {address: [0-9.]*\/32, preferred: \([ab]\)}$/\1/p' | tr -d '\n'; }
split() { # split BUCKETS WA WB EXPECTED
	local got
	got=$(prefs "$(with "${AA[@]}" "$1" "SWU_WEIGHT_A=$2" "SWU_WEIGHT_B=$3")")
	[ "$got" = "$4" ] || fail "$1 weights $2/$3: preferred '$got', want '$4'"
}
split "$B4" 50 50 abab
split "$B4" 75 25 abaa
split "$B4" 25 75 abbb
split "$B4" 100 0 aaaa
split "$B4" 0 100 bbbb
split "$B4" 90 10 abaa # a node with a weight keeps at least one bucket
split "$B4" 10 90 abbb
split "$B8" 50 50 abababab
split "$B8" 75 25 ababaaaa
split "$B8" 1 99 abbbbbbb
split "$B8" 3 1 ababaaaa
# no weights set = 50/50 = the old a b a b
[ "$(prefs "$(with "${AA[@]}" "$B4")")" = abab ] || fail "default split"
# SWU_PREFERRED overrides the weights
[ "$(prefs "$(with "${AA[@]}" "$B4" SWU_WEIGHT_A=100 SWU_WEIGHT_B=0 'SWU_PREFERRED="b b a a"')")" = bbaa ] || fail "SWU_PREFERRED does not override"

# what the controller's file carries
y=$(ctl "$(with "${AA[@]}" "$B4")")
for want in '  weights: {a: 50, b: 50}' '  auto_handback: true' '  hold_down: 10m' '  max_moves_per_10m: 6' '    quiet: 30s' '    rtp_bps: 8000'; do
	grep -qxF -- "$want" <<<"$y" || fail "default controller file lacks: $want"
done
y=$(ctl "$(with "${AA[@]}" "$B4" SWU_WEIGHT_A=70 SWU_WEIGHT_B=30 BUCKET_AUTO_HANDBACK=off BUCKET_HOLD_DOWN=2h BUCKET_MAX_MOVES=12 CALL_QUIET_SEC=45 CALL_RTP_BPS=12000)")
for want in '  weights: {a: 70, b: 30}' '  auto_handback: false' '  hold_down: 2h' '  max_moves_per_10m: 12' '    quiet: 45s' '    rtp_bps: 12000'; do
	grep -qxF -- "$want" <<<"$y" || fail "controller file lacks: $want"
done
if python3 -c 'import yaml' 2>/dev/null; then
	printf '%s\n' "$y" >"$T/y.yaml"
	python3 - "$T/y.yaml" <<'PY' || fail "the controller file does not parse"
import sys, yaml
b = yaml.safe_load(open(sys.argv[1]))["buckets"]
assert b["weights"] == {"a": 70, "b": 30} and b["auto_handback"] is False and b["max_moves_per_10m"] == 12
assert b["call_free"] == {"quiet": "45s", "rtp_bps": 12000} and b["hold_down"] == "2h"
PY
fi
grep -qxF '    reads: [/etc/default/easycore-epdg, /opt/epdg/compose.yml, /opt/epdg/compose.aa.yml, /opt/epdg/certs]' <<<"$y" || fail "serving.reads: $(grep reads <<<"$y")"
grep -q '/opt/epdg/aaa' <<<"$(grep reads <<<"$y")" && fail "serving.reads has the AAA's tree"
# the real controller (EasyCore-HA, the pinned tag) accepts the file: set EASYCORE_HA_BIN to a built easycore-ha
if [ -n "${EASYCORE_HA_BIN:-}" ]; then
	real() { # real SITE_KEY=VALUE...
		ctl "$(with "${AA[@]}" "$@")" >"$T/real.yaml"
		"$EASYCORE_HA_BIN" check -config "$T/real.yaml" -node "$T/no-node.yaml" >"$T/real.out" 2>&1 || fail "easycore-ha check refuses the rendered file: $(cat "$T/real.out")"
	}
	real "$B4"
	real "$B4" SWU_WEIGHT_A=100 SWU_WEIGHT_B=0
	real "$B8" BUCKET_HOLD_DOWN=2h BUCKET_AUTO_HANDBACK=off
fi
# active-standby does not render them
as=$("$D/pair.sh" --site "$(with SWU_WEIGHT_A=70 SWU_WEIGHT_B=30)" --dist "$T/dist" --print render 2>&1 | awk '/^### .*\/ha\/epdg.yaml$/{p=1;next} /^### /{p=0} p')
grep -q "weights" <<<"$as" && fail "active-standby renders weights"

# SWm and the hold sockets in dual-active (the ePDG's own file; deploy/README.md)
ep() { "$D/install.sh" --site "$1" --ha --print 2>&1 | awk '/^### .*\/epdg\/epdg.yaml$/{p=1;next} /^### /{p=0} p'; }
e=$(ep "$(with "${AA[@]}" "$B4")")
grep -qx '  local_addr: 203.0.113.12' <<<"$e" || fail "swm.local_addr is not NODE_LOOPBACK"
grep -qx '  hold_address: ""' <<<"$e" || fail "gtp.hold_address is not empty: $(grep hold_address <<<"$e")"
grep -qx '  s2b_from_node: true' <<<"$e" || fail "S2b is not on the node address"
grep -qx '  legacy_listen_address: ""' <<<"$e" || fail "the legacy listener is not off"
grep -q 'origin_host_per_node: true' <<<"$e" || fail "SWm is not per node"
e=$(ep "$(with S2B_SOURCE=node SWM_IDENTITY=node)")
grep -qx '  local_addr: 203.0.113.10' <<<"$e" || fail "active-standby swm.local_addr changed"
grep -qx '  hold_address: "203.0.113.10"' <<<"$e" || fail "active-standby hold_address changed"
# the controller's listeners: nothing on EPDG_IP:2123/2152; the node loopback holds the GTP ports
y=$(ctl "$(with "${AA[@]}" "$B4")")
grep -q '203.0.113.10:2123\|203.0.113.10:2152' <<<"$y" && fail "serving.listen has EPDG_IP on a GTP port"
grep -q '"udp 203.0.113.12:2123"' <<<"$y" || fail "no GTP-C listener on the node loopback"
# a node's ePDG file is not synced in dual-active
grep -q 'trees: \[/opt/epdg/aaa, /opt/epdg/certs\]' <<<"$y" || fail "sync.trees: $(grep trees <<<"$y")"

# refusals
refused() {
	local out
	if out=$("$D/pair.sh" --site "$2" --dist "$T/dist" --print render 2>&1); then fail "$1 was accepted"; fi
	[[ $out == *pair.sh:* ]] || fail "$1: no reason: $out"
}
refused "both weights 0" "$(with "${AA[@]}" "$B4" SWU_WEIGHT_A=0 SWU_WEIGHT_B=0)"
refused "a weight of 101" "$(with "${AA[@]}" "$B4" SWU_WEIGHT_A=101)"
refused "a weight of -1" "$(with "${AA[@]}" "$B4" SWU_WEIGHT_B=-1)"
refused "a weight that is text" "$(with "${AA[@]}" "$B4" SWU_WEIGHT_A=half)"
refused "auto handback maybe" "$(with "${AA[@]}" "$B4" BUCKET_AUTO_HANDBACK=maybe)"
refused "a hold-down of 30s" "$(with "${AA[@]}" "$B4" BUCKET_HOLD_DOWN=30s)"
refused "a hold-down of 0m" "$(with "${AA[@]}" "$B4" BUCKET_HOLD_DOWN=0m)"
refused "a hold-down of 25h" "$(with "${AA[@]}" "$B4" BUCKET_HOLD_DOWN=25h)"
refused "a hold-down of 1500m" "$(with "${AA[@]}" "$B4" BUCKET_HOLD_DOWN=1500m)"
refused "0 moves" "$(with "${AA[@]}" "$B4" BUCKET_MAX_MOVES=0)"
refused "a quiet window of 0" "$(with "${AA[@]}" "$B4" CALL_QUIET_SEC=0)"
refused "an RTP rate of 0" "$(with "${AA[@]}" "$B4" CALL_RTP_BPS=0)"
# the edges are fine
for kv in BUCKET_HOLD_DOWN=1m BUCKET_HOLD_DOWN=24h BUCKET_HOLD_DOWN=1440m SWU_WEIGHT_A=100 SWU_WEIGHT_B=100; do
	"$D/pair.sh" --site "$(with "${AA[@]}" "$B4" "$kv")" --dist "$T/dist" --print render >/dev/null 2>&1 || fail "$kv was refused"
done
echo "bucket_weights: ok"
