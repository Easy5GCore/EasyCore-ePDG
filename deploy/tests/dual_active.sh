#!/usr/bin/env bash
# Tests the dual-active rendering (EPDG_MODE, SWU_BUCKETS, SWU_PREFERRED): network.sh (swu<i> links, FRR stanzas, the
# controller's cost lines carried over), pair.sh render (the controller's epdg.yaml with the buckets, compose.aa.yml),
# install.sh (ikev2.listen_addrs in both modes) and the refusals. Renders with --print: no root, no host changes.
#   deploy/tests/dual_active.sh
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
export OWNER_FILE=$T/none-owner.json PREFIX=/opt/epdg EASYCORE_MANAGED_BY=easymanager
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p "$T/dist" "$T/dist-as"
printf '# compose.aa.yml\n' >"$T/dist/compose.aa.yml"
printf '# compose.ha.yml\n' >"$T/dist/compose.ha.yml"
printf '# compose.ha.yml\n' >"$T/dist-as/compose.ha.yml"

ex=$D/site.env.example
with() { # with KEY=VALUE...: the example pair site with the keys appended (later lines win)
	local o=$T/$RANDOM$RANDOM.env kv
	cp "$ex" "$o"
	for kv in "$@"; do echo "$kv" >>"$o"; done
	echo "$o"
}
AA=(EPDG_MODE=dual-active S2B_SOURCE=node SWM_IDENTITY=node 'SWU_BUCKETS="203.0.113.10 203.0.113.14 203.0.113.15 203.0.113.16"')
DUAL=$(with "${AA[@]}")
net() { "$D/network.sh" --site "$1" --ha --print 2>&1; }
pair() { "$D/pair.sh" --site "$1" --dist "${2:-$T/dist}" --print render 2>&1; }
file_of() { awk -v p="$1" '$0 ~ "^### " p "$" {f=1; next} /^### /{f=0} f'; } # a printed file's text by target suffix
has() { grep -qF -- "$2" <<<"$1"; }
refused() { # refused WHAT SITE [dist]: the render must fail (and say why on stderr)
	local out
	if out=$(pair "$2" "${3:-$T/dist}"); then fail "$1 was accepted"; fi
	[ -z "${SHOW:-}" ] || echo "  $1: ${out#*pair.sh: }"
	[[ $out == *pair.sh:* ]] || fail "$1: no reason given: $out"
}

# --- network.sh: swu0..swu3 only in dual-active
out=$(net "$DUAL")
for i in 0 1 2 3; do
	has "$out" "### /etc/systemd/network/10-swu$i.netdev" || fail "no swu$i netdev"
	has "$out" "### /etc/systemd/network/10-swu$i.network" || fail "no swu$i network"
	has "$out" "interface swu$i" || fail "no FRR stanza for swu$i"
done
has "$out" "10-swu4" && fail "a fifth bucket link"
nd=$(file_of /etc/systemd/network/10-swu2.netdev <<<"$out")
[ "$nd" = "$(printf '[NetDev]\nName=swu2\nKind=dummy')" ] || fail "swu2 netdev: $nd"
nw=$(file_of /etc/systemd/network/10-swu2.network <<<"$out")
grep -q '^ConfigureWithoutCarrier=yes$' <<<"$nw" || fail "swu2 network lacks ConfigureWithoutCarrier"
grep -q '^Address=' <<<"$nw" && fail "a bucket link has an address: $nw"
blk=$(awk '/^interface swu1$/{i=1} i{print} /^exit/{i=0}' <<<"$(file_of /etc/frr/frr.conf <<<"$out")")
[ "$blk" = "$(printf 'interface swu1\n ip ospf area 0.0.0.0\n ip ospf passive\nexit')" ] || fail "swu1 FRR stanza: $blk"
# the sources of the buckets leave on transit, once each (bucket 0 is EPDG_IP, which is a service address too)
tr=$(file_of /etc/systemd/network/20-ens19.network <<<"$out")
for a in 203.0.113.10 203.0.113.14 203.0.113.15 203.0.113.16; do
	[ "$(grep -c "^From=$a/32$" <<<"$tr")" = 1 ] || fail "source rule for $a: $(grep -c "^From=$a/32$" <<<"$tr")"
done
# SWU_BUCKETS in active-standby makes no links
out=$(net "$(with 'SWU_BUCKETS="203.0.113.10 203.0.113.14"')")
has "$out" "swu0" && fail "active-standby with SWU_BUCKETS renders swu links"
# dual-active needs --ha
"$D/network.sh" --site "$DUAL" --print >/dev/null 2>&1 && fail "dual-active without --ha was accepted"

# --- the controller's cost lines carry over on svc0 and on every swu<i>, and only those
cat >"$T/frr.old" <<'X'
interface svc0
 ip ospf area 0.0.0.0
 ip ospf passive
 ip ospf cost 11
exit
!
interface swu0
 ip ospf area 0.0.0.0
 ip ospf passive
 ip ospf cost 101
exit
!
interface swu2
 ip ospf area 0.0.0.0
 ip ospf passive
 ip ospf cost 205
exit
!
interface ens19
 ip ospf area 0.0.0.0
 ip ospf cost 7
exit
X
out=$(EPDG_FRR_CONF=$T/frr.old net "$DUAL")
f=$(file_of /etc/frr/frr.conf <<<"$out")
for want in 'svc0 11' 'swu0 101' 'swu2 205'; do
	read -r ifn c <<<"$want"
	got=$(awk -v n="$ifn" '$0=="interface " n{i=1;next} /^exit/{i=0} i&&/ip ospf cost/{print $4}' <<<"$f")
	[ "$got" = "$c" ] || fail "the cost of $ifn: '$got', want $c"
done
for ifn in swu1 swu3; do
	[ -z "$(awk -v n="$ifn" '$0=="interface " n{i=1;next} /^exit/{i=0} i&&/ip ospf cost/' <<<"$f")" ] || fail "$ifn got a cost it never had"
done
grep -q 'cost 7' <<<"$f" && fail "the transit interface's own cost came from the live file"
# active-standby only carries svc0's cost, as before
out=$(EPDG_FRR_CONF=$T/frr.old net "$ex")
f=$(file_of /etc/frr/frr.conf <<<"$out")
grep -q 'cost 101' <<<"$f" && fail "active-standby carried a bucket cost"
grep -q 'cost 11' <<<"$f" || fail "active-standby lost svc0's cost"

# --- pair.sh render
out=$(pair "$DUAL")
y=$(file_of /etc/epdg/ha/epdg.yaml <<<"$out")
for want in 'mode: dual-active' '  addresses: [203.0.113.11/32]' 'routes: []' 'status_url: ""' 'restart_counter: ""' \
	'    - {address: 203.0.113.10/32, preferred: a}' '    - {address: 203.0.113.14/32, preferred: b}' '    - {address: 203.0.113.15/32, preferred: a}' '    - {address: 203.0.113.16/32, preferred: b}' \
	'    unit: epdg-serve.service' '    slice: epdgserve.slice' '      - "udp 203.0.113.16:4500"' '      - "udp 203.0.113.10:500"' \
	'      - "udp 203.0.113.12:2123"' '      - "udp 203.0.113.12:2152"' '      - "tcp 127.0.0.1:8080"' '    xdp: [ens19]' '    tcx: [vc-xfrm0]' \
	'    - {to: 198.51.100.128/25, via: 192.0.2.1, dev: ens19}' '  guard_table: easycore_epdg_buckets' '  dead_interval: 40s' 'tcp 203.0.113.11:3868' \
	'$PREFIX/compose.aa.yml'; do
	want=${want//\$PREFIX//opt/epdg}
	has "$y" "$want" || fail "controller epdg.yaml lacks: $want"
done
has "$y" "src:" && fail "a bucket route has a src"
has "$y" "epdg-main.service" && fail "dual-active names epdg-main.service"
n=$(grep -c '"udp 203.0.113.[0-9]*:\(500\|4500\)"' <<<"$y")
[ "$n" = 8 ] || fail "500/4500 listeners: $n, want 8"
env=$(file_of /etc/default/easycore-epdg <<<"$out")
has "$env" "EPDG_COMPOSE_HA=/opt/epdg/compose.ha.yml" || fail "EPDG_COMPOSE_HA: $env"
has "$env" "EPDG_COMPOSE_AA=/opt/epdg/compose.aa.yml" || fail "EPDG_COMPOSE_AA: $env"
has "$out" "### /opt/epdg/compose.aa.yml" || fail "compose.aa.yml is not rendered"
has "$out" "### /opt/epdg/compose.ha.yml" || fail "compose.ha.yml is not rendered in dual-active (both overrides are installed)"
# node B renders the same controller file (it is synced)
B=$(with "${AA[@]}" NODE_ID=b NODE_LOOPBACK=203.0.113.13 PEER_LOOPBACK=203.0.113.12)
yb=$(file_of /etc/epdg/ha/epdg.yaml <<<"$(pair "$B")")
yb=${yb//203.0.113.13:2123/203.0.113.12:2123}
yb=${yb//203.0.113.13:2152/203.0.113.12:2152}
[ "$y" = "$yb" ] || fail "node A and node B render different controller files (the loopback listeners aside): $(diff <(echo "$y") <(echo "$yb"))"
# a structural check when python3 has yaml
if python3 -c 'import yaml' 2>/dev/null; then
	printf '%s\n' "$y" >"$T/y.yaml"
	python3 - "$T/y.yaml" <<'PY' || fail "the controller's epdg.yaml does not parse as the contract says"
import sys, yaml
c = yaml.safe_load(open(sys.argv[1]))
b = c["buckets"]
assert c["mode"] == "dual-active" and c["floating"]["addresses"] == ["203.0.113.11/32"]
assert [a["address"] for a in b["addresses"]] == ["203.0.113.10/32", "203.0.113.14/32", "203.0.113.15/32", "203.0.113.16/32"]
assert [a["preferred"] for a in b["addresses"]] == list("abab")
assert b["serving"]["listen"][-1] == "tcp 127.0.0.1:8080" and b["peer_port"] == 7847
assert b["call_free"] == {"quiet": "30s", "rtp_bps": 8000} and "src" not in b["routes"][0]
PY
fi
# SWU_PREFERRED
y=$(file_of /etc/epdg/ha/epdg.yaml <<<"$(pair "$(with "${AA[@]}" 'SWU_PREFERRED="b b a a"')")")
has "$y" '{address: 203.0.113.10/32, preferred: b}' && has "$y" '{address: 203.0.113.16/32, preferred: a}' || fail "SWU_PREFERRED not rendered"
# OSPF_DEAD feeds the failure-detection bound; no Wi-Fi routes is an empty list
y=$(file_of /etc/epdg/ha/epdg.yaml <<<"$(pair "$(with "${AA[@]}" OSPF_DEAD=20 OSPF_HELLO=5 'WIFI_ROUTES=""')")")
has "$y" 'dead_interval: 20s' && has "$y" '  routes: []' || fail "OSPF_DEAD / empty WIFI_ROUTES not rendered"
# SERVICE_IPS_EXTRA floats with the AAA, never the buckets
y=$(file_of /etc/epdg/ha/epdg.yaml <<<"$(pair "$(with "${AA[@]}" 'SERVICE_IPS_EXTRA="203.0.113.30"')")")
has "$y" 'addresses: [203.0.113.11/32, 203.0.113.30/32]' || fail "extra service address"

# --- active-standby render is untouched by the buckets (the controller's file and compose.ha.yml)
as=$(pair "$ex" "$T/dist-as")
asb=$(pair "$(with 'SWU_BUCKETS="203.0.113.10 203.0.113.14"')" "$T/dist-as")
[ "$as" = "$asb" ] || fail "SWU_BUCKETS changes the active-standby controller render"
has "$as" "mode:" && fail "active-standby renders a mode key"
has "$as" "buckets:" && fail "active-standby renders buckets"

# --- install.sh: ikev2.listen_addrs from SWU_BUCKETS in both modes, absent when unset
ik() { "$D/install.sh" --site "$1" --ha --print 2>&1 | awk '/^### .*\/epdg\/epdg.yaml$/{p=1;next} /^### /{p=0} p' | grep '^  listen_addrs:' || true; }
[ "$(ik "$DUAL")" = '  listen_addrs: "203.0.113.10 203.0.113.14 203.0.113.15 203.0.113.16"' ] || fail "dual-active listen_addrs: $(ik "$DUAL")"
[ "$(ik "$(with 'SWU_BUCKETS="203.0.113.10 203.0.113.14"')")" = '  listen_addrs: "203.0.113.10 203.0.113.14"' ] || fail "active-standby listen_addrs"
[ -z "$(ik "$ex")" ] || fail "listen_addrs without SWU_BUCKETS"

# --- refusals
no_dist=$T/empty
mkdir -p "$no_dist"
refused "dual-active without compose.aa.yml in the controller dist" "$DUAL" "$no_dist"
refused "dual-active with only compose.ha.yml in the dist" "$DUAL" "$T/dist-as"
refused "an unknown mode" "$(with EPDG_MODE=active-active)"
refused "dual-active without buckets" "$(with EPDG_MODE=dual-active S2B_SOURCE=node SWM_IDENTITY=node)"
refused "dual-active with S2B_SOURCE=service" "$(with "${AA[@]}" S2B_SOURCE=service)"
refused "dual-active with SWM_IDENTITY=shared" "$(with "${AA[@]}" SWM_IDENTITY=shared)"
refused "an odd number of buckets" "$(with "${AA[@]}" 'SWU_BUCKETS="203.0.113.10 203.0.113.14 203.0.113.15"')"
refused "one bucket" "$(with "${AA[@]}" 'SWU_BUCKETS="203.0.113.10"')"
refused "18 buckets" "$(with "${AA[@]}" "SWU_BUCKETS=\"$(for i in $(seq 10 27); do printf '198.51.100.%s ' "$i"; done | sed 's/^198.51.100.10/203.0.113.10/')\"")"
refused "a first bucket that is not EPDG_IP" "$(with "${AA[@]}" 'SWU_BUCKETS="203.0.113.14 203.0.113.10"')"
refused "AAA_IP as a bucket" "$(with "${AA[@]}" 'SWU_BUCKETS="203.0.113.10 203.0.113.11"')"
refused "a repeated bucket" "$(with "${AA[@]}" 'SWU_BUCKETS="203.0.113.10 203.0.113.14 203.0.113.14 203.0.113.15"')"
refused "a bucket that is not an address" "$(with "${AA[@]}" 'SWU_BUCKETS="203.0.113.10 203.0.113.300"')"
refused "SWU_PREFERRED of the wrong length" "$(with "${AA[@]}" 'SWU_PREFERRED="a b"')"
refused "SWU_PREFERRED with a c" "$(with "${AA[@]}" 'SWU_PREFERRED="a b a c"')"
refused "SWU_PREFERRED without buckets" "$(with 'SWU_PREFERRED="a b"')"
# a single node (no NODE_ID) cannot be dual-active
sed -e '/^NODE_ID=/d' -e '/^PEER_/d' -e '/^MGMT_IP=/d' -e '/^LINK_IP=/d' -e '/^UPSTREAM_RID=/d' "$DUAL" >"$T/single-aa.env"
if "$D/install.sh" --site "$T/single-aa.env" --print >/dev/null 2>&1; then fail "dual-active on a single node was accepted"; fi
echo "dual_active: ok"
