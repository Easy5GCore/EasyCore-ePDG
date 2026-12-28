#!/usr/bin/env bash
# Tests the per-node identity the kit renders (S2B_SOURCE, SWM_IDENTITY): the defaults render the ePDG's file as
# before; on a pair the file is the same on both nodes (it is synced) and names both node loopbacks; the
# controller's restart counter follows S2B_SOURCE; a single node takes S2B_SOURCE=node directly. Renders with
# --print: no root, no host changes.
#   deploy/tests/node_identity.sh
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
export OWNER_FILE=$T/none-owner.json PREFIX=/opt/epdg
mkdir -p "$T/dist"
: >"$T/dist/compose.ha.yml"

ex=$D/site.env.example
sed -e '/^NODE_ID=/d' -e '/^PEER_/d' -e '/^MGMT_IP=/d' -e '/^LINK_IP=/d' -e '/^UPSTREAM_RID=/d' "$ex" >"$T/single.env"
cp "$ex" "$T/a.env"
# node B: its own letter and loopback, A's as the peer
sed -e 's/^NODE_ID=a/NODE_ID=b/' -e 's/^NODE_LOOPBACK=203.0.113.12/NODE_LOOPBACK=203.0.113.13/' \
	-e 's/^PEER_LOOPBACK=203.0.113.13/PEER_LOOPBACK=203.0.113.12/' "$ex" >"$T/b.env"
with() { # with FILE KEY=VALUE...: a copy of FILE with the keys set
	local f=$1 o=$T/$RANDOM.env kv
	shift
	cp "$f" "$o"
	for kv in "$@"; do echo "$kv" >>"$o"; done
	echo "$o"
}
epdg_yaml() { # the rendered epdg.yaml of a site file
	local out
	out=$("$D/install.sh" --site "$1" --print 2>&1) || fail "install.sh --print $1: $out"
	awk '/^### .*\/epdg\/epdg.yaml$/{p=1;next} /^### /{p=0} p' <<<"$out"
}
key() { # key SECTION NAME: the value in the epdg.yaml on stdin
	awk -v s="$1" -v k="$2" '/^[a-z_]+:$/{sec=substr($0,1,length($0)-1);next} sec==s && $1==k":"{sub(/^[^:]*: */,"");gsub(/"/,"");print;exit}'
}
ctl_counter() { # the restart_counter line of the controller config of a pair site file
	"$D/pair.sh" --site "$1" --dist "$T/dist" --print render 2>&1 | awk '/^### .*\/ha\/epdg.yaml$/{p=1;next} /^### /{p=0} p' | grep '^restart_counter:'
}

# defaults: S2b and SWm as before
s=$(epdg_yaml "$T/single.env")
[ "$(key gtp local_gtpc <<<"$s")" = 203.0.113.10 ] || fail "single default local_gtpc: $(key gtp local_gtpc <<<"$s")"
[ "$(key gtp s2b_from_node <<<"$s")" = false ] && [ -z "$(key gtp hold_address <<<"$s")" ] && [ -z "$(key epdg nodes <<<"$s")" ] ||
	fail "single default has per-node values"
[ "$(key swm origin_host_per_node <<<"$s")" = false ] || fail "single default origin_host_per_node"
a=$(epdg_yaml "$T/a.env")
[ "$(key epdg nodes <<<"$a")" = "a=203.0.113.12 b=203.0.113.13" ] || fail "pair nodes: $(key epdg nodes <<<"$a")"
[ "$(key gtp local_gtpc <<<"$a")" = 203.0.113.10 ] && [ "$(key gtp s2b_from_node <<<"$a")" = false ] || fail "pair default S2b"
[ "$(ctl_counter "$T/a.env")" = "restart_counter: /var/lib/epdg/state/restart-counter" ] || fail "pair default restart counter: $(ctl_counter "$T/a.env")"

# a pair with both switches: the same file on A and B
A=$(with "$T/a.env" S2B_SOURCE=node SWM_IDENTITY=node)
B=$(with "$T/b.env" S2B_SOURCE=node SWM_IDENTITY=node)
a=$(epdg_yaml "$A")
b=$(epdg_yaml "$B")
[ "$a" = "$b" ] || fail "node A and node B render different files: $(diff <(echo "$a") <(echo "$b"))"
[ "$(key gtp s2b_from_node <<<"$a")" = true ] && [ "$(key gtp hold_address <<<"$a")" = 203.0.113.10 ] ||
	fail "pair S2B_SOURCE=node: s2b_from_node $(key gtp s2b_from_node <<<"$a") hold $(key gtp hold_address <<<"$a")"
[ "$(key gtp local_gtpc <<<"$a")" = 203.0.113.10 ] || fail "pair local_gtpc must stay EPDG_IP (a daemon of the previous release reads it)"
[ "$(key swm origin_host_per_node <<<"$a")" = true ] || fail "pair SWM_IDENTITY=node"
[ "$(ctl_counter "$A")" = 'restart_counter: ""' ] || fail "pair S2B_SOURCE=node restart counter: $(ctl_counter "$A")"

# a single node with S2B_SOURCE=node: S2b on the loopback directly
s=$(epdg_yaml "$(with "$T/single.env" S2B_SOURCE=node)")
[ "$(key gtp local_gtpc <<<"$s")" = 203.0.113.12 ] && [ "$(key gtp local_gtpu <<<"$s")" = 203.0.113.12 ] &&
	[ "$(key gtp s2b_from_node <<<"$s")" = false ] && [ -z "$(key gtp hold_address <<<"$s")" ] || fail "single S2B_SOURCE=node"

# refused: SWM_IDENTITY=node on a single node, unknown values
for bad in "$(with "$T/single.env" SWM_IDENTITY=node)" "$(with "$T/a.env" S2B_SOURCE=loopback)" "$(with "$T/a.env" SWM_IDENTITY=yes)"; do
	if "$D/install.sh" --site "$bad" --print >/dev/null 2>&1; then fail "install.sh accepted $(tail -n 1 "$bad")"; fi
done
echo "ok"
