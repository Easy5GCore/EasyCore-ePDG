#!/usr/bin/env bash
# Golden test of the OSPF authentication and timers on the transit interface (OSPF_AUTH_KEY, OSPF_HELLO, OSPF_DEAD,
# OSPF_COST), plus the refusals. Renders with --print: no root, no host changes. The key never appears in --print output.
#   deploy/tests/ospf_auth.sh [--update]
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
G=$D/tests/golden
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
render() { # render EXTRA_LINES... -> the transit interface block of the printed frr.conf
	sed -e 's/^# *NODE_LOOPBACK=/NODE_LOOPBACK=/' "$D/site.env.example" >"$T/site.env"
	[ $# -eq 0 ] || printf '%s\n' "$@" >>"$T/site.env"
	EASYCORE_MANAGED_BY=easymanager "$D/network.sh" --site "$T/site.env" --print 2>&1
}
block() { awk '/^interface ens/{i=1} i{print} /^exit/{i=0}'; }
check() { # check NAME GOLDEN_FILE (stdin: the block)
	if [ "${UPDATE:-0}" = 1 ]; then cat >"$G/$2"; return; fi
	diff -u "$G/$2" - || { echo "FAIL: $1 differs from tests/golden/$2" >&2; exit 1; }
}
[ "${1:-}" != --update ] || UPDATE=1

out=$(render 'OSPF_AUTH_KEY="s3cretKey"' OSPF_HELLO=2 OSPF_DEAD=8 OSPF_COST=25)
if grep -q s3cretKey <<<"$out"; then echo "FAIL: --print shows the OSPF key" >&2; exit 1; fi
block <<<"$out" | check "auth and timers" ospf_auth_timers.golden
out=$(render)
block <<<"$out" | check "no auth, default timers" ospf_default.golden
# the key itself reaches the real file (--out writes the rendered files)
mkdir "$T/out"
render 'OSPF_AUTH_KEY="s3cretKey"' >/dev/null
EASYCORE_MANAGED_BY=easymanager "$D/network.sh" --site "$T/site.env" --out "$T/out" >/dev/null 2>&1
grep -rq ' md5 s3cretKey$' "$T/out" || { echo "FAIL: the rendered frr.conf lacks the key" >&2; exit 1; }
# refusals
refuse() { # refuse WHAT LINE...
	local what=$1
	shift
	if render "$@" | grep -q '^interface'; then echo "FAIL: $what was accepted" >&2; exit 1; fi
}
refuse "a key longer than 16 characters" 'OSPF_AUTH_KEY="12345678901234567"'
refuse "a key with a space" 'OSPF_AUTH_KEY="a b"'
refuse "a dead interval not above hello" OSPF_HELLO=10 OSPF_DEAD=10
refuse "hello 0" OSPF_HELLO=0
refuse "a non-numeric cost" OSPF_COST=abc
refuse "cost 70000" OSPF_COST=70000
echo ok
