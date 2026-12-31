#!/usr/bin/env bash
# Tests the AAA's STa switches (AAA_STA, STA_ANID): the default renders the AAA's config with the sta application and the
# access network identity WLAN; AAA_STA=off drops sta; STA_ANID changes the network name; bad values are refused. SWm, S6b
# and SWx stay as they were. Renders with --print: no root, no host changes.
#   deploy/tests/aaa_sta.sh
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
export OWNER_FILE=$T/none-owner.json PREFIX=/opt/epdg
ex=$D/site.env.example
sed -e '/^NODE_ID=/d' -e '/^PEER_/d' -e '/^MGMT_IP=/d' -e '/^LINK_IP=/d' -e '/^UPSTREAM_RID=/d' "$ex" >"$T/single.env"
aaa() { # the rendered aaa.config of a site file (plus extra KEY=VALUE lines)
	local f=$T/$RANDOM.env out
	cp "$T/single.env" "$f"
	for kv in "$@"; do echo "$kv" >>"$f"; done
	out=$("$D/install.sh" --site "$f" --print 2>&1) || fail "install.sh --print: $out"
	awk '/^### .*\/aaa\/aaa.config$/{p=1;next} /^### /{p=0} p' <<<"$out"
}
refused() { # refused WHAT KEY=VALUE
	local f=$T/$RANDOM.env
	cp "$T/single.env" "$f"
	echo "$2" >>"$f"
	if "$D/install.sh" --site "$f" --print >/dev/null 2>&1; then fail "$1 was accepted"; fi
}
a=$(aaa)
grep -q '^     {apps, \[swm, s6b, swx, sta\]},$' <<<"$a" || fail "default apps: $(grep '{apps' <<<"$a")"
grep -q '{eap_aka_prime_network_name, "WLAN"}' <<<"$a" || fail "default network name: $(grep network_name <<<"$a")"
grep -q '{sta_peer_hold_ms, 99000}' <<<"$a" || fail "default sta_peer_hold_ms"
grep -q '{swm_peer_hold_ms, 99000}' <<<"$a" || fail "swm_peer_hold_ms is gone"
if grep -q '@[A-Z0-9_]*@' <<<"$a"; then fail "unfilled value"; fi
b=$(aaa AAA_STA=off)
grep -q '^     {apps, \[swm, s6b, swx\]},$' <<<"$b" || fail "AAA_STA=off apps: $(grep '{apps' <<<"$b")"
c=$(aaa STA_ANID=wlan.mnc001.mcc001.3gppnetwork.org)
grep -q '{eap_aka_prime_network_name, "wlan.mnc001.mcc001.3gppnetwork.org"}' <<<"$c" || fail "STA_ANID: $(grep network_name <<<"$c")"
# everything else of the file is the same with STa off
diff <(grep -v 'apps' <<<"$a") <(grep -v 'apps' <<<"$b") >/dev/null || fail "AAA_STA changes more than the application list"
grep -q '{sta_eap_aka, true}' <<<"$a" || fail "default sta_eap_aka: $(grep sta_eap_aka <<<"$a")"
d=$(aaa STA_EAP_AKA=off)
grep -q '{sta_eap_aka, false}' <<<"$d" || fail "STA_EAP_AKA=off: $(grep sta_eap_aka <<<"$d")"
refused "STA_EAP_AKA=maybe" STA_EAP_AKA=maybe
refused "AAA_STA=maybe" AAA_STA=maybe
refused "STA_ANID with a quote" 'STA_ANID=WL"AN'
refused "STA_ANID with a space" 'STA_ANID=WL AN'
echo "aaa_sta: ok"
