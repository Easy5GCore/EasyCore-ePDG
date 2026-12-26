#!/usr/bin/env bash
# Tests the pair-key transport of deploy/pair.sh (recipient, export-key, import-key, keys --rotate, leave --dry-run)
# the way two nodes use it, in temporary directories: node A and node B are two HA directories. It needs root (pair.sh
# checks), age, openssl and jq, and installs nothing: it is skipped when one is missing.
#   deploy/tests/pair_keys.sh
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
for c in age age-keygen openssl jq; do command -v "$c" >/dev/null || { echo "skipped: $c is not installed"; exit 0; }; done
[ "$(id -u)" = 0 ] || { echo "skipped: run as root"; exit 0; }
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p "$T/a" "$T/b"
export OWNER_FILE=$T/none-owner.json
node() { # node a|b args...: pair.sh with that node's directories
	local n=$1
	shift
	EPDG_HA_DIR=$T/$n/ha EPDG_NODE_YAML=$T/$n/node.yaml EPDG_NETD=$T/$n/netd "$D/pair.sh" --site "$T/none" "$@"
}
key() { tr -d '[:space:]' <"$T/$1/ha/$2"; }

# A makes the pair key; B makes a one-use recipient; A encrypts to it; B takes it
node a keys >/dev/null
[ -s "$T/a/ha/pair.key.pending" ] || fail "A has no pending pair key"
[ "$(stat -c %a "$T/a/ha/pair.key.pending")" = 600 ] || fail "A's pair key is not 0600"
out=$(node b recipient)
[[ $out =~ ^recipient:\ (age1[a-z0-9]+)$ ]] || fail "recipient printed: $out"
R=${BASH_REMATCH[1]}
grep -q 'AGE-SECRET-KEY' <<<"$out" && fail "the recipient step printed the private key"
[ "$(stat -c %a "$T/b/ha/pair-recipient.key")" = 600 ] || fail "B's identity is not 0600"
node a export-key --recipient "$R" >"$T/bundle" 2>/dev/null
grep -q 'BEGIN AGE ENCRYPTED FILE' "$T/bundle" || fail "export-key printed no armoured bundle"
grep -q "$(key a pair.key.pending)" "$T/bundle" && fail "the bundle holds the pair key in the clear"
# a bundle for another recipient does not open
node a recipient >/dev/null
if node a import-key <"$T/bundle" >/dev/null 2>&1; then fail "a node took a bundle made for another node's recipient"; fi
node b import-key <"$T/bundle" >/dev/null
[ "$(key a pair.key.pending)" = "$(key b pair.key.pending)" ] || fail "the two nodes have different pair keys"
[ ! -e "$T/b/ha/pair-recipient.key" ] || fail "the one-use identity was kept"
if node b import-key <"$T/bundle" >/dev/null 2>&1; then fail "the one-use identity opened twice"; fi
[ -s "$T/b/ha/wg.key" ] && [ -s "$T/b/ha/wg.pub" ] || fail "B has no WireGuard key after the import"

# an old identity is removed, not used
node b recipient >/dev/null
touch -d '2 hours ago' "$T/b/ha/pair-recipient.key"
if node b import-key <"$T/bundle" >/dev/null 2>&1; then fail "an expired identity was used"; fi
[ ! -e "$T/b/ha/pair-recipient.key" ] || fail "an expired identity was kept"

# the rekey: both nodes were initialised (pending became the pair key); a new pending key moves the same way
for n in a b; do mv "$T/$n/ha/pair.key.pending" "$T/$n/ha/pair.key"; done
old=$(key a pair.key)
node a keys --rotate >/dev/null
[ "$(key a pair.key)" = "$old" ] || fail "--rotate changed the pair key before init"
[ "$(key a pair.key.pending)" != "$old" ] || fail "--rotate made the same key"
R=$(node b recipient | sed -n 's/^recipient: //p')
node a export-key --recipient "$R" --pending >"$T/bundle2" 2>/dev/null
node b import-key --rotate <"$T/bundle2" >/dev/null
[ "$(key a pair.key.pending)" = "$(key b pair.key.pending)" ] || fail "the rekey gave the nodes different keys"
[ "$(key b pair.key)" = "$old" ] || fail "the rekey replaced B's pair key before init"
# without --rotate, a different key than the one the node has is refused
R=$(node a recipient | sed -n 's/^recipient: //p')
node b export-key --recipient "$R" --pending >"$T/bundle3" 2>/dev/null
if node a import-key <"$T/bundle3" >/dev/null 2>&1; then fail "a node took a pair key different from its own"; fi
# export-key without a key says so
mkdir -p "$T/c"
if node c export-key --recipient "$R" >/dev/null 2>&1; then fail "exported a key that is not there"; fi

# leave: not a pair node (no node.yaml) is refused; the dry run changes nothing
if node a --dry-run leave >/dev/null 2>&1; then fail "leave on a node without node.yaml"; fi

# the owner guard: while EasyManager owns the node, a hand run is refused; the API's managed mode and exports pass
printf '{\n  "manager_name": "em",\n  "manager_url": "https://203.0.113.5:8443"\n}\n' >"$T/owner.json"
for v in recipient import-key leave "keys --rotate"; do
	# shellcheck disable=SC2086
	out=$(OWNER_FILE=$T/owner.json node a $v </dev/null 2>&1 || true)
	grep -q 'Managed by EasyManager em' <<<"$out" || fail "$v was not refused while owned: $out"
done
OWNER_FILE=$T/owner.json EASYCORE_MANAGED_BY=easymanager node a recipient | grep -q '^recipient: age1' || fail "the managed mode was refused"
echo "pair key tests passed"
