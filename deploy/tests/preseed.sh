#!/usr/bin/env bash
# Tests install.sh --owner-preseed (claim at birth): it checks the file, puts it where the management API reads it (root,
# 0600) and removes the seed's copy. No host change: the state directory is a temporary one (EASYCORE_ETC) and every run
# stops at the missing site file after the preseed step.
#   deploy/tests/preseed.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "skipped: install.sh needs root; run it with sudo"; exit 0; }
D=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
export EASYCORE_ETC=$T/etc
good=$T/preseed.json
printf '{\n  "v": 1,\n  "product": "easycore-epdg",\n  "verifier": "AAAA",\n  "not_after": "2030-01-01T00:00:00Z"\n}\n' >"$good"
NOSITE=(--site "$T/none")

out=$("$D/install.sh" "${NOSITE[@]}" --owner-preseed "$T/missing.json" 2>&1 || true)
grep -q 'no such file' <<<"$out" || fail "a missing preseed file was not refused: $out"
printf '{"product": "easyims", "verifier": "x"}\n' >"$T/other.json"
out=$("$D/install.sh" "${NOSITE[@]}" --owner-preseed "$T/other.json" 2>&1 || true)
grep -q 'not an easycore-epdg owner preseed' <<<"$out" || fail "another product's preseed was accepted: $out"
[ ! -e "$EASYCORE_ETC/owner-preseed.json" ] || fail "a refused preseed was installed"

out=$("$D/install.sh" "${NOSITE[@]}" --dry-run --owner-preseed "$good" 2>&1 || true)
grep -q 'would install the owner preseed' <<<"$out" || fail "the dry run did not say what it would do: $out"
[ -f "$good" ] && [ ! -e "$EASYCORE_ETC/owner-preseed.json" ] || fail "the dry run changed something"

# an owned node refuses a preseed
mkdir -p "$EASYCORE_ETC"
printf '{"manager_name": "em"}\n' >"$EASYCORE_ETC/owner.json"
out=$(EASYCORE_MANAGED_BY=easymanager "$D/install.sh" "${NOSITE[@]}" --owner-preseed "$good" 2>&1 || true)
grep -q 'owned already' <<<"$out" || fail "an owned node took a preseed: $out"
rm -f "$EASYCORE_ETC/owner.json"

if [ "$(id -u)" = 0 ]; then
	"$D/install.sh" "${NOSITE[@]}" --owner-preseed "$good" >/dev/null 2>&1 || true
	[ -f "$EASYCORE_ETC/owner-preseed.json" ] || fail "the preseed was not installed"
	[ "$(stat -c %a "$EASYCORE_ETC/owner-preseed.json")" = 600 ] || fail "the installed preseed is not 0600"
	[ "$(stat -c %a "$EASYCORE_ETC")" = 700 ] || fail "the state directory is not 0700"
	[ ! -e "$good" ] || fail "the seed's copy was not removed"
fi
echo "preseed tests passed"
