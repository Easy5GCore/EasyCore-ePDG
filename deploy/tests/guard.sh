#!/usr/bin/env bash
# Tests the owner guard of deploy/lib.sh: no root, no host changes (every run stops at the guard or at a missing site file).
#   deploy/tests/guard.sh
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
printf '{\n  "manager_name": "em-lab",\n  "manager_url": "https://203.0.113.5:8443"\n}\n' >"$T/owner.json"
export OWNER_FILE=$T/owner.json
fail() { echo "FAIL: $*" >&2; exit 1; }
refuses() { # refuses <script> [args]: refused with the owner's name, nothing else
	local out
	out=$("$@" 2>&1 || true)
	grep -q 'Managed by EasyManager em-lab (https://203.0.113.5:8443)' <<<"$out" || fail "$* was not refused: $out"
}
passes() { # passes <script> [args]: gets past the guard (stops later, at the missing site file)
	local out
	out=$("$@" 2>&1 || true)
	! grep -q 'Managed by EasyManager' <<<"$out" || fail "$* was refused: $out"
}
NOSITE=(--site "$T/none")
refuses "$D/install.sh" "${NOSITE[@]}"
refuses "$D/network.sh" "${NOSITE[@]}"
for c in keys controller render init recipient import-key leave; do refuses "$D/pair.sh" "${NOSITE[@]}" "$c"; done
passes "$D/pair.sh" "${NOSITE[@]}" status
passes "$D/install.sh" "${NOSITE[@]}" --dry-run
passes "$D/network.sh" "${NOSITE[@]}" --print
passes "$D/pair.sh" "${NOSITE[@]}" --dry-run render
EASYCORE_MANAGED_BY=easymanager passes "$D/install.sh" "${NOSITE[@]}"
EASYCORE_MANAGED_BY=easymanager passes "$D/network.sh" "${NOSITE[@]}"
# backup.sh is never blocked
out=$("$D/backup.sh" "${NOSITE[@]}" --dry-run 2>&1 || true)
! grep -q 'Managed by EasyManager' <<<"$out" || fail "backup.sh was refused"
# --release-owner removes the file (as root only)
if [ "$(id -u)" = 0 ]; then
	"$D/network.sh" --release-owner "${NOSITE[@]}" >/dev/null 2>&1 || true
	[ ! -e "$OWNER_FILE" ] || fail "--release-owner left owner.json"
fi
echo "guard tests passed"
