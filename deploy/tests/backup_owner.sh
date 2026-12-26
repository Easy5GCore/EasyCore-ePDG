#!/usr/bin/env bash
# Tests that a backup keeps the management API's owner and pin and that a restore puts them back: backup.sh saves
# /etc/easycore-epdg (owner.json, api.env, tls/) but never an open owner code or preseed, and restore.sh writes them back
# 0600 without replacing a private key that is already there.
# It writes /etc/easycore-epdg and /etc/epdg, so it runs only in a throw-away container or VM (EASYCORE_TEST_HOST=1,
# or /.dockerenv), as root, with age, jq and git installed; otherwise it is skipped.
#   docker run --rm -v "$PWD":/kit:ro debian:12 sh -c 'apt-get update -qq && apt-get install -y -qq age jq git openssl >/dev/null && /kit/deploy/tests/backup_owner.sh'
# shellcheck disable=SC2030,SC2031,SC2034
set -euo pipefail
D=$(cd "$(dirname "$0")/.." && pwd)
[ "${EASYCORE_TEST_HOST:-}" = 1 ] || [ -e /.dockerenv ] || { echo "skipped: not a throw-away host (set EASYCORE_TEST_HOST=1)"; exit 0; }
for c in age jq git; do command -v "$c" >/dev/null || { echo "skipped: $c is not installed"; exit 0; }; done
[ "$(id -u)" = 0 ] || { echo "skipped: run as root"; exit 0; }
fail() { echo "FAIL: $*" >&2; exit 1; }
E=/etc/easycore-epdg
T=$(mktemp -d)
trap 'rm -rf -- "$T" $E /etc/epdg' EXIT
rm -rf "$E" /etc/epdg
install -d -m 0700 "$E" "$E/tls"
printf '{\n  "manager_name": "em-lab",\n  "manager_url": "https://203.0.113.5:8443",\n  "token_hash": "abc123"\n}\n' >"$E/owner.json"
printf 'EPDG_API_LISTEN=192.0.2.101:8443\nEPDG_KIT=/usr/local/src/kit\n' >"$E/api.env"
printf 'certificate\n' >"$E/tls/api.crt"
printf 'private key\n' >"$E/tls/api.key"
printf '{"offer":{"secret":"open"}}\n' >"$E/offer.json"
printf '{"verifier":"v"}\n' >"$E/owner-preseed.json"
chmod 0600 "$E"/owner.json "$E"/api.env "$E"/tls/* "$E"/offer.json "$E"/owner-preseed.json
install -d /etc/epdg
printf 'EPDG_IP=203.0.113.10\nAAA_IP=203.0.113.11\nPGW_GTPC_IP=198.51.100.37\nMCC=001\nMNC=01\nXDP_IF=lo\nNODE_NAME=epdg-a\n' >/etc/epdg/site.env
printf 'pass phrase here\n' >"$T/pass"
# a git checkout to take the kit revision from
if ! git -c safe.directory="$D/.." -C "$D/.." rev-parse HEAD >/dev/null 2>&1; then fail "run from a git checkout of the kit"; fi

# the dry run lists the owner files and leaves the open code and preseed out
list=$("$D/backup.sh" --dry-run 2>&1)
for f in owner.json api.env tls/api.crt tls/api.key; do grep -q "$E/$f" <<<"$list" || fail "the backup would not save $E/$f: $list"; done
grep -q 'offer.json\|owner-preseed.json' <<<"$list" && fail "the backup would save an open owner code or preseed"

"$D/backup.sh" --passphrase-file "$T/pass" "$T/b.age" >/dev/null
cp -a "$E/owner.json" "$T/owner.json.orig"
cp -a "$E/tls/api.key" "$T/api.key.orig"

# a bare node: the restore brings the owner, the pin's certificate and key back
rm -rf "$E" /etc/epdg
(
	# shellcheck source=../lib.sh disable=SC1091
	. "$D/lib.sh"
	ROOT=$(cd "$D/.." && pwd)
	SITE=/etc/epdg/site.env DRY=0 HA=0 FORCE=0 NODE_WANT='' RPASS=$T/pass RIDENT='' RESTORE=$T/b.age
	# shellcheck source=../restore.sh disable=SC1091
	. "$D/restore.sh"
	restore_backup >/dev/null 2>&1
) || fail "the restore failed"
cmp -s "$E/owner.json" "$T/owner.json.orig" || fail "the owner record did not come back"
cmp -s "$E/tls/api.key" "$T/api.key.orig" || fail "the API's TLS key did not come back"
[ "$(stat -c %a "$E/owner.json")" = 600 ] && [ "$(stat -c %a "$E/tls/api.key")" = 600 ] || fail "the restored files are not 0600"
[ "$(stat -c %a "$E")" = 700 ] && [ "$(stat -c %a "$E/tls")" = 700 ] || fail "the restored directories are not 0700"
[ ! -e "$E/offer.json" ] && [ ! -e "$E/owner-preseed.json" ] || fail "an open code or preseed came back"
grep -q 'EPDG_API_LISTEN=192.0.2.101:8443' "$E/api.env" || fail "api.env did not come back"

# a node that has another owner already keeps it: the backup's record is written next to it
printf '{"manager_name": "other"}\n' >"$E/owner.json"
(
	# shellcheck source=../lib.sh disable=SC1091
	. "$D/lib.sh"
	ROOT=$(cd "$D/.." && pwd)
	SITE=/etc/epdg/site.env DRY=0 HA=0 FORCE=0 NODE_WANT='' RPASS=$T/pass RIDENT='' RESTORE=$T/b.age
	# shellcheck source=../restore.sh disable=SC1091
	. "$D/restore.sh"
	restore_backup >/dev/null 2>&1
) || true
grep -q other "$E/owner.json" || fail "a restore replaced the owner record of a node that has one"
cmp -s "$E/owner.json.new" "$T/owner.json.orig" || fail "the backup's owner record was not kept as owner.json.new"
echo "backup owner tests passed"
