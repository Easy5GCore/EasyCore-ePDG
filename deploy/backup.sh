#!/usr/bin/env bash
# Backs up this ePDG host: its settings, certificates, rendered configs and the pair's keys, as one
# age-encrypted tar. Restore it with `deploy/install.sh --restore FILE` on a new host.
#
#   sudo deploy/backup.sh [--site FILE] (--passphrase-file F | --recipient AGE_PUBKEY)... [--dry-run] OUT
#
#   --passphrase-file F   encrypt with the passphrase on the first line of F (age scrypt)
#   --recipient KEY       encrypt to an age public key (age1...); repeatable; restore with --identity
#   --dry-run             list what would be saved; write nothing
#   OUT                   the backup file (not overwritten if it exists; written 0600)
#
# Saved: the site file; /opt/epdg/{certs,epdg,aaa,.base}, compose.yml and compose.ha.yml; /etc/epdg/ha (the HA
# configuration, the pair key and the WireGuard key); /etc/epdg/node.yaml; the stack settings overrides (epdg.overrides.yaml, aaa.overrides.config); the networkd copy of the WireGuard
# key; /etc/default/easycore-epdg; and the management API's own files in /etc/easycore-epdg (owner.json with the hash of
# the owner token, api.env, the API's TLS key and certificate), so a restored node keeps its owner and its pin. Not saved
# there: offer.json and owner-preseed.json (an open owner code or preseed is never kept). Not saved: logs, Docker images (rebuilt by the restore) and the ePDG's
# runtime state. manifest.json (inside the archive) records the kit commit, the image tags, the AAA pin, the host
# name, the node letter, the time, and the sha256, mode and owner of every file. The backup holds private keys:
# keep it where only you can read it.
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
SITE=/etc/epdg/site.env
DRY=0 PASSF='' RECIP=() OUT=''
while [ $# -gt 0 ]; do
	case $1 in
	--site) SITE=${2:?--site needs a file}; shift 2 ;;
	--passphrase-file) PASSF=${2:?--passphrase-file needs a file}; shift 2 ;;
	--recipient) RECIP+=("${2:?--recipient needs an age public key}"); shift 2 ;;
	--dry-run) DRY=1; shift ;;
	-h | --help) sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 0 ;;
	-*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	*) [ -z "$OUT" ] || { echo "one output file only" >&2; exit 2; }; OUT=$1; shift ;;
	esac
done
# shellcheck source=lib.sh
. "$D/lib.sh"
# shellcheck source=agerun.sh
. "$D/agerun.sh"
[ "$DRY" = 1 ] || [ -n "$OUT" ] || die "give the output file (see --help)"
[ "$DRY" = 1 ] || [ -n "$PASSF" ] || [ ${#RECIP[@]} -gt 0 ] || die "give --passphrase-file or --recipient (an unencrypted backup is not made)"
[ -z "$PASSF" ] || [ ${#RECIP[@]} -eq 0 ] || die "give --passphrase-file or --recipient, not both"
[ -z "$PASSF" ] || [ -s "$PASSF" ] || die "passphrase file $PASSF is missing or empty"
[ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"
[ -n "$OUT" ] && [ -e "$OUT" ] && die "$OUT exists: not overwriting it"
[ -f "$SITE" ] || die "no site file $SITE"
read_site "$SITE"
kit_revs
COMMIT=$(git_ rev-parse HEAD)
HA_TAG=$(sed -n 's/^EASYCORE_HA_TAG=//p' "$D/pair.pin" 2>/dev/null || true)
NODE_ID_NOW=$NODE_ID
[ -n "$NODE_ID_NOW" ] || NODE_ID_NOW=$(sed -n 's/^id: *//p' /etc/epdg/node.yaml 2>/dev/null | head -1 || true)

# --- what to save: regular files only
list=()
add() { # add <path>: a file, or every file under a directory
	[ -e "$1" ] || return 0
	if [ -d "$1" ]; then
		while IFS= read -r -d '' f; do list+=("$f"); done < <(find "$1" -type f -print0 | sort -z)
	else list+=("$1"); fi
}
add "$SITE"
for p in "$EASYCORE_ETC/owner.json" "$EASYCORE_ETC/api.env" "$EASYCORE_ETC/tls" "$PREFIX/certs" "$PREFIX/epdg" "$PREFIX/aaa" "$PREFIX/.base" "$PREFIX/compose.yml" "$PREFIX/compose.ha.yml" \
	/etc/epdg/ha /etc/epdg/node.yaml /etc/epdg/epdg.overrides.yaml /etc/epdg/aaa.overrides.config /etc/systemd/network/epdg-ha0.key /etc/default/easycore-epdg; do
	add "$p"
done
if [ "$DRY" = 1 ]; then
	say "dry run: ${#list[@]} files would be saved (node '${NODE_ID_NOW:-none}', kit $REV)"
	printf '  %s\n' "${list[@]}"
	exit 0
fi
apt_need age:age jq:jq
W=$(mktemp -d)
trap 'rm -rf -- "$W"' EXIT
mkdir -p "$W/files"
tsv=$W/files.tsv
for f in "${list[@]}"; do
	install -d -m 0700 "$W/files$(dirname "$f")"
	cp -p "$f" "$W/files$f"
	printf '%s\t%s\t%s\t%s\t%s\n' "$f" "$(sha256sum <"$f" | cut -d' ' -f1)" "$(stat -c %a "$f")" "$(stat -c %U:%G "$f")" "$(stat -c %s "$f")" >>"$tsv"
done
jq -n --arg created "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg host "$(hostname -s)" --arg node "$NODE_ID_NOW" \
	--arg commit "$COMMIT" --arg rev "$REV" --arg epdg "$EPDG_IMAGE" --arg aaa "$AAA_IMAGE" --arg pin "$AAA_PIN" \
	--arg ha "$HA_TAG" --arg site "$SITE" --arg prefix "$PREFIX" \
	--rawfile tsv "$tsv" '{
	format: 1, created: $created, hostname: $host, node: $node, kit_commit: $commit, kit_revision: $rev,
	epdg_image: $epdg, aaa_image: $aaa, aaa_pin: $pin, easycore_ha_tag: $ha, site_file: $site, prefix: $prefix,
	files: [$tsv | split("\n")[] | select(length > 0) | split("\t") |
		{path: .[0], sha256: .[1], mode: .[2], owner: .[3], size: (.[4] | tonumber)}]}' >"$W/manifest.json"
(cd "$W" && tar --numeric-owner -cf backup.tar manifest.json files)
umask 077
age_encrypt "$W/backup.tar" "$OUT"
say "backup written: $OUT ($(stat -c %s "$OUT") bytes, ${#list[@]} files, node '${NODE_ID_NOW:-none}', kit $REV)"
echo "It holds private keys: keep it off the host it came from. Restore: deploy/install.sh --restore $OUT"
