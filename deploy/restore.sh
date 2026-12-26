# shellcheck shell=bash source-path=SCRIPTDIR disable=SC2034,SC2153
# Sourced by install.sh --restore: decrypts a backup made by deploy/backup.sh, checks every checksum, and puts
# the files back. A file you edited by hand is kept (the backup's version is written next to it as <file>.new),
# and a private key or certificate already on the host is never replaced. install.sh then runs as usual.
RESTORED=0
restore_backup() {
	local W x m n f path sha mode owner dst src
	[ -f "$RESTORE" ] || die "no backup file $RESTORE"
	# shellcheck source=agerun.sh
	. "$D/agerun.sh"
	apt_need age:age jq:jq
	W=$(mktemp -d)
	trap 'rm -rf -- "$W"' EXIT
	age_decrypt "$RESTORE" "$W/backup.tar"
	x=$W/x
	mkdir -p "$x"
	tar --no-same-owner --no-same-permissions -xf "$W/backup.tar" -C "$x" || die "$RESTORE is not a backup of this kit"
	rm -f "$W/backup.tar"
	m=$x/manifest.json
	[ -f "$m" ] && [ "$(jq -r '.format' "$m" 2>/dev/null)" = 1 ] || die "$RESTORE has no manifest of format 1"

	# every file: allowed place, listed once, checksum matches; nothing in the archive that the manifest lacks
	n=$(jq '.files | length' "$m")
	while IFS=$'\t' read -r path sha; do
		case $path in
		/etc/epdg/* | /opt/epdg/* | /etc/default/easycore-epdg | /etc/systemd/network/epdg-ha0.key) ;;
		"$EASYCORE_ETC"/owner.json | "$EASYCORE_ETC"/api.env | "$EASYCORE_ETC"/tls/*) ;;
		*) [ "$path" = "$(jq -r .site_file "$m")" ] || die "the backup lists $path, which this kit never saves: refusing" ;;
		esac
		case /$path/ in */../* | */./*) die "the backup lists a path with . or ..: $path" ;; esac
		[ -f "$x/files$path" ] && [ ! -L "$x/files$path" ] || die "the backup lacks $path"
		[ "$(sha256sum <"$x/files$path" | cut -d' ' -f1)" = "$sha" ] || die "checksum mismatch for $path: the backup is damaged or was changed"
	done < <(jq -r '.files[] | [.path, .sha256] | @tsv' "$m")
	[ "$(find "$x/files" -type f | wc -l)" = "$n" ] || die "the archive holds files the manifest does not list"
	say "backup of $(jq -r .hostname "$m") (node '$(jq -r .node "$m")'), made $(jq -r .created "$m") at kit $(jq -r '.kit_revision' "$m"): $n files, all checksums match"

	# the node letter: this host's own (--node, else its node identity or site file); a fresh host has none
	local have=$NODE_WANT bk
	bk=$(jq -r .node "$m")
	[ -n "$have" ] || have=$(sed -n 's/^id: *//p' /etc/epdg/node.yaml 2>/dev/null | head -1 || true)
	[ -n "$have" ] || have=$(sed -n 's/^NODE_ID=\([ab]\).*/\1/p' "$SITE" 2>/dev/null | head -1 || true)
	if [ -n "$have" ] && [ -n "$bk" ] && [ "$have" != "$bk" ] && [ "$FORCE" = 0 ]; then
		die "this host is node '$have' but the backup is from node '$bk' (--force restores it anyway)"
	fi
	if [ -z "$have" ] && [ -n "$bk" ]; then echo "note: this host has no node letter yet; it becomes node '$bk' (give --node to check)"; fi
	local ha_backup=0
	jq -e '.files[] | select(.path == "/etc/epdg/node.yaml")' "$m" >/dev/null && ha_backup=1
	if [ "$ha_backup" = 1 ] && [ "$HA" = 0 ]; then
		HA=1
		echo "note: the backup is from an HA pair node: restoring as --ha (nothing is started)"
	fi

	local site_orig
	site_orig=$(jq -r .site_file "$m")
	local rc=0
	while IFS=$'\t' read -r path mode owner; do
		case $path in "$PREFIX"/.base/*) continue ;; esac
		src=$x/files$path dst=$path
		[ "$path" != "$site_orig" ] || dst=$SITE
		case $path in
		"$PREFIX"/certs/* | /etc/epdg/ha/*.key | /etc/epdg/ha/*.pending | /etc/systemd/network/epdg-ha0.key | "$EASYCORE_ETC"/owner.json | "$EASYCORE_ETC"/tls/*)
			# private keys, and the owner record (the hash of the owner token): write when absent; never replace one that is there
			if [ ! -e "$dst" ]; then
				_restore_place "$src" "$dst" "$mode" "$owner"
			elif cmp -s "$src" "$dst"; then :
			else
				[ "$DRY" = 1 ] || _restore_place "$src" "$dst.new" "$mode" "$owner" quiet
				echo "kept the $dst already on this host; the backup's is $dst.new" >&2
				rc=1
			fi
			;;
		*) _restore_text "$src" "$dst" "$mode" "$owner" "$x/files$PREFIX/.base$path" ;;
		esac
	done < <(jq -r '.files[] | [.path, .mode, .owner] | @tsv' "$m")
	rm -rf -- "$W"
	trap - EXIT
	if [ "$DRY" = 1 ]; then say "dry run: nothing was written"; exit 0; fi
	# the API's files are root-only whatever the directory mode the restore made
	[ ! -d "$EASYCORE_ETC" ] || chmod 0700 "$EASYCORE_ETC" "$EASYCORE_ETC/tls" 2>/dev/null || true
	RESTORED=1
	say "restored; installing now (the images are built at this checkout, $(git_ rev-parse --short=12 HEAD 2>/dev/null || echo '?'))"
	[ "$rc" = 0 ] || echo "note: a key or certificate was kept; compare it with its .new file before you start the stack" >&2
}
_restore_place() { # _restore_place <src> <dst> <mode> <owner:group> [quiet]
	local own=${4%%:*}:${4##*:} opt=()
	getent passwd "${own%%:*}" >/dev/null && getent group "${own##*:}" >/dev/null && opt=(-o "${own%%:*}" -g "${own##*:}")
	if [ "$DRY" = 1 ]; then echo "would write: $2"; return; fi
	install -d -m 0755 "$(dirname "$2")"
	install -m "$3" "${opt[@]}" "$1" "$2"
	[ "${5:-}" = quiet ] || echo "restored $2"
}
_restore_text() { # _restore_text <src> <dst> <mode> <owner> <the backup's .base copy of dst>
	local src=$1 dst=$2 mode=$3 owner=$4 bsrc=$5 base=$PREFIX/.base$2
	if [ ! -e "$dst" ]; then
		_restore_place "$src" "$dst" "$mode" "$owner"
		[ "$DRY" = 1 ] || { install -d -m 0755 "$(dirname "$base")"; install -m 0644 "$([ -f "$bsrc" ] && echo "$bsrc" || echo "$src")" "$base"; }
	elif cmp -s "$src" "$dst"; then
		[ "$DRY" = 1 ] || [ -e "$base" ] || { install -d -m 0755 "$(dirname "$base")"; install -m 0644 "$([ -f "$bsrc" ] && echo "$bsrc" || echo "$src")" "$base"; }
		echo "same: $dst"
	elif [ -e "$base" ] && cmp -s "$dst" "$base"; then
		_restore_place "$src" "$dst" "$mode" "$owner"
		[ "$DRY" = 1 ] || install -m 0644 "$([ -f "$bsrc" ] && echo "$bsrc" || echo "$src")" "$base"
	else
		[ "$DRY" = 1 ] || _restore_place "$src" "$dst.new" "$mode" "$owner" quiet
		echo "kept your edited $dst; the backup's version is $dst.new" >&2
	fi
}
