#!/usr/bin/env bash
# The management API of this ePDG host (easycore-epdg-api): the one door EasyManager uses to own the ePDG.
# It is built from this checkout (mgmt/), installed as a systemd service and answers on HTTPS (default port 8443)
# on the management address only, with a self-signed certificate made here. It does nothing for anyone but the
# node's owner: claim it with an owner code (see deploy/README.md "Management API").
#
#   sudo deploy/api.sh install [--listen IP[:PORT]] [--rebuild] [--binary FILE] [--new-cert] [--new-key] [--dry-run]
#   sudo deploy/api.sh status
#
#   --listen A  the address (and port) it listens on; default: MGMT_IP of the site file, port 8443
#   --rebuild   build the binary even when it is up to date
#   --binary F  install this binary instead of building one (a release bundle carries it: no Docker, no internet)
#   --new-cert  sign the certificate again with the SAME key (a new serial and dates: the owner's pin on the key holds)
#   --new-key   make a new key as well (the key changes: an owner must pin it again; the API's POST /api/v1/tls/stage
#               and /tls/activate do this without a root shell and without losing the owner)
#   --dry-run   show what would be done
#
# Owner code (run on the node, as root):  easycore-epdg-api owner-code
# Who owns it:                            easycore-epdg-api owner-show
# Take it back:                           easycore-epdg-api owner-release
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
SITE=/etc/epdg/site.env
DRY=0 REBUILD=0 NEWCERT=0 NEWKEY=0 CMD='' LISTEN='' BINARY=''
while [ $# -gt 0 ]; do
	case $1 in
	--site) SITE=${2:?--site needs a file}; shift 2 ;;
	--listen) LISTEN=${2:?--listen needs an address}; shift 2 ;;
	--rebuild) REBUILD=1; shift ;;
	--binary) BINARY=${2:?--binary needs a file}; shift 2 ;;
	--new-cert) NEWCERT=1; shift ;;
	--new-key) NEWCERT=1 NEWKEY=1; shift ;;
	--dry-run) DRY=1; shift ;;
	-h | --help) sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 0 ;;
	install | status) [ -z "$CMD" ] || { echo "one command only" >&2; exit 2; }; CMD=$1; shift ;;
	*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done
[ -n "$CMD" ] || { sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 2; }
# shellcheck source=lib.sh
. "$D/lib.sh"

BIN=/usr/local/bin/easycore-epdg-api
ETC=/etc/easycore-epdg
STATE=/var/lib/easycore-epdg-kit
UNIT=easycore-epdg-api.service
GUARD=easycore-epdg-hostjob-guard.service

cmd_status() {
	printf '  %-28s %s\n' "$GUARD" "$(systemctl is-enabled "$GUARD" 2>/dev/null || true)"
	printf '  %-28s %s/%s\n' "$UNIT" "$(systemctl is-enabled "$UNIT" 2>/dev/null || true)" "$(systemctl is-active "$UNIT" 2>/dev/null || true)"
	if [ -x "$BIN" ]; then
		echo "  binary: $BIN ($("$BIN" version))"
		echo "  certificate fingerprint: $("$BIN" fingerprint 2>/dev/null || echo none)"
		echo "  owner: $("$BIN" owner-show 2>/dev/null || true)"
	else
		echo "  binary: missing ($BIN)"
	fi
	[ -f $ETC/api.env ] && sed 's/^/  api.env: /' $ETC/api.env
}

cmd_install() {
	[ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"
	if [ -z "$LISTEN" ]; then
		[ -f "$SITE" ] || die "no site file $SITE and no --listen"
		read_site "$SITE"
		[ -n "$MGMT_IP" ] || die "MGMT_IP is not set in $SITE: give --listen IP[:PORT] (the management address)"
		LISTEN=$MGMT_IP
	fi
	case $LISTEN in *:*) ;; *) LISTEN=$LISTEN:8443 ;; esac
	local ip=${LISTEN%:*} goimg
	ipv4 "$ip" || die "the listen address is not an IPv4 address: $ip"
	[ "$ip" != 0.0.0.0 ] || die "listen on the management address, not 0.0.0.0"
	goimg=$(sed -n 's/^GO_IMAGE=//p' "$D/pair.pin")
	local rev
	rev=$(git_ rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
	if [ "$DRY" = 1 ]; then
		say "dry run: would build easycore-epdg-api $rev from $ROOT/mgmt in $goimg, install $BIN, $ETC/api.env (listen $LISTEN, kit $ROOT),"
		echo "the certificate in $ETC/tls (if missing) and $UNIT; enable and start it."
		return 0
	fi
	apt_need openssl:openssl
	# the OS settings the API offers: nftables (firewall), chrony (time), rsyslog (log shipping), growpart (disk growth)
	apt_need nft:nftables chronyd:chrony rsyslogd:rsyslog growpart:cloud-guest-utils
	[ -n "$BINARY" ] || apt_need docker:docker.io
	# node-exporter: host metrics on the loopback address only; the API serves them as GET /api/v1/metrics/node (owner token), so no port is opened
	apt_need prometheus-node-exporter:prometheus-node-exporter
	if ! grep -qs -- '--web.listen-address=127.0.0.1:9100' /etc/default/prometheus-node-exporter; then
		printf '# Written by deploy/api.sh: loopback only; EasyManager reads it through the management API.\nARGS="--web.listen-address=127.0.0.1:9100"\n' >/etc/default/prometheus-node-exporter
		systemctl restart prometheus-node-exporter 2>/dev/null || true
	fi
	systemctl enable --now prometheus-node-exporter >/dev/null 2>&1 || true
	install -d -m 0755 "$STATE"
	local out=$STATE/api-$rev
	if [ -n "$BINARY" ]; then
		[ -f "$BINARY" ] || die "--binary: no such file $BINARY"
		rm -rf "$out.tmp"
		mkdir -p "$out.tmp"
		install -m 0755 "$BINARY" "$out.tmp/easycore-epdg-api"
		rm -rf "$out"
		mv "$out.tmp" "$out"
		say "using the release bundle's easycore-epdg-api $rev"
	elif [ "$REBUILD" = 1 ] || [ ! -x "$out/easycore-epdg-api" ]; then
		rm -rf "$out.tmp"
		mkdir -p "$out.tmp"
		say "building easycore-epdg-api $rev (a minute; host networking, as the other builds here)"
		docker run --rm --network host -v "$ROOT/mgmt:/src:ro" -v "$out.tmp:/out" -e "REV=$rev" "$goimg" sh -ec '
			cp -r /src /build && cd /build
			CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X github.com/Easy5GCore/EasyCore-ePDG/mgmt/internal/mgmt.Version=$REV" -o /out/easycore-epdg-api ./cmd/easycore-epdg-api
		' || die "building easycore-epdg-api failed"
		rm -rf "$out"
		mv "$out.tmp" "$out"
	fi
	if ! cmp -s "$out/easycore-epdg-api" "$BIN"; then
		install -m 0755 "$out/easycore-epdg-api" "$BIN"
		echo "wrote $BIN ($rev)"
		NEWBIN=1
	fi
	install -d -m 0700 "$ETC" "$ETC/tls"
	if [ "$NEWCERT" = 1 ] || [ ! -s "$ETC/tls/api.crt" ] || [ ! -s "$ETC/tls/api.key" ]; then
		umask 077
		san="subjectAltName=IP:$ip,DNS:$(hostname -f 2>/dev/null || hostname)"
		if [ "$NEWKEY" != 1 ] && [ -s "$ETC/tls/api.key" ] && openssl pkey -in "$ETC/tls/api.key" -noout 2>/dev/null; then
			# The key stays: a renewed certificate is signed with it, so a pin on the key (SPKI) holds.
			openssl req -x509 -new -key "$ETC/tls/api.key" -days 3650 -subj "/CN=easycore-epdg-api" -addext "$san" -out "$ETC/tls/api.crt.new" 2>/dev/null
			mv -f "$ETC/tls/api.crt.new" "$ETC/tls/api.crt"
			echo "signed the certificate $ETC/tls/api.crt again with the same key"
		else
			openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=easycore-epdg-api" \
				-addext "$san" -keyout "$ETC/tls/api.key" -out "$ETC/tls/api.crt" 2>/dev/null
			chmod 600 "$ETC/tls/api.key"
			echo "made the certificate $ETC/tls/api.crt with a new key"
		fi
		NEWBIN=1
	fi
	ST=$(mktemp -d)
	trap 'rm -rf -- "$ST"' EXIT
	printf '# Written by deploy/api.sh. EPDG_KIT is the checkout whose deploy/*.sh the API runs.\nEPDG_API_LISTEN=%s\nEPDG_KIT=%s\n' "$LISTEN" "$ROOT" >"$ST/api.env"
	sed -e "s|@PREFIX@|$PREFIX|g" "$D/easycore-epdg-api.service.in" >"$ST/$UNIT"
	sed -e "s|@BIN@|$BIN|g" "$D/easycore-epdg-hostjob-guard.service.in" >"$ST/$GUARD"
	FILES=("$ETC/api.env|api.env|0600" "/etc/systemd/system/$UNIT|$UNIT|0644" "/etc/systemd/system/$GUARD|$GUARD|0644")
	put_all
	systemctl daemon-reload
	systemctl enable -q "$UNIT" "$GUARD"
	if [ "${NEWBIN:-0}" = 1 ] || [ "$CHANGED" -gt 0 ] || ! systemctl is-active -q "$UNIT"; then
		systemctl restart "$UNIT"
	fi
	say "the management API listens on https://$LISTEN"
	echo "certificate fingerprint (SHA-256): $("$BIN" fingerprint)"
	OWNER=$("$BIN" owner-show)
	echo "owner: $OWNER"
	# The claim hint is for a node nobody owns yet; an owned node already has its manager.
	if [ "$OWNER" = "not owned" ]; then
		echo "Claim it from EasyManager: run 'easycore-epdg-api owner-code' here as root and paste the code (one use, 1 hour)."
	fi
}

case $CMD in
install) cmd_install ;;
status) cmd_status ;;
esac
