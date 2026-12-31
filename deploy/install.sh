#!/usr/bin/env bash
# Builds and installs the EasyCore ePDG stack on this host: the ePDG from this repository and its 3GPP AAA
# (vectorcore-aaa, vendored in deploy/aaa), as Docker images built here, with their configs rendered from the
# site file.
#
#   sudo deploy/install.sh [--site FILE] [--ha] [--rebuild] [--dry-run | --print]
#   sudo deploy/install.sh [--site FILE] [--ha] --restore BACKUP [--passphrase-file F | --identity F] [--force]
#
#   --site FILE  the host's settings (default /etc/epdg/site.env; start from deploy/site.env.example)
#   --ha         this host is a node of an ePDG HA pair: install everything, start and enable nothing
#                (easycore-ha starts the stack on the active node; see deploy/README.md)
#   --rebuild    build the images even when their tags exist
#   --dry-run    render the files into a temporary directory and show how they differ from the installed
#                ones; build, write and start nothing
#   --print      as --dry-run, but print the rendered files (no root needed)
#   --restore F  put back the files of a backup made by deploy/backup.sh (decrypt it, check every checksum,
#                keep what you edited by hand), then install as above; see deploy/README.md "Backup and restore"
#   --passphrase-file F | --identity F   how to decrypt the backup (a passphrase file, or an age identity file)
#   --node a|b   with --restore: the node letter this host must be (default: its own, if it has one)
#   --release-owner  as root: take this host back from EasyManager, which owns it once its management API is claimed
#   --no-api     do not install the management API (deploy/api.sh); it is skipped when run by EasyManager
#   --owner-preseed F  claim at birth: F is the owner preseed EasyManager made for this node (the verifier of a secret it keeps;
#                the node never holds the secret). It is installed for the management API, which takes it on its first start,
#                so EasyManager can claim the node with no code read out and no shell; F is shredded (see "Management API")
#   --force      with --restore: accept a backup of the other node letter
#
# PREFIX (default /opt/epdg) and EPDG_PROJECT (default epdg) can be set in the environment.
# A file you edited by hand is kept: the new version is written next to it as <file>.new.
# shellcheck source-path=SCRIPTDIR disable=SC2034,SC2153
set -euo pipefail

ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
PREFIX=${PREFIX:-/opt/epdg}
PROJECT=${EPDG_PROJECT:-epdg}
SITE=/etc/epdg/site.env
NOAPI=0 HA=0 REBUILD=0 DRY=0 PRINT=0 RESTORE='' RPASS='' RIDENT='' FORCE=0 NODE_WANT='' PRESEED=''
while [ $# -gt 0 ]; do
	case $1 in
	--site) SITE=${2:?--site needs a file}; shift 2 ;;
	--ha) HA=1; shift ;;
	--rebuild) REBUILD=1; shift ;;
	--dry-run) DRY=1; shift ;;
	--print) DRY=1 PRINT=1; shift ;;
	--no-api) NOAPI=1; shift ;;
	--owner-preseed) PRESEED=${2:?--owner-preseed needs the preseed file}; shift 2 ;;
	--release-owner) RELEASE_OWNER=1; shift ;;
	--restore) RESTORE=${2:?--restore needs a backup file}; shift 2 ;;
	--passphrase-file) RPASS=${2:?--passphrase-file needs a file}; shift 2 ;;
	--identity) RIDENT=${2:?--identity needs a file}; shift 2 ;;
	--force) FORCE=1; shift ;;
	--node) NODE_WANT=${2:?--node needs a or b}; shift 2 ;;
	-h | --help) sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 0 ;;
	*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done
# shellcheck source=lib.sh
. "$D/lib.sh"
[ "$DRY" = 1 ] || owner_guard
[ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"

[ -z "$PRESEED" ] || owner_preseed_install "$PRESEED"

# --- a restore puts the backup's files back first (the site file included), then the install below runs
if [ -n "$RESTORE" ]; then
	# shellcheck source=restore.sh
	. "$D/restore.sh"
	restore_backup
fi
[ -f "$SITE" ] || die "no site file $SITE (copy deploy/site.env.example there and fill it in)"
read_site "$SITE"
for k in EPDG_IP AAA_IP PGW_GTPC_IP; do ipv4 "${!k}" || die "$k in $SITE is not an IPv4 address: '${!k}'"; done
[ "$EPDG_IP" != "$AAA_IP" ] || die "EPDG_IP and AAA_IP must be two addresses"
[[ $MCC =~ ^[0-9]{3}$ ]] || die "MCC must be 3 digits: '$MCC'"
[[ $MNC =~ ^[0-9]{2,3}$ ]] || die "MNC must be 2 or 3 digits: '$MNC'"
[[ $XDP_IF =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "XDP_IF is not an interface name: '$XDP_IF'"
case $XDP_MODE in native | generic) ;; *) die "XDP_MODE must be native or generic: '$XDP_MODE'" ;; esac
ip link show dev "$XDP_IF" >/dev/null 2>&1 || [ "$DRY" = 1 ] || die "XDP_IF $XDP_IF is not an interface of this host"
MNC3=$(printf '%03d' "$((10#$MNC))")
MNC_LENGTH=${#MNC}
FQDN=epdg.epc.mnc$MNC3.mcc$MCC.pub.3gppnetwork.org
node_vars

# --- the images: the ePDG at this checkout's commit, the AAA at its vendored pin
kit_revs
VERSION=$(sed -n 's/^VERSION?=//p' "$ROOT/Makefile")+easycore.$REV

# --- render everything into a staging directory first
ST=$(mktemp -d)
trap 'rm -rf -- "$ST"' EXIT
XDP_IF_KEY=${XDP_IF//./\/} # sysctl.d writes a dot in an interface name as a slash
render() { # render <template> <out>
	mkdir -p "$(dirname "$2")"
	sed -e "s|@EPDG_IP@|$EPDG_IP|g" -e "s|@AAA_IP@|$AAA_IP|g" -e "s|@PGW_GTPC_IP@|$PGW_GTPC_IP|g" \
		-e "s|@MCC@|$MCC|g" -e "s|@MNC@|$MNC|g" -e "s|@MNC3@|$MNC3|g" -e "s|@MNC_LENGTH@|$MNC_LENGTH|g" \
		-e "s|@XDP_IF@|$XDP_IF|g" -e "s|@XDP_MODE@|$XDP_MODE|g" \
		-e "s|@EPDG_NODES@|$EPDG_NODES|g" -e "s|@S2B_IP@|$S2B_IP|g" -e "s|@S2B_FROM_NODE@|$S2B_FROM_NODE|g" \
		-e "s|@SWM_LOCAL@|$SWM_LOCAL|g" -e "s|@LEGACY_LISTEN@|$LEGACY_LISTEN|g" -e "s|@GTP_HOLD@|$GTP_HOLD|g" -e "s|@SWM_PER_NODE@|$SWM_PER_NODE|g" -e "s|@AAA_APPS@|$AAA_APPS|g" -e "s|@STA_ANID@|$STA_ANID|g" -e "s|@STA_EAP_AKA_BOOL@|$STA_EAP_AKA_BOOL|g" \
		-e "s|@EPDG_IMAGE@|$EPDG_IMAGE|g" -e "s|@AAA_IMAGE@|$AAA_IMAGE|g" \
		-e "s|@PREFIX@|$PREFIX|g" -e "s|@PROJECT@|$PROJECT|g" "$1" >"$2"
	if grep -n '@[A-Z0-9_]*@' "$2" >&2; then die "unfilled value in $(basename "$1")"; fi
}
render "$D/compose.yml.in" "$ST/compose.yml"
render "$D/epdg.yaml.in" "$ST/epdg/epdg.yaml"
# SWU_BUCKETS (EasyCore, deploy/README.md "Dual-active (buckets)"): IKE listens on every SWu address, each with IP_FREEBIND, so an
# address that is not on this host yet is served the moment it arrives. Active-standby gets it too (only EPDG_IP is ever local).
if [ -n "$SWU_BUCKETS" ]; then
	sed -i "s|^  listen_addr: .*|&\n  listen_addrs: \"$SWU_BUCKETS\"|" "$ST/epdg/epdg.yaml"
fi
render "$D/aaa.config.in" "$ST/aaa/aaa.config"
# The owner's changes to the ePDG's and the AAA's own settings (EasyManager, ePDG, Configuration) are kept apart from
# the templates, in these two files, and merged into the rendered ones on every render.
merge_overrides epdg "$ST/epdg/epdg.yaml" "$(dirname "$SITE")/epdg.overrides.yaml"
merge_overrides aaa "$ST/aaa/aaa.config" "$(dirname "$SITE")/aaa.overrides.config"
render "$D/easycore-epdg.service.in" "$ST/easycore-epdg.service"
cp "$D/epdg-cleanup.sh" "$ST/epdg-cleanup.sh"
cat >"$ST/sysctl.conf" <<EOF
# The EasyCore ePDG (deploy/install.sh): forwarding on, and reverse-path filtering off, because the decrypted
# inner packets carry UE pool sources that are routed only inside the ePDG.
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.conf.$XDP_IF_KEY.rp_filter = 0
EOF
gen_default_env >"$ST/easycore-epdg.default"
# target -> staged file, mode
FILES=(
	"$PREFIX/compose.yml|compose.yml|0644"
	"$PREFIX/epdg/epdg.yaml|epdg/epdg.yaml|0644"
	"$PREFIX/aaa/aaa.config|aaa/aaa.config|0644"
	"$PREFIX/epdg-cleanup.sh|epdg-cleanup.sh|0755"
	"/etc/sysctl.d/90-easycore-epdg.conf|sysctl.conf|0644"
)
if [ "$HA" = 1 ]; then
	FILES+=("/etc/default/easycore-epdg|easycore-epdg.default|0644")
else
	FILES+=("/etc/systemd/system/easycore-epdg.service|easycore-epdg.service|0644")
fi

if [ "$DRY" = 1 ]; then
	if [ "$PRINT" = 1 ]; then print_files; exit 0; fi
	say "dry run: ePDG $EPDG_IMAGE, AAA $AAA_IMAGE, $FQDN"
	report_files
	exit 0
fi

# --- Docker
pkgs=()
command -v docker >/dev/null || pkgs+=(docker.io)
docker compose version >/dev/null 2>&1 || pkgs+=(docker-compose-v2)
docker buildx version >/dev/null 2>&1 || pkgs+=(docker-buildx) # the legacy builder is deprecated
if [ ${#pkgs[@]} -gt 0 ]; then
	command -v apt-get >/dev/null || die "install ${pkgs[*]} first"
	say "installing ${pkgs[*]}"
	# needrestart would offer to restart docker (and so the stack) and frr: never from here
	apt-get update -q && NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${pkgs[@]}"
fi

# --- Diagnostics tools: the management API's /diag (ping, traceroute, dig, capture) runs these
dpkgs=()
command -v ping >/dev/null || dpkgs+=(iputils-ping)
command -v traceroute >/dev/null || dpkgs+=(traceroute)
command -v mtr >/dev/null || dpkgs+=(mtr-tiny)
command -v dig >/dev/null || dpkgs+=(dnsutils)
command -v tcpdump >/dev/null || dpkgs+=(tcpdump)
if [ ${#dpkgs[@]} -gt 0 ] && command -v apt-get >/dev/null; then
	say "installing the diagnostics tools ${dpkgs[*]}"
	if ! { apt-get update -q && NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${dpkgs[@]}"; }; then
		say "the diagnostics tools could not be installed; /diag answers that a tool is missing"
	fi
fi
DJ=/etc/docker/daemon.json
if [ ! -e "$DJ" ]; then
	# Host networking needs none of Docker's NAT or filter rules, and they can set the FORWARD policy to DROP.
	install -d -m 0755 /etc/docker
	cat >"$DJ" <<'EOF'
{
  "iptables": false,
  "ip6tables": false,
  "log-driver": "json-file",
  "log-opts": {"max-size": "20m", "max-file": "3"}
}
EOF
	say "wrote $DJ (Docker without iptables rules), restarting Docker"
	systemctl restart docker
elif ! grep -q '"iptables": *false' "$DJ"; then
	echo "note: $DJ does not set \"iptables\": false; Docker's rules can set the FORWARD policy to DROP" >&2
fi

build() { # build <tag> <dockerfile> <context> [docker build options]
	local tag=$1 file=$2 ctx=$3
	shift 3
	if [ "$REBUILD" = 0 ] && [[ $tag != *-dirty ]] && docker image inspect "$tag" >/dev/null 2>&1; then
		echo "image $tag present"
		return
	fi
	local log=/var/log/easycore-epdg/build-${tag%%:*}.log
	install -d -m 0755 /var/log/easycore-epdg
	say "building $tag (a few minutes; log $log)"
	# host networking: Docker runs without iptables rules here, so a bridged build step has no way out
	if ! docker build --network host --progress plain -f "$file" -t "$tag" \
		--label org.opencontainers.image.source=https://github.com/Easy5GCore/EasyCore-ePDG "$@" "$ctx" >"$log" 2>&1; then
		tail -n 30 "$log" >&2
		die "building $tag failed (full log: $log)"
	fi
}
build "$AAA_IMAGE" "$D/aaa/Dockerfile" "$D/aaa" --label "org.opencontainers.image.revision=$AAA_PIN"
build "$EPDG_IMAGE" "$D/epdg/Dockerfile" "$ROOT" --build-arg "VERSION=$VERSION" --label "org.opencontainers.image.revision=$REV"

# --- the files; a target edited by hand is kept (its last installed version is under $PREFIX/.base)
# The kit's release, for the pair's file sync (EasyCore-HA sync.release_file): written before the files below, so this
# node, as the standby, never takes the other node's files while that node still runs another release.
install -d -m 0755 /var/lib/epdg/state
printf '%s\n' "$REV" >/var/lib/epdg/state/kit-release
put_all
"$D/gen-certs.sh" "$PREFIX/certs" "$FQDN"
install -d -m 0755 "$PREFIX/run/epdg-log" "$PREFIX/run/aaa-log" /var/lib/epdg/state
sysctl -q -p /etc/sysctl.d/90-easycore-epdg.conf
systemctl daemon-reload

# --- the management API (deploy/api.sh): the door EasyManager owns this host through. It is not touched when
# EasyManager itself runs this script (the API restarts itself at the end of an upgrade job, detached).
install_api() {
	[ "$NOAPI" = 0 ] && [ -z "${EASYCORE_MANAGED_BY:-}" ] || return 0
	if [ -z "$MGMT_IP" ]; then
		echo "note: MGMT_IP is not set in $SITE, so the management API is not installed; run deploy/api.sh install --listen IP when you want it" >&2
		return 0
	fi
	"$D/api.sh" --site "$SITE" install || echo "note: the management API did not install; run deploy/api.sh install" >&2
}

if [ "$HA" = 1 ]; then
	install_api
	settle_units # dual-active: epdg-main.service off, epdg-serve.service the bucket manager's alone
	if systemctl is-enabled -q easycore-epdg.service 2>/dev/null; then
		systemctl disable -q easycore-epdg.service
		echo "disabled easycore-epdg.service: on a pair node only easycore-ha starts the stack" >&2
		systemctl is-active -q easycore-epdg.service && echo "note: easycore-epdg.service still runs; stop it before easycore-ha takes over" >&2
	fi
	drv=$(docker info --format '{{.CgroupDriver}}' 2>/dev/null || true)
	[ "$drv" = systemd ] || echo "note: Docker's cgroup driver is '$drv'; the pair's kill needs systemd (\"exec-opts\": [\"native.cgroupdriver=systemd\"])" >&2
	say "ready as an ePDG pair node; nothing was started ($CHANGED files written, $KEPT kept)"
	if [ "${RESTORED:-0}" = 1 ]; then
		cat <<EOF
Restored: node.yaml, the pair key and the WireGuard key came back, so there is no keys or init step. Next:
  1. deploy/network.sh --ha       the host network (needs the site file's network keys)
  2. deploy/pair.sh controller    build easycore-ha at its pinned tag, install it and its units
  3. deploy/pair.sh render        ha0, /etc/epdg/ha/epdg.yaml, /etc/default/easycore-epdg, compose.ha.yml
  4. systemctl enable --now easycore-ha.service   (see deploy/README.md "Backup and restore")
EOF
	else
		cat <<EOF
Next, with deploy/pair.sh (see deploy/README.md "HA pair"):
  1. deploy/network.sh --ha       the host network (OSPF, the node loopback, no service /32s)
  2. deploy/pair.sh keys          the pair key (the same on both nodes) and this node's WireGuard key
  3. deploy/pair.sh controller    build easycore-ha at its pinned tag, install it and its units
  4. deploy/pair.sh render        ha0, /etc/epdg/ha/epdg.yaml, /etc/default/easycore-epdg, compose.ha.yml
  5. deploy/pair.sh init          the node identity; then enable easycore-ha.service on both nodes
EOF
	fi
	exit 0
fi

install_api
for ip in "$EPDG_IP" "$AAA_IP"; do
	ip -4 -o addr show | grep -q " $ip/" || echo "note: $ip is not on an interface of this host; the ePDG and the AAA bind it" >&2
done
systemctl enable -q easycore-epdg.service
if systemctl is-active -q easycore-epdg.service; then
	if [ "$CHANGED" -gt 0 ]; then
		say "restarting the ePDG stack"
		systemctl restart easycore-epdg.service
	fi
else
	say "starting the ePDG stack"
	systemctl start easycore-epdg.service
fi
for _ in $(seq 1 30); do
	if curl -fsS -m 2 "http://127.0.0.1:8080/api/v1/status" >/dev/null 2>&1; then
		say "the ePDG's admin API answers on 127.0.0.1:8080 ($EPDG_IMAGE, AAA $AAA_IMAGE)"
		exit 0
	fi
	sleep 2
done
echo "the ePDG does not answer on 127.0.0.1:8080 yet: docker compose -p $PROJECT -f $PREFIX/compose.yml logs" >&2
exit 1
