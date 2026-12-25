#!/usr/bin/env bash
# Builds and installs the EasyCore ePDG stack on this host: the ePDG from this repository and its 3GPP AAA
# (vectorcore-aaa, vendored in deploy/aaa), as Docker images built here, with their configs rendered from the
# site file.
#
#   sudo deploy/install.sh [--site FILE] [--ha] [--rebuild] [--dry-run]
#
#   --site FILE  the host's settings (default /etc/epdg/site.env; start from deploy/site.env.example)
#   --ha         this host is a node of an ePDG HA pair: install everything, start and enable nothing
#                (easycore-ha starts the stack on the active node; see deploy/README.md)
#   --rebuild    build the images even when their tags exist
#   --dry-run    render the files into a temporary directory and show how they differ from the installed
#                ones; build, write and start nothing
#
# PREFIX (default /opt/epdg) and EPDG_PROJECT (default epdg) can be set in the environment.
# A file you edited by hand is kept: the new version is written next to it as <file>.new.
set -euo pipefail

ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
PREFIX=${PREFIX:-/opt/epdg}
PROJECT=${EPDG_PROJECT:-epdg}
SITE=/etc/epdg/site.env
HA=0 REBUILD=0 DRY=0
while [ $# -gt 0 ]; do
	case $1 in
	--site) SITE=${2:?--site needs a file}; shift 2 ;;
	--ha) HA=1; shift ;;
	--rebuild) REBUILD=1; shift ;;
	--dry-run) DRY=1; shift ;;
	-h | --help) sed -n '2,17p' "$0"; exit 0 ;;
	*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done
die() { echo "install.sh: $*" >&2; exit 1; }
say() { echo "== $*"; }
[ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"
[ -f "$SITE" ] || die "no site file $SITE (copy deploy/site.env.example there and fill it in)"

# --- the site file: KEY=VALUE lines, only the known keys (it is read, never executed)
EPDG_IP='' AAA_IP='' PGW_GTPC_IP='' MCC='' MNC='' XDP_IF='' XDP_MODE=native
while IFS='=' read -r k v || [ -n "$k" ]; do
	k=$(printf '%s' "$k" | tr -d '[:space:]')
	case $k in '' | \#*) continue ;; esac
	v=${v%%#*}
	v=$(printf '%s' "$v" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/')
	case $k in
	EPDG_IP | AAA_IP | PGW_GTPC_IP | MCC | MNC | XDP_IF | XDP_MODE) printf -v "$k" '%s' "$v" ;;
	*) die "unknown setting $k in $SITE" ;;
	esac
done <"$SITE"
ipv4() {
	[[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
	local o
	for o in "${BASH_REMATCH[@]:1}"; do [ "$((10#$o))" -le 255 ] || return 1; done
}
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

# --- the images: the ePDG at this checkout's commit, the AAA at its vendored pin
git_() { git -c safe.directory="$ROOT" -C "$ROOT" "$@"; }
REV=$(git_ rev-parse --short=12 HEAD 2>/dev/null) || die "run from a git checkout of EasyCore-ePDG"
[ -z "$(git_ status --porcelain --untracked-files=no)" ] || REV=$REV-dirty
VERSION=$(sed -n 's/^VERSION?=//p' "$ROOT/Makefile")+easycore.$REV
AAA_PIN=$(sed -n 's/^pin=//p' "$D/aaa/upstream/UPSTREAM")
[[ $AAA_PIN =~ ^[0-9a-f]{40}$ ]] || die "deploy/aaa/upstream/UPSTREAM names no pin"
EPDG_IMAGE=easycore-epdg:$REV
AAA_IMAGE=easycore-epdg-aaa:${AAA_PIN:0:12}

# --- render everything into a staging directory first
ST=$(mktemp -d)
trap 'rm -rf -- "$ST"' EXIT
XDP_IF_KEY=${XDP_IF//./\/} # sysctl.d writes a dot in an interface name as a slash
render() { # render <template> <out>
	mkdir -p "$(dirname "$2")"
	sed -e "s|@EPDG_IP@|$EPDG_IP|g" -e "s|@AAA_IP@|$AAA_IP|g" -e "s|@PGW_GTPC_IP@|$PGW_GTPC_IP|g" \
		-e "s|@MCC@|$MCC|g" -e "s|@MNC@|$MNC|g" -e "s|@MNC3@|$MNC3|g" -e "s|@MNC_LENGTH@|$MNC_LENGTH|g" \
		-e "s|@XDP_IF@|$XDP_IF|g" -e "s|@XDP_MODE@|$XDP_MODE|g" \
		-e "s|@EPDG_IMAGE@|$EPDG_IMAGE|g" -e "s|@AAA_IMAGE@|$AAA_IMAGE|g" \
		-e "s|@PREFIX@|$PREFIX|g" -e "s|@PROJECT@|$PROJECT|g" "$1" >"$2"
	if grep -n '@[A-Z0-9_]*@' "$2" >&2; then die "unfilled value in $(basename "$1")"; fi
}
render "$D/compose.yml.in" "$ST/compose.yml"
render "$D/epdg.yaml.in" "$ST/epdg/epdg.yaml"
render "$D/aaa.config.in" "$ST/aaa/aaa.config"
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
cat >"$ST/easycore-epdg.default" <<EOF
# /etc/default/easycore-epdg: read by EasyCore-HA's epdg-aaa.service and epdg-main.service, and copied to
# the standby by the file sync (list it under sync.paths). Written by deploy/install.sh --ha.
EPDG_PROJECT=$PROJECT
EPDG_COMPOSE=$PREFIX/compose.yml
EPDG_COMPOSE_HA=$PREFIX/compose.ha.yml
EOF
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
	say "dry run: ePDG $EPDG_IMAGE, AAA $AAA_IMAGE, $FQDN"
	for f in "${FILES[@]}"; do
		IFS='|' read -r dst src _ <<<"$f"
		if [ ! -e "$dst" ]; then echo "new: $dst"
		elif cmp -s "$ST/$src" "$dst"; then echo "same: $dst"
		else echo "differs: $dst"; diff -u "$dst" "$ST/$src" | sed 's/^/  /' || true; fi
	done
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
CHANGED=0 KEPT=0
put() { # put <target> <staged file> <mode>
	local dst=$1 new=$ST/$2 mode=$3 base=$PREFIX/.base$1
	install -d -m 0755 "$(dirname "$dst")" "$(dirname "$base")"
	if [ -e "$dst" ] && cmp -s "$new" "$dst"; then
		install -m 0644 "$new" "$base"
		rm -f "$dst.new"
		return
	fi
	if [ -e "$dst" ] && ! { [ -e "$base" ] && cmp -s "$dst" "$base"; }; then
		install -m "$mode" "$new" "$dst.new"
		echo "kept your edited $dst; the new version is $dst.new" >&2
		KEPT=$((KEPT + 1))
		return
	fi
	install -m "$mode" "$new" "$dst"
	install -m 0644 "$new" "$base"
	rm -f "$dst.new"
	CHANGED=$((CHANGED + 1))
	echo "wrote $dst"
}
for f in "${FILES[@]}"; do
	IFS='|' read -r dst src mode <<<"$f"
	put "$dst" "$src" "$mode"
done
"$D/gen-certs.sh" "$PREFIX/certs" "$FQDN"
install -d -m 0755 "$PREFIX/run/epdg-log" "$PREFIX/run/aaa-log" /var/lib/epdg/state
sysctl -q -p /etc/sysctl.d/90-easycore-epdg.conf
systemctl daemon-reload

if [ "$HA" = 1 ]; then
	if systemctl is-enabled -q easycore-epdg.service 2>/dev/null; then
		systemctl disable -q easycore-epdg.service
		echo "disabled easycore-epdg.service: on a pair node only easycore-ha starts the stack" >&2
		systemctl is-active -q easycore-epdg.service && echo "note: easycore-epdg.service still runs; stop it before easycore-ha takes over" >&2
	fi
	drv=$(docker info --format '{{.CgroupDriver}}' 2>/dev/null || true)
	[ "$drv" = systemd ] || echo "note: Docker's cgroup driver is '$drv'; the pair's kill needs systemd (\"exec-opts\": [\"native.cgroupdriver=systemd\"])" >&2
	say "ready as an ePDG pair node; nothing was started ($CHANGED files written, $KEPT kept)"
	cat <<EOF
Next, as EasyCore-HA's packaging/epdg/README.md describes:
  1. install easycore-ha and its units, and put packaging/epdg/compose.ha.yml in $PREFIX
  2. write /etc/epdg/ha/epdg.yaml, the same on both nodes, with
       sync.paths: [/etc/default/easycore-epdg, $PREFIX/compose.yml, $PREFIX/compose.ha.yml]
       sync.trees: [$PREFIX/epdg, $PREFIX/aaa, $PREFIX/certs]
  3. easycore-ha init on each node, then enable easycore-ha.service on both
EOF
	exit 0
fi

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
	if curl -fsS -m 2 "http://$EPDG_IP:8080/api/v1/status" >/dev/null 2>&1; then
		say "the ePDG answers on $EPDG_IP:8080 ($EPDG_IMAGE, AAA $AAA_IMAGE)"
		exit 0
	fi
	sleep 2
done
echo "the ePDG does not answer on $EPDG_IP:8080 yet: docker compose -p $PROJECT -f $PREFIX/compose.yml logs" >&2
exit 1
