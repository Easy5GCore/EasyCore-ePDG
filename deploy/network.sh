#!/usr/bin/env bash
# The ePDG host's L3 network, rendered from the site file: the transit NIC, the service /32s on a dummy
# interface, policy routing, and FRR with OSPF. Idempotent: a file is rewritten only when it differs.
#
#   sudo deploy/network.sh [--site FILE] [--ha] [--dry-run] [--print] [--out DIR]
#
#   --site FILE  the host's settings (default /etc/epdg/site.env; start from deploy/site.env.example)
#   --ha         a node of an ePDG HA pair: svc0 holds no service /32 (easycore-ha adds EPDG_IP, AAA_IP and
#                the routes on the active node), and NODE_LOOPBACK is required
#   --adopt      take over files this kit never wrote (a host set up by hand): each is replaced and kept as
#                <file>.pre-kit. Files the kit wrote and you edited since are still kept
#   --release-owner  as root: take this host back from EasyManager (see deploy/README.md "Management API")
#   --dry-run    show how the rendered files differ from the installed ones; change nothing
#   --print      print the rendered files (implies --dry-run, no root needed)
#   --out DIR    write the rendered files under DIR at their target paths (implies --dry-run)
#
# What it writes (the management NIC stays with your own netplan):
#   /etc/systemd/networkd.conf.d/10-keep-foreign.conf   networkd never flushes FRR's, Docker's or the ePDG's
#                                                       routes and rules
#   /etc/systemd/network/10-svc0.{netdev,network}       dummy svc0 with the service /32s (none with --ha)
#   /etc/systemd/network/10-swu<i>.{netdev,network}     dual-active only (EPDG_MODE): one dummy link per SWu address bucket,
#                                                       no address (easycore-ha adds the /32 of the buckets this node holds)
#   /etc/systemd/network/10-dummy-node.{netdev,network} NODE_LOOPBACK, the node's own /32 (when set)
#   /etc/systemd/network/20-<TRANSIT_IF>.network        the transit address; table 200 = default via TRANSIT_GW;
#                                                       rules: OSPF_IMPORT_NETS and the transit network to the
#                                                       main table (90, 91), each service /32 and the loopback
#                                                       from table 200 (100); the WIFI_ROUTES (not with --ha)
#   /etc/systemd/network/20-<TRANSIT_IF>.network.d/40-mtu.conf   when TRANSIT_MTU is set
#   /etc/frr/daemons (ospfd=yes), /etc/frr/frr.conf     OSPF on the transit NIC, svc0, swu<i> and dummy-node passive
#
# FRR is restarted, never reloaded, and only when frr.conf, the transit configuration or networkd's own settings changed: a networkd
# reconfigure of the transit NIC makes the kernel drop zebra's nexthop groups, and only a restart brings the
# OSPF routes back. Expect the OSPF adjacency to drop for a few seconds. A file you edited by hand is kept and
# the new version is written next to it as <file>.new (the .base mechanism of install.sh).
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
SITE=/etc/epdg/site.env
HA=0 DRY=0 PRINT=0 OUT='' ADOPT=0
while [ $# -gt 0 ]; do
	case $1 in
	--site) SITE=${2:?--site needs a file}; shift 2 ;;
	--ha) HA=1; shift ;;
	--adopt) ADOPT=1; shift ;;
	--dry-run) DRY=1; shift ;;
	--release-owner) RELEASE_OWNER=1; shift ;;
	--print) DRY=1 PRINT=1; shift ;;
	--out) OUT=${2:?--out needs a directory}; DRY=1; shift 2 ;;
	-h | --help) sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 0 ;;
	*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done
# shellcheck source=lib.sh
. "$D/lib.sh"
[ "$DRY" = 1 ] || owner_guard
[ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"
[ -f "$SITE" ] || die "no site file $SITE (copy deploy/site.env.example there and fill it in)"
read_site "$SITE"

# --- checks
need_set EPDG_IP AAA_IP TRANSIT_IF TRANSIT_IP TRANSIT_GW OSPF_IMPORT_NETS
need_ipv4 EPDG_IP AAA_IP TRANSIT_IP TRANSIT_GW
[[ $TRANSIT_IF =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "TRANSIT_IF is not an interface name: '$TRANSIT_IF'"
[[ $TRANSIT_PREFIX =~ ^[0-9]{1,2}$ ]] && [ "$TRANSIT_PREFIX" -ge 8 ] && [ "$TRANSIT_PREFIX" -le 30 ] || die "TRANSIT_PREFIX must be 8 to 30: '$TRANSIT_PREFIX'"
[ -z "$TRANSIT_MTU" ] || { [[ $TRANSIT_MTU =~ ^[0-9]{3,5}$ ]] && [ "$TRANSIT_MTU" -ge 576 ] && [ "$TRANSIT_MTU" -le 9216 ]; } || die "TRANSIT_MTU must be 576 to 9216: '$TRANSIT_MTU'"
[[ $OSPF_AREA =~ ^[0-9]+(\.[0-9]+){0,3}$ ]] || die "OSPF_AREA must be a number or a dotted area id: '$OSPF_AREA'"
for k in OSPF_IMPORT_NETS OSPF_DENY_NETS WIFI_ROUTES; do
	for n in ${!k}; do cidr4 "$n" || die "$k in $SITE: '$n' is not a network in CIDR form"; done
done
# OSPF on the transit link: an MD5 key (the same on every router of the link) and the timers; all optional.
[ -z "$OSPF_AUTH_KEY" ] || [[ $OSPF_AUTH_KEY =~ ^[A-Za-z0-9._+/=@%^~:,-]{1,16}$ ]] || die "OSPF_AUTH_KEY must be 1 to 16 characters (letters, digits and . _ + / = @ % ^ ~ : , -)"
for k in OSPF_HELLO OSPF_DEAD OSPF_COST; do
	[ -z "${!k}" ] || [[ ${!k} =~ ^[0-9]{1,5}$ ]] || die "$k must be a number: '${!k}'"
done
[ -z "$OSPF_HELLO" ] || { [ "$OSPF_HELLO" -ge 1 ] && [ "$OSPF_HELLO" -le 65535 ]; } || die "OSPF_HELLO must be 1 to 65535 seconds: '$OSPF_HELLO'"
[ -z "$OSPF_DEAD" ] || { [ "$OSPF_DEAD" -ge 1 ] && [ "$OSPF_DEAD" -le 65535 ]; } || die "OSPF_DEAD must be 1 to 65535 seconds: '$OSPF_DEAD'"
[ -z "$OSPF_COST" ] || { [ "$OSPF_COST" -ge 1 ] && [ "$OSPF_COST" -le 65535 ]; } || die "OSPF_COST must be 1 to 65535: '$OSPF_COST'"
if [ -n "$OSPF_HELLO$OSPF_DEAD" ]; then
	[ "${OSPF_DEAD:-40}" -gt "${OSPF_HELLO:-10}" ] || die "OSPF_DEAD (${OSPF_DEAD:-40}) must be longer than OSPF_HELLO (${OSPF_HELLO:-10}); the defaults are 40 and 10"
fi
case "$OSPF_BFD" in "" | yes | no) ;; *) die "OSPF_BFD must be yes or no: '$OSPF_BFD'" ;; esac
for k in OSPF_BFD_INTERVAL OSPF_BFD_MULTIPLIER; do
	[ -z "${!k}" ] || [[ ${!k} =~ ^[0-9]{1,5}$ ]] || die "$k must be a number: '${!k}'"
done
[ -z "$OSPF_BFD_INTERVAL" ] || { [ "$OSPF_BFD_INTERVAL" -ge 10 ] && [ "$OSPF_BFD_INTERVAL" -le 60000 ]; } || die "OSPF_BFD_INTERVAL must be 10 to 60000 ms: '$OSPF_BFD_INTERVAL'"
[ -z "$OSPF_BFD_MULTIPLIER" ] || { [ "$OSPF_BFD_MULTIPLIER" -ge 2 ] && [ "$OSPF_BFD_MULTIPLIER" -le 255 ]; } || die "OSPF_BFD_MULTIPLIER must be 2 to 255: '$OSPF_BFD_MULTIPLIER'"
for n in $SERVICE_IPS_EXTRA; do ipv4 "$n" || die "SERVICE_IPS_EXTRA in $SITE: '$n' is not an IPv4 address"; done
if [ -n "$NODE_LOOPBACK" ]; then need_ipv4 NODE_LOOPBACK; fi
if [ "$HA" = 1 ]; then need_set NODE_LOOPBACK; fi
mode_vars # EPDG_MODE, SWU_BUCKETS and SWU_PREFERRED: BUCKETS
if [ "$EPDG_MODE" = dual-active ] && [ "$HA" != 1 ]; then die "EPDG_MODE=dual-active is for a pair node: run with --ha"; fi
NODE_NAME=${NODE_NAME:-$(hostname -s)}
[[ $NODE_NAME =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die "NODE_NAME is not a host name: '$NODE_NAME'"
TRANSIT_NET=$(netof "$TRANSIT_IP" "$TRANSIT_PREFIX")
SVC="$EPDG_IP $AAA_IP $SERVICE_IPS_EXTRA"
# dual-active: the buckets are never configured here (easycore-ha adds the /32 of each bucket this node holds on its
# swu<i> link), and EPDG_IP is bucket 0, not a floating address; only the source rule below covers them
SWU_IFS=()
RULE_SRC=$SVC # the addresses whose traffic leaves on transit (table 200): the service /32s, and in dual-active the buckets
if [ "$EPDG_MODE" = dual-active ]; then
	for ((i = 0; i < ${#BUCKETS[@]}; i++)); do
		SWU_IFS+=("swu$i")
		case " $SVC " in *" ${BUCKETS[$i]} "*) ;; *) RULE_SRC="$RULE_SRC ${BUCKETS[$i]}" ;; esac # bucket 0 is EPDG_IP: one rule
	done
fi
# the source of the routes OSPF installs: the node loopback on a pair node (it holds no service /32 until it
# is active), else the ePDG's own address: it installs its ESP SAs with the source of its route to the phone
SRC=${NODE_LOOPBACK:-$EPDG_IP}
T=$TRANSIT_IF
BFD_PROFILE=easycore-epdg # the BFD timers of the transit link (OSPF_BFD=yes)

# --- the files
ST=$(mktemp -d)
trap 'rm -rf -- "$ST"' EXIT
cat >"$ST/keep-foreign.conf" <<'X'
# FRR (OSPF), Docker and the ePDG install routes and rules of their own: never flush them.
[Network]
ManageForeignRoutes=no
ManageForeignRoutingPolicyRules=no
X
printf '[NetDev]\nName=svc0\nKind=dummy\n' >"$ST/svc0.netdev"
{
	echo "# The service /32s, announced into OSPF area $OSPF_AREA (EasyCore ePDG, $NODE_NAME)"
	printf '[Match]\nName=svc0\n\n[Network]\nConfigureWithoutCarrier=yes\n'
	if [ "$HA" = 1 ]; then
		echo "# HA node: the service /32s come from easycore-ha (/run/systemd/network/10-svc0.network.d) on the active node only"
	else
		for a in $SVC; do echo "Address=$a/32"; done
	fi
} >"$ST/svc0.network"
for ((i = 0; i < ${#SWU_IFS[@]}; i++)); do
	printf '[NetDev]\nName=swu%s\nKind=dummy\n' "$i" >"$ST/swu$i.netdev"
	{
		echo "# SWu address bucket $i (${BUCKETS[$i]}), announced into OSPF area $OSPF_AREA by the node that holds it"
		echo "# Dual-active: the /32 comes from easycore-ha (/run/systemd/network/10-swu$i.network.d) on the holder only"
		printf '[Match]\nName=swu%s\n\n[Network]\nConfigureWithoutCarrier=yes\n' "$i"
	} >"$ST/swu$i.network"
done
if [ -n "$NODE_LOOPBACK" ]; then
	printf '[NetDev]\nName=dummy-node\nKind=dummy\n' >"$ST/dummy-node.netdev"
	{
		echo "# This node's own /32 (a passive OSPF stub; the source of its OSPF-learned routes)"
		printf '[Match]\nName=dummy-node\n\n[Network]\nConfigureWithoutCarrier=yes\nAddress=%s/32\n' "$NODE_LOOPBACK"
	} >"$ST/dummy-node.network"
fi
{
	echo "# Transit: the OSPF link ($T)"
	printf '[Match]\nName=%s\n\n[Network]\nAddress=%s/%s\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n' "$T" "$TRANSIT_IP" "$TRANSIT_PREFIX"
	echo
	echo "# Traffic sourced from the service /32s leaves on transit (table 200), except to other /32s and transit (main: OSPF routes)"
	printf '[Route]\nGateway=%s\nTable=200\n' "$TRANSIT_GW"
	if [ "$HA" = 0 ]; then
		for r in $WIFI_ROUTES; do printf '\n[Route]\nDestination=%s\nGateway=%s\nPreferredSource=%s\n' "$r" "$TRANSIT_GW" "$EPDG_IP"; done
	fi
	for n in $OSPF_IMPORT_NETS; do printf '\n[RoutingPolicyRule]\nTo=%s\nTable=main\nPriority=90\n' "$n"; done
	printf '\n[RoutingPolicyRule]\nTo=%s\nTable=main\nPriority=91\n' "$TRANSIT_NET"
	for a in $RULE_SRC $NODE_LOOPBACK; do printf '\n[RoutingPolicyRule]\nFrom=%s/32\nTable=200\nPriority=100\n' "$a"; done
} >"$ST/transit.network"
if [ -n "$TRANSIT_MTU" ]; then
	{
		echo "# Native XDP needs an MTU under ~3500 on virtio-net; the transit network may be larger."
		echo "# OSPF on $T has ip ospf mtu-ignore for the mismatch."
		printf '[Link]\nMTUBytes=%s\n' "$TRANSIT_MTU"
	} >"$ST/transit-mtu.conf"
fi
{
	echo "! EasyCore ePDG, $NODE_NAME (deploy/network.sh). OSPF area $OSPF_AREA on transit ($T), broadcast;"
	echo "! authentication and timers only when OSPF_AUTH_KEY, OSPF_HELLO, OSPF_DEAD and OSPF_COST are set. Announced: only the service /32s and this node's loopback. Never management."
	cat <<'X'
frr defaults traditional
X
	echo "hostname $NODE_NAME"
	cat <<'X'
log syslog informational
service integrated-vtysh-config
!
! Import: install only /32s of the service networks from OSPF; everything else (management, a default
! route, other networks) is denied.
X
	n=5
	for p in $OSPF_DENY_NETS; do echo "ip prefix-list OSPF-DENY seq $n permit $p le 32"; n=$((n + 5)); done
	n=5
	for p in $OSPF_IMPORT_NETS; do echo "ip prefix-list SVC-NETS seq $n permit $p ge 32"; n=$((n + 5)); done
	echo "!"
	if [ -n "$OSPF_DENY_NETS" ]; then printf 'route-map OSPF-IMPORT deny 10\n match ip address prefix-list OSPF-DENY\nexit\n'; fi
	printf 'route-map OSPF-IMPORT permit 20\n match ip address prefix-list SVC-NETS\n set src %s\nexit\n' "$SRC"
	printf 'route-map OSPF-IMPORT deny 30\nexit\n!\nip protocol ospf route-map OSPF-IMPORT\n'
	if [ "$OSPF_BFD" = yes ]; then
		echo "! BFD on the transit link (OSPF_BFD=yes): the router drops a dead node in interval x multiplier ms"
		printf 'bfd\n profile %s\n  detect-multiplier %s\n  transmit-interval %s\n  receive-interval %s\n exit\nexit\n!\n' \
			"$BFD_PROFILE" "${OSPF_BFD_MULTIPLIER:-3}" "${OSPF_BFD_INTERVAL:-1000}" "${OSPF_BFD_INTERVAL:-1000}"
	fi
	printf 'interface %s\n ip ospf area %s\n' "$T" "$OSPF_AREA"
	[ -z "$TRANSIT_MTU" ] || echo " ip ospf mtu-ignore"
	if [ -n "$OSPF_AUTH_KEY" ]; then
		# --print shows the file on a terminal or in a job log: never the key
		printf ' ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 %s\n' "$([ "$PRINT" = 1 ] && echo '********' || echo "$OSPF_AUTH_KEY")"
	fi
	[ -z "$OSPF_HELLO" ] || echo " ip ospf hello-interval $OSPF_HELLO"
	[ -z "$OSPF_DEAD" ] || echo " ip ospf dead-interval $OSPF_DEAD"
	[ -z "$OSPF_COST" ] || echo " ip ospf cost $OSPF_COST"
	[ "$OSPF_BFD" != yes ] || printf ' ip ospf bfd\n ip ospf bfd profile %s\n' "$BFD_PROFILE"
	printf ' ip ospf network broadcast\n ip ospf priority 0\nexit\n!\n'
	printf 'interface svc0\n ip ospf area %s\n ip ospf passive\nexit\n!\n' "$OSPF_AREA"
	for i in ${SWU_IFS[@]+"${SWU_IFS[@]}"}; do printf 'interface %s\n ip ospf area %s\n ip ospf passive\nexit\n!\n' "$i" "$OSPF_AREA"; done
	if [ -n "$NODE_LOOPBACK" ]; then printf 'interface dummy-node\n ip ospf area %s\n ip ospf passive\nexit\n!\n' "$OSPF_AREA"; fi
	printf 'router ospf\n ospf router-id %s\n timers throttle lsa all 100\nexit\n!\nend\n' "$TRANSIT_IP"
} >"$ST/frr.conf"

# On a pair node easycore-ha keeps one "ip ospf cost" line on svc0 in frr.conf (the floating cost), and in dual-active
# one on each swu<i> (the bucket costs). Carry them over into the new file, and do not count them as a hand edit: the
# file minus those lines is what was installed.
OLD_FRR=${EPDG_FRR_CONF:-/etc/frr/frr.conf} # the live file the controller's cost lines are read from (tests set it)
if [ "$HA" = 1 ] && [ -r "$OLD_FRR" ]; then
	carried=0
	for ifn in svc0 ${SWU_IFS[@]+"${SWU_IFS[@]}"}; do
		cost=$(awk -v n="$ifn" '$0=="interface " n{i=1;next} /^exit/{i=0} i&&/^ ip ospf cost /{print; exit}' "$OLD_FRR")
		if [ -n "$cost" ]; then
			awk -v c="$cost" -v n="$ifn" '{print} $0=="interface " n{i=1} i&&/^ ip ospf passive$/{print c; i=0}' "$ST/frr.conf" >"$ST/frr.conf.c"
			mv "$ST/frr.conf.c" "$ST/frr.conf"
			carried=1
		fi
	done
	if [ "$carried" = 1 ]; then
		BASEF=$PREFIX/.base/etc/frr/frr.conf
		if [ "$DRY" = 0 ] && [ -e "$BASEF" ]; then
			# The controller's cost lines are no edit: compare the live file and the base without them on both sides (the
			# base kept the costs of its day), and if nothing else differs the live file becomes the base.
			nocost() { awk -v l="svc0 ${SWU_IFS[*]-}" 'BEGIN{n=split(l,a," ");for(k=1;k<=n;k++)w["interface " a[k]]=1} w[$0]{i=1} /^exit/{i=0} !(i&&/^ ip ospf cost /)' "$1"; }
			cmp -s <(nocost "$OLD_FRR") <(nocost "$BASEF") && cp "$OLD_FRR" "$BASEF"
		fi
	fi
fi

NETD=/etc/systemd/network
FILES=(
	"/etc/systemd/networkd.conf.d/10-keep-foreign.conf|keep-foreign.conf|0644"
	"$NETD/10-svc0.netdev|svc0.netdev|0644"
	"$NETD/10-svc0.network|svc0.network|0644"
	"$NETD/20-$T.network|transit.network|0644"
	"/etc/frr/frr.conf|frr.conf|0640|frr:frr"
)
[ -z "$NODE_LOOPBACK" ] || FILES+=("$NETD/10-dummy-node.netdev|dummy-node.netdev|0644" "$NETD/10-dummy-node.network|dummy-node.network|0644")
for ((i = 0; i < ${#SWU_IFS[@]}; i++)); do FILES+=("$NETD/10-swu$i.netdev|swu$i.netdev|0644" "$NETD/10-swu$i.network|swu$i.network|0644"); done
[ -z "$TRANSIT_MTU" ] || FILES+=("$NETD/20-$T.network.d/40-mtu.conf|transit-mtu.conf|0644")

if [ "$DRY" = 1 ]; then
	if [ -n "$OUT" ]; then out_files "$OUT"; say "rendered into $OUT"; exit 0; fi
	if [ "$PRINT" = 1 ]; then print_files; exit 0; fi
	say "dry run: $NODE_NAME, transit $TRANSIT_IP/$TRANSIT_PREFIX on $T, HA=$HA"
	report_files
	exit 0
fi

# --- apply
ip link show dev "$T" >/dev/null 2>&1 || die "TRANSIT_IF $T is not an interface of this host"
apt_need vtysh:frr
put_all
MTUF=$NETD/20-$T.network.d/40-mtu.conf
if [ -z "$TRANSIT_MTU" ] && [ -e "$MTUF" ] && [ -e "$PREFIX/.base$MTUF" ] && cmp -s "$MTUF" "$PREFIX/.base$MTUF"; then
	rm -f "$MTUF" "$PREFIX/.base$MTUF"
	CHANGED=$((CHANGED + 1)) CHANGED_FILES+=("$MTUF")
fi

net_changed=0 frr_changed=0
changed '/etc/systemd/*' && net_changed=1
changed '/etc/frr/*' && frr_changed=1
if grep -q '^ospfd=no' /etc/frr/daemons 2>/dev/null; then
	sed -i 's/^ospfd=no/ospfd=yes/' /etc/frr/daemons
	frr_changed=1
fi
# bfdd runs only with OSPF_BFD=yes; FRR reads the daemons file at start only (the restart below)
if [ "$OSPF_BFD" = yes ] && grep -q '^bfdd=no' /etc/frr/daemons 2>/dev/null; then
	sed -i 's/^bfdd=no/bfdd=yes/' /etc/frr/daemons
	frr_changed=1
fi
if [ "$net_changed" = 1 ]; then
	if changed '/etc/systemd/networkd.conf.d/*'; then
		say "restarting systemd-networkd (networkd.conf.d is read at start only)"
		systemctl restart systemd-networkd
		sleep 2
	fi
	[ -z "$TRANSIT_MTU" ] || ip link set dev "$T" mtu "$TRANSIT_MTU"
	networkctl reload
	networkctl reconfigure "$T" svc0 ${NODE_LOOPBACK:+dummy-node} ${SWU_IFS[@]+"${SWU_IFS[@]}"} >/dev/null 2>&1 || true
fi
if [ "$frr_changed" = 1 ]; then
	vtysh -C -f /etc/frr/frr.conf >/dev/null || die "/etc/frr/frr.conf does not parse (the file is written; FRR was not restarted)"
fi
systemctl enable -q frr
# FRR is never reloaded here: a reload re-applies the whole configuration and can flush what zebra learned.
transit_changed=0
changed "$NETD/20-$T.*" && transit_changed=1
changed '/etc/systemd/networkd.conf.d/*' && transit_changed=1
if [ "$frr_changed" = 1 ] || { [ "$transit_changed" = 1 ] && systemctl is-active -q frr; }; then
	echo "warning: restarting FRR: the OSPF adjacency drops for a few seconds" >&2
	systemctl restart frr
fi
say "network done ($NODE_NAME, transit $TRANSIT_IP/$TRANSIT_PREFIX on $T; $CHANGED files written, $KEPT kept)"
if [ "$HA" = 1 ]; then
	echo "Next: deploy/pair.sh keys, controller, render, init (service /32s come from easycore-ha on the active node)."
fi
