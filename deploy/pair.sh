#!/usr/bin/env bash
# The ePDG HA pair: keys, the controller (EasyCore-HA), the pair link ha0 and the controller's configuration.
# It never starts, stops or enables easycore-ha or the ePDG units: it prints the next step instead.
#
#   sudo deploy/pair.sh [--site FILE] [--dry-run] [--print] [--out DIR] [--dist DIR] COMMAND [options]
#
#   keys [--rotate] [--pair-key-file F|-]  make the pair key and this node's WireGuard key, once (0600, never printed).
#                               On the second node, give it the first node's pair key with --pair-key-file
#                               (a file, or - for standard input); the pair key is the same on both nodes.
#                               Prints this node's WireGuard PUBLIC key: the other node needs it (PEER_WG_PUBLIC_KEY).
#                               --rotate: a NEW pair key, kept as the pending key until `init --force` makes it the
#                               pair key (the rekey: do it on both nodes, then restart easycore-ha, standby first)
#   recipient                   make a one-use age identity (/etc/epdg/ha/pair-recipient.key, 0600, valid 1 hour) and
#                               print its public key as "recipient: age1...": the other node encrypts the pair key to it
#   export-key --recipient R [--pending]  print the pair key (with --pending: the pending one) encrypted to the age
#                               public key R, armoured, on standard output. Nothing else is printed there
#   import-key [--rotate]       read what export-key printed from standard input, decrypt it with the identity
#                               `recipient` made, and take it as this node's pair key (`keys --pair-key-file -`;
#                               with --rotate as the pending key, `keys --rotate`); the identity is removed after
#   leave                       dissolve the pair on this node: stop and disable easycore-ha and the stack's units,
#                               take ha0 down, keep node.yaml, the pair key and the WireGuard key under
#                               /etc/epdg/ha.left-TIME. Refuses while the peer is heard (it would announce the same
#                               /32); with --dry-run it only checks that. The site file's pair keys are left to the
#                               caller (the API clears them, then runs network.sh and install.sh as a single host)
#   controller [--rebuild|--from DIR]  build easycore-ha from EasyCore-HA at the tag pinned in deploy/pair.pin, in a
#                               golang container with host networking, then install the binary and the units.
#                               --from DIR takes the binary and the units a release bundle carries (no Docker, no internet)
#   render                      ha0 (systemd-networkd), /etc/epdg/ha/epdg.yaml, /etc/default/easycore-epdg and
#                               /opt/epdg/compose.ha.yml, from the site file. With EPDG_MODE=dual-active the controller's
#                               file carries the SWu address buckets and the compose override is compose.aa.yml
#   init [--force]              easycore-ha init: this node's identity and the pair key file (a pending key replaces it)
#   status                      what is installed and running, read-only
#
#   --site FILE  the host's settings (default /etc/epdg/site.env)
#   --adopt      take over files this kit never wrote (a host set up by hand): each is replaced and kept as
#                <file>.pre-kit. Files the kit wrote and you edited since are still kept
#   --release-owner  as root: take this host back from EasyManager (state-changing commands refuse while it owns the host)
#   --dry-run    change nothing: show what would be done, and how rendered files differ from installed ones
#   --print      with render: print the rendered files (no root needed)
#   --out DIR    with render: write the rendered files under DIR at their target paths
#   --dist DIR   with render: take compose.ha.yml (compose.aa.yml in dual-active) from DIR (default: the controller build's directory)
#
# Order on a new pair: network.sh --ha and install.sh --ha on both nodes; then on node A: keys, controller,
# render, init; on node B: keys --pair-key-file (A's), controller, render, init. See deploy/README.md "HA pair".
# A file you edited by hand is kept and the new version is written next to it as <file>.new.
# In dual-active the serving unit is epdg-serve.service and the bucket manager alone starts it: render and install.sh leave
# epdg-main.service disabled (and stopped, on a node that is not the active one); back in active-standby, the reverse.
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
SITE=/etc/epdg/site.env
DRY=0 PRINT=0 OUT='' ADOPT=0 DIST='' CMD='' REBUILD=0 FORCE=0 PAIRKEY_SRC='' ROTATE=0 RECIPIENT='' PENDING_ONLY=0 FROM=''
while [ $# -gt 0 ]; do
	case $1 in
	--site) SITE=${2:?--site needs a file}; shift 2 ;;
	--adopt) ADOPT=1; shift ;;
	--dry-run) DRY=1; shift ;;
	--release-owner) RELEASE_OWNER=1; shift ;;
	--print) DRY=1 PRINT=1; shift ;;
	--out) OUT=${2:?--out needs a directory}; DRY=1; shift 2 ;;
	--dist) DIST=${2:?--dist needs a directory}; shift 2 ;;
	--rebuild) REBUILD=1; shift ;;
	--from) FROM=${2:?--from needs a directory}; shift 2 ;;
	--force) FORCE=1; shift ;;
	--pair-key-file) PAIRKEY_SRC=${2:?--pair-key-file needs a file or -}; shift 2 ;;
	--rotate) ROTATE=1; shift ;;
	--recipient) RECIPIENT=${2:?--recipient needs an age public key}; shift 2 ;;
	--pending) PENDING_ONLY=1; shift ;;
	-h | --help) sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 0 ;;
	keys | controller | render | init | status | recipient | export-key | import-key | leave) [ -z "$CMD" ] || { echo "one command only" >&2; exit 2; }; CMD=$1; shift ;;
	*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done
[ -n "$CMD" ] || { sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 2; }
# shellcheck source=lib.sh
. "$D/lib.sh"
case $CMD in status | export-key) ;; *) [ "$DRY" = 1 ] || owner_guard ;; esac
[ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"

HAD=${EPDG_HA_DIR:-/etc/epdg/ha}
NODEYAML=${EPDG_NODE_YAML:-/etc/epdg/node.yaml}
NETD=${EPDG_NETD:-/etc/systemd/network}
PENDING=$HAD/pair.key.pending
IDENT=$HAD/pair-recipient.key
WGKEY=$HAD/wg.key
NETKEY=$NETD/epdg-ha0.key
STATE=/var/lib/easycore-epdg-kit

pin() { sed -n "s/^$1=//p" "$D/pair.pin"; }
load_site() {
	[ -f "$SITE" ] || die "no site file $SITE (copy deploy/site.env.example there and fill it in)"
	read_site "$SITE"
	NODE_NAME=${NODE_NAME:-$(hostname -s)}
}
check_pair_site() {
	need_set NODE_ID NODE_NAME MGMT_IP TRANSIT_IP NODE_LOOPBACK LINK_IP UPSTREAM_RID PEER_NODE_NAME PEER_MGMT_IP \
		PEER_TRANSIT_IP PEER_LOOPBACK PEER_LINK_IP
	need_ipv4 MGMT_IP TRANSIT_IP NODE_LOOPBACK LINK_IP UPSTREAM_RID PEER_MGMT_IP PEER_TRANSIT_IP PEER_LOOPBACK PEER_LINK_IP
	case $NODE_ID in a | b) ;; *) die "NODE_ID must be a or b: '$NODE_ID'" ;; esac
	[[ $WG_PORT =~ ^[0-9]{1,5}$ ]] || die "WG_PORT is not a port: '$WG_PORT'"
	[ "$LINK_IP" != "$PEER_LINK_IP" ] || die "LINK_IP and PEER_LINK_IP must differ"
}
check_wg_pub() {
	need_set PEER_WG_PUBLIC_KEY
	[[ $PEER_WG_PUBLIC_KEY =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "PEER_WG_PUBLIC_KEY is not a WireGuard public key (44 characters of base64)"
}

# ---------------------------------------------------------------- keys
cmd_keys() {
	local src=$PAIRKEY_SRC k='' cur=''
	if [ -n "$src" ]; then
		if [ "$src" = - ]; then k=$(head -c 4096); else k=$(head -c 4096 "$src"); fi
		k=$(printf '%s' "$k" | tr -d '[:space:]')
		[[ $k =~ ^[0-9a-fA-F]{64}$ ]] || die "the pair key must be 64 hex characters"
		k=${k,,}
	fi
	if [ "$ROTATE" = 1 ]; then
		# the rekey: a new pair key waits as the pending key; init --force makes it the pair key
		[ -e "$HAD/pair.key" ] || die "this node has no pair key to replace: run 'pair.sh keys' without --rotate"
		if [ "$DRY" = 1 ]; then
			echo "pair key: would ${k:+take the new one given}${k:-make a new one} as the pending key ($PENDING, 0600); $HAD/pair.key stays until 'init --force'"
		else
			install -d -m 0755 "$HAD"
			if [ -n "$k" ]; then
				(umask 077; printf '%s\n' "$k" >"$PENDING")
				echo "pair key: the new one is pending ($PENDING, 0600); run 'pair.sh init --force' to take it"
			else
				(umask 077; openssl rand -hex 32 >"$PENDING")
				echo "pair key: a new one is pending ($PENDING, 0600); give it to the other node, then run 'pair.sh init --force' on both"
			fi
		fi
	else
		for cur in "$HAD/pair.key" "$PENDING"; do
			[ -e "$cur" ] || continue
			[ -z "$k" ] || [ "$(tr -d '[:space:]' <"$cur" 2>/dev/null)" = "$k" ] || die "this node already has a different pair key ($cur): the pair key must be the same on both nodes"
			echo "pair key: present ($cur)"
			break
		done
		if [ ! -e "$HAD/pair.key" ] && [ ! -e "$PENDING" ]; then
			if [ "$DRY" = 1 ]; then
				echo "pair key: would ${k:+take the one given}${k:-make a new one} ($PENDING, 0600)"
			else
				install -d -m 0755 "$HAD"
				if [ -n "$k" ]; then
					(umask 077; printf '%s\n' "$k" >"$PENDING")
					echo "pair key: taken from the other node ($PENDING, 0600)"
				else
					(umask 077; openssl rand -hex 32 >"$PENDING")
					echo "pair key: made ($PENDING, 0600). Give it to the other node, not by mail or chat:"
					echo "  sudo $D/pair.sh export-key --recipient AGE_PUBLIC_KEY_OF_THE_OTHER_NODE   (the other node's 'pair.sh recipient' prints it)"
				fi
			fi
		fi
	fi
	if [ -s "$WGKEY" ]; then
		echo "WireGuard key: present ($WGKEY)"
	elif [ "$DRY" = 1 ]; then
		echo "WireGuard key: would make one ($WGKEY, 0600)"
	else
		install -d -m 0755 "$HAD"
		# a WireGuard private key is 32 random bytes with X25519 clamping: openssl makes the X25519 key
		(umask 077; openssl genpkey -algorithm X25519 -outform DER | tail -c 32 | base64 >"$WGKEY")
		echo "WireGuard key: made ($WGKEY, 0600)"
	fi
	if [ -s "$WGKEY" ]; then
		k=$(wg_public)
		[ "$DRY" = 1 ] || { printf '%s\n' "$k" >"$HAD/wg.pub.tmp" && mv "$HAD/wg.pub.tmp" "$HAD/wg.pub" && chmod 0644 "$HAD/wg.pub"; }
		echo "This node's WireGuard public key (put it in the other node's site file as PEER_WG_PUBLIC_KEY):"
		echo "  $k"
	fi
}
wg_public() { # the public key of $WGKEY: DER-wrap the raw private key and let openssl derive it
	{ printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x6e\x04\x22\x04\x20'; base64 -d <"$WGKEY"; } |
		openssl pkey -inform DER -pubout -outform DER | tail -c 32 | base64
}

# ---------------------------------------------------------------- controller
cmd_controller() {
	local tag commit repo goimg out
	tag=$(pin EASYCORE_HA_TAG) commit=$(pin EASYCORE_HA_COMMIT) repo=$(pin EASYCORE_HA_REPO) goimg=$(pin GO_IMAGE)
	ha_tag_ok "$tag" || die "deploy/pair.pin names no EASYCORE_HA_TAG (a release tag vX.Y.Z, or a pre-release vX.Y.Z-<label>)"
	[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "deploy/pair.pin names no EASYCORE_HA_COMMIT"
	out=$STATE/easycore-ha-$tag
	if [ "$DRY" = 1 ]; then
		say "dry run: would build easycore-ha $tag ($commit) from $repo in $goimg (--network host) into $out,"
		echo "install /usr/local/bin/easycore-ha and its units (easycore-ha.service, epdg-aaa.service, epdg-main.service,"
		echo "epdg-ha-active.target, epdgha.slice) under /etc/systemd/system, then daemon-reload. Nothing is started or enabled."
		return 0
	fi
	if [ -n "$FROM" ]; then
		[ -x "$FROM/easycore-ha" ] || die "--from: no $FROM/easycore-ha"
		install -d -m 0755 "$STATE"
		rm -rf "$out.tmp"
		cp -r "$FROM" "$out.tmp"
		rm -rf "$out"
		mv "$out.tmp" "$out"
		say "using the release bundle's easycore-ha (it must report $tag, as the build does)"
	else
		apt_need docker:docker.io
	fi
	if [ -n "$FROM" ]; then
		:
	elif [ "$REBUILD" = 1 ] || ! [ -x "$out/easycore-ha" ]; then
		install -d -m 0755 "$STATE"
		rm -rf "$out.tmp"
		mkdir -p "$out.tmp"
		say "building easycore-ha $tag (a minute; Docker has no iptables rules here, so the build uses host networking)"
		docker run --rm --network host -v "$out.tmp:/out" -e "TAG=$tag" -e "COMMIT=$commit" -e "REPO=$repo" "$goimg" sh -ec '
			git clone -q --depth 1 --branch "$TAG" "$REPO" /src
			cd /src
			[ "$(git rev-parse HEAD)" = "$COMMIT" ] || { echo "tag $TAG is not commit $COMMIT: refusing to build" >&2; exit 1; }
			CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$TAG" -o /out/easycore-ha ./cmd/easycore-ha
			cp packaging/epdg/* /out/
			rm -f /out/easycore-ha.sha256
		' || die "building easycore-ha $tag failed"
		rm -rf "$out"
		mv "$out.tmp" "$out"
	else
		echo "easycore-ha $tag already built ($out; --rebuild builds it again)"
	fi
	"$out/easycore-ha" version | grep -q "$tag" || die "the built binary does not report $tag"
	if ! cmp -s "$out/easycore-ha" /usr/local/bin/easycore-ha; then
		install -m 0755 "$out/easycore-ha" /usr/local/bin/easycore-ha
		echo "wrote /usr/local/bin/easycore-ha ($tag)"
		NEWBIN=1
	fi
	ST=$out
	FILES=()
	local u
	for u in easycore-ha.service epdg-aaa.service epdg-main.service epdg-ha-active.target epdgha.slice; do
		[ -f "$out/$u" ] || die "$u is missing from EasyCore-HA $tag packaging/epdg"
		FILES+=("/etc/systemd/system/$u|$u|0644")
	done
	# dual-active (EPDG_MODE): the serving unit and its slice. A controller without them cannot run the mode
	local dual=0
	if [ -f "$SITE" ]; then (read_site "$SITE" && [ "$EPDG_MODE" = dual-active ]) && dual=1; fi
	for u in epdg-serve.service epdgserve.slice; do
		if [ -f "$out/$u" ]; then FILES+=("/etc/systemd/system/$u|$u|0644")
		elif [ "$dual" = 1 ]; then die "$u is missing from EasyCore-HA $tag packaging/epdg: EPDG_MODE=dual-active needs a controller with dual-active support (raise deploy/pair.pin)"
		fi
	done
	put_all
	systemctl daemon-reload
	# An older unit left a stopped ePDG "failed" (docker compose up exits 130 when its container stops); clear that
	# state so a standby's health checks pass. reset-failed changes nothing on a running or inactive unit.
	systemctl reset-failed epdg-main.service epdg-aaa.service epdg-serve.service >/dev/null 2>&1 || true
	say "controller $tag installed; easycore-ha was not started or enabled"
	[ "${NEWBIN:-0}" = 0 ] || echo "A running easycore-ha keeps the old binary until it is restarted: restart it on the standby first, then switch over and restart the other."
	echo "Next: deploy/pair.sh render"
}

# ---------------------------------------------------------------- render
gen_ha0_netdev() {
	cat <<X
# The ePDG pair link (deploy/pair.sh): heartbeats and file sync only.
[NetDev]
Name=ha0
Kind=wireguard
Description=ePDG HA pair link (encrypted)

[WireGuard]
PrivateKeyFile=$NETKEY
ListenPort=$WG_PORT

[WireGuardPeer]
PublicKey=$PEER_WG_PUBLIC_KEY
Endpoint=$PEER_TRANSIT_IP:$WG_PORT
AllowedIPs=$PEER_LINK_IP/32
PersistentKeepalive=10
X
}
gen_ha0_network() {
	cat <<X
# The ePDG pair link (deploy/pair.sh): never announced into OSPF.
[Match]
Name=ha0

[Link]
RequiredForOnline=no

[Network]
Description=ePDG HA pair link: heartbeats and file sync only; never announced
DHCP=no
LinkLocalAddressing=no
IPv6AcceptRA=no
Address=$LINK_IP/32

[Route]
Destination=$PEER_LINK_IP/32
X
}
gen_epdg_yaml() {
	local a r
	echo "# The ePDG pair (EasyCore-HA). The same on both nodes. The stack is EasyCore-ePDG deploy/ in $PREFIX."
	echo "floating:"
	echo "  link: svc0"
	echo "  network_file: 10-svc0.network"
	printf '  addresses: ['
	printf '%s/32' "$EPDG_IP"
	for a in $AAA_IP $SERVICE_IPS_EXTRA; do printf ', %s/32' "$a"; done
	echo "]"
	if [ -n "$WIFI_ROUTES" ]; then
		echo "routes:"
		for r in $WIFI_ROUTES; do echo "  - {to: $r, via: $TRANSIT_GW, dev: $TRANSIT_IF, src: $EPDG_IP}"; done
	fi
	cat <<X
ospf_interface: svc0
frr_conf: /etc/frr/frr.conf
units:
  - name: epdg-aaa.service
    listen: ["tcp $AAA_IP:3868"]
  - name: epdg-main.service
    listen:
      - "udp $EPDG_IP:500"
      - "udp $EPDG_IP:4500"
      - "udp $EPDG_IP:2123"
      - "udp $EPDG_IP:2152"
      - "tcp 127.0.0.1:8080"
    xdp: [$XDP_IF]
    tcx: [vc-xfrm0]
slice: epdgha.slice
status_url: http://127.0.0.1:8080/api/v1/status
cleanup:
  xfrm_interface: vc-xfrm0
  flush_xfrm: true
  route_protocol: 100
# The GTPv2-C Restart Counter. S2b on the service address (S2B_SOURCE=service): one GTP peer for the PGW, so a
# promotion sets this node's counter above both nodes' (max + 32). S2b on the node addresses (S2B_SOURCE=node):
# each node is its own peer and keeps its own counter (empty: the controller leaves it alone).
restart_counter: $(if [ "$S2B_SOURCE" = node ]; then echo '""'; else echo /var/lib/epdg/state/restart-counter; fi)
sync:
  paths: [/etc/default/easycore-epdg, $PREFIX/compose.yml, $PREFIX/compose.ha.yml]
  trees: [$PREFIX/epdg, $PREFIX/aaa, $PREFIX/certs]
  # install.sh writes it: while the two nodes run different kit releases (a rolling upgrade), nothing is copied
  release_file: /var/lib/epdg/state/kit-release
wait: 60s
X
}
gen_epdg_yaml_aa() { # the controller's file in dual-active (EasyCore-HA epdg.Config, mode dual-active)
	local a r i n=${#BUCKETS[@]}
	echo "# The ePDG pair, dual-active (EasyCore-HA): the AAA is active-standby, the ePDG serves on both nodes over the SWu"
	echo "# address buckets. The same on both nodes. The stack is EasyCore-ePDG deploy/ in $PREFIX."
	echo "mode: dual-active"
	echo "floating:"
	echo "  link: svc0"
	echo "  network_file: 10-svc0.network"
	printf '  addresses: ['
	printf '%s/32' "$AAA_IP"
	for a in $SERVICE_IPS_EXTRA; do printf ', %s/32' "$a"; done
	echo "]"
	cat <<X
routes: []
ospf_interface: svc0
frr_conf: /etc/frr/frr.conf
units:
  - name: epdg-aaa.service
    listen: ["tcp $AAA_IP:3868"]
slice: epdgha.slice
status_url: ""
cleanup:
  xfrm_interface: ""
  flush_xfrm: false
  route_protocol: 0
# Each node is its own GTP peer (S2B_SOURCE=node): each keeps its own GTP Restart Counter.
restart_counter: ""
buckets:
  link_prefix: swu
  network_file_prefix: 10-swu
  addresses:
X
	for ((i = 0; i < n; i++)); do echo "    - {address: ${BUCKETS[$i]}/32, preferred: ${BUCKET_PREF[$i]}}"; done
	cat <<X
  serving:
    unit: epdg-serve.service
    slice: epdgserve.slice
    listen:
X
	for a in "${BUCKETS[@]}"; do
		echo "      - \"udp $a:500\""
		echo "      - \"udp $a:4500\""
	done
	cat <<X
      - "udp $NODE_LOOPBACK:2123"
      - "udp $NODE_LOOPBACK:2152"
      - "tcp 127.0.0.1:8080"
    xdp: [$XDP_IF]
    tcx: [vc-xfrm0]
    status_url: http://127.0.0.1:8080/api/v1/status
    admin_url: http://127.0.0.1:8080
    reads: [/etc/default/easycore-epdg, $PREFIX/compose.yml, $PREFIX/compose.aa.yml, $PREFIX/certs]
X
	if [ -n "$WIFI_ROUTES" ]; then
		echo "  routes:"
		for r in $WIFI_ROUTES; do echo "    - {to: $r, via: $TRANSIT_GW, dev: $TRANSIT_IF}"; done
	else
		echo "  routes: []"
	fi
	cat <<X
  guard_table: easycore_epdg_buckets
  peer_port: 7847
  weights: {a: $((10#$SWU_WEIGHT_A)), b: $((10#$SWU_WEIGHT_B))}
  auto_handback: $([ "$BUCKET_AUTO_HANDBACK" = on ] && echo true || echo false)
  hold_down: $BUCKET_HOLD_DOWN
  max_moves_per_10m: $((10#$BUCKET_MAX_MOVES))
  move_window: 3s
  dead_interval: ${OSPF_DEAD:-40}s
  call_free:
    quiet: $((10#$CALL_QUIET_SEC))s
    rtp_bps: $((10#$CALL_RTP_BPS))
# The ePDG's own epdg.yaml is not synced in dual-active: it names this node's own address (swm.local_addr), so each node
# renders its own (the management API applies a change on both nodes).
sync:
  paths: [/etc/default/easycore-epdg, $PREFIX/compose.yml, $PREFIX/compose.aa.yml]
  trees: [$PREFIX/aaa, $PREFIX/certs]
  # install.sh writes it: while the two nodes run different kit releases (a rolling upgrade), nothing is copied
  release_file: /var/lib/epdg/state/kit-release
wait: 60s
X
}
cmd_render() {
	load_site
	need_set EPDG_IP AAA_IP XDP_IF TRANSIT_IF TRANSIT_GW
	need_ipv4 EPDG_IP AAA_IP TRANSIT_GW
	check_pair_site
	check_wg_pub
	node_vars # checks S2B_SOURCE and SWM_IDENTITY
	local tag dist
	tag=$(pin EASYCORE_HA_TAG)
	dist=${DIST:-$STATE/easycore-ha-$tag}
	[ -f "$dist/compose.ha.yml" ] || die "no $dist/compose.ha.yml: run 'pair.sh controller' first (or --dist DIR)"
	if [ "$EPDG_MODE" = dual-active ]; then
		[ -f "$dist/compose.aa.yml" ] || die "no $dist/compose.aa.yml: EPDG_MODE=dual-active needs the controller's dual-active packaging (compose.aa.yml, epdg-serve.service). Run 'pair.sh controller' with a deploy/pair.pin that has it (or --dist DIR)"
	fi
	ST=$(mktemp -d)
	trap 'rm -rf -- "$ST"' EXIT
	gen_ha0_netdev >"$ST/ha0.netdev"
	gen_ha0_network >"$ST/ha0.network"
	if [ "$EPDG_MODE" = dual-active ]; then gen_epdg_yaml_aa >"$ST/epdg.yaml"; else gen_epdg_yaml >"$ST/epdg.yaml"; fi
	gen_default_env >"$ST/easycore-epdg.default"
	cp "$dist/compose.ha.yml" "$ST/compose.ha.yml"
	[ ! -f "$dist/compose.aa.yml" ] || cp "$dist/compose.aa.yml" "$ST/compose.aa.yml"
	FILES=(
		"$NETD/05-epdg-ha0.netdev|ha0.netdev|0644"
		"$NETD/05-epdg-ha0.network|ha0.network|0644"
		"$HAD/epdg.yaml|epdg.yaml|0644"
		"/etc/default/easycore-epdg|easycore-epdg.default|0644"
		"$PREFIX/compose.ha.yml|compose.ha.yml|0644"
	)
	[ ! -f "$ST/compose.aa.yml" ] || FILES+=("$PREFIX/compose.aa.yml|compose.aa.yml|0644")
	if [ "$DRY" = 1 ]; then
		if [ -n "$OUT" ]; then out_files "$OUT"; say "rendered into $OUT"; return 0; fi
		if [ "$PRINT" = 1 ]; then print_files; return 0; fi
		say "dry run: $NODE_NAME (node $NODE_ID)"
		report_files
		[ ! -s "$WGKEY" ] || { cmp -s "$WGKEY" "$NETKEY" 2>/dev/null && echo "same: $NETKEY" || echo "differs: $NETKEY (the networkd copy of the WireGuard key)"; }
		return 0
	fi
	if [ "$ADOPT" = 1 ] && [ ! -s "$WGKEY" ] && [ -s "$NETKEY" ]; then
		# --adopt: a pair set up by hand has only networkd's copy of the key; it becomes the kit's 0600 master
		install -d -m 0755 "$HAD"
		install -m 0600 -o root -g root "$NETKEY" "$WGKEY"
		echo "adopted the WireGuard key: $NETKEY is now kept as $WGKEY (0600)"
	fi
	put_all
	settle_units
	if [ -s "$WGKEY" ]; then
		# networkd reads the key as systemd-network: a copy of the 0600 master, readable by that group only
		local grp=root
		getent group systemd-network >/dev/null && grp=systemd-network
		if ! cmp -s "$WGKEY" "$NETKEY" 2>/dev/null; then
			install -m 0640 -o root -g "$grp" "$WGKEY" "$NETKEY"
			echo "wrote $NETKEY"
			CHANGED_FILES+=("$NETKEY")
		fi
	elif [ ! -e "$NETKEY" ]; then
		die "no WireGuard key: run 'pair.sh keys' first"
	fi
	install -d -m 0755 /var/lib/epdg/state
	if changed "$NETD/*"; then networkctl reload || true; fi
	say "rendered ($CHANGED written, $KEPT kept); nothing was started or enabled"
	echo "Next: deploy/pair.sh init"
}

# ---------------------------------------------------------------- init
cmd_init() {
	load_site
	check_pair_site
	check_wg_pub
	local args=(init -node "$NODE_ID" -hostname "$NODE_NAME" -management "$MGMT_IP" -transit "$TRANSIT_IP"
		-loopback "$NODE_LOOPBACK" -link "$LINK_IP" -upstream-rid "$UPSTREAM_RID"
		-peer-hostname "$PEER_NODE_NAME" -peer-management "$PEER_MGMT_IP" -peer-transit "$PEER_TRANSIT_IP"
		-peer-loopback "$PEER_LOOPBACK" -peer-link "$PEER_LINK_IP" -peer-wireguard-key "$PEER_WG_PUBLIC_KEY")
	local keysrc=$PENDING
	[ -s "$keysrc" ] || keysrc=$HAD/pair.key
	if [ -e "$NODEYAML" ] && [ "$FORCE" = 0 ]; then
		[ "$DRY" = 1 ] || die "$NODEYAML exists: this node is initialised (--force makes a new identity from the site file)"
		echo "note: $NODEYAML exists: init would refuse without --force"
	fi
	if [ -e "$NODEYAML" ] || { [ -e "$HAD/pair.key" ] && [ ! -s "$PENDING" ]; }; then args+=(-force); fi
	if [ "$DRY" = 1 ]; then
		say "dry run: easycore-ha ${args[*]}   (pair key from $keysrc, on standard input)"
		[ -s "$keysrc" ] || echo "note: no pair key yet: run 'pair.sh keys'"
		return 0
	fi
	command -v easycore-ha >/dev/null || die "easycore-ha is not installed: run 'pair.sh controller' first"
	[ -s "$keysrc" ] || die "no pair key: run 'pair.sh keys' first"
	easycore-ha "${args[@]}" <"$keysrc"
	[ "$keysrc" != "$PENDING" ] || rm -f "$PENDING"
	easycore-ha check | sed 's/^/  /' || echo "note: easycore-ha check failed; fix the above before enabling the controller" >&2
	systemctl is-enabled -q easycore-ha.service 2>/dev/null && echo "note: easycore-ha.service is already enabled" || true
	echo "Node $NODE_ID is initialised. easycore-ha.service is installed and NOT enabled. When both nodes are, on each:"
	echo "  systemctl enable --now easycore-ha.service     (start node A first; it becomes active, B follows as standby)"
}

# ---------------------------------------------------------------- moving the pair key (age)
# The pair key never travels in the clear: the node that needs it makes a one-use age identity (recipient), the node
# that has it encrypts the key to that identity's public key (export-key), and the node that needs it decrypts it
# (import-key). Whoever carries the armoured text between them (EasyManager) learns nothing.
RECIPIENT_TTL=3600
cmd_recipient() {
	if [ "$DRY" = 1 ]; then echo "would make a one-use age identity ($IDENT, 0600, valid $((RECIPIENT_TTL / 60)) minutes) and print its public key"; return 0; fi
	apt_need age:age
	install -d -m 0755 "$HAD"
	rm -f "$IDENT"
	(umask 077; age-keygen -o "$IDENT" 2>/dev/null)
	[ -s "$IDENT" ] || die "age-keygen made no identity"
	# the public key is the identity's comment line; the private key is never printed
	printf 'recipient: %s\n' "$(sed -n 's/^# public key: //p' "$IDENT" | head -n1)"
}
cmd_export_key() {
	[[ $RECIPIENT =~ ^age1[a-z0-9]{50,}$ ]] || die "give --recipient with an age public key (age1...): the other node's 'pair.sh recipient' prints it"
	local f=$HAD/pair.key
	if [ "$PENDING_ONLY" = 1 ]; then f=$PENDING; elif [ ! -s "$f" ]; then f=$PENDING; fi
	[ -s "$f" ] || die "this node has no pair key to give: run 'pair.sh keys' first"
	[ "$DRY" = 0 ] || { echo "would give the pair key ($f) encrypted to $RECIPIENT" >&2; return 0; }
	[ "$(id -u)" = 0 ] || die "run as root"
	apt_need age:age >&2
	age -a -r "$RECIPIENT" <"$f"
}
cmd_import_key() {
	[ -s "$IDENT" ] || die "no one-use identity ($IDENT): run 'pair.sh recipient' first (it is removed after one import)"
	local age_s now bundle k
	age_s=$(stat -c %Y "$IDENT") now=$(date +%s)
	[ $((now - age_s)) -le "$RECIPIENT_TTL" ] || { rm -f "$IDENT"; die "the one-use identity is older than $((RECIPIENT_TTL / 60)) minutes and was removed: run 'pair.sh recipient' again"; }
	[ "$DRY" = 0 ] || { echo "would decrypt the pair key from standard input with $IDENT and take it as the pair key$([ "$ROTATE" = 0 ] || echo ' (the pending one)')"; return 0; }
	apt_need age:age
	bundle=$(head -c 8192)
	k=$(printf '%s\n' "$bundle" | age -d -i "$IDENT" 2>/dev/null) || die "the bundle cannot be decrypted with this node's one-use identity (made for another node, or already used?)"
	k=$(printf '%s' "$k" | tr -d '[:space:]')
	[[ $k =~ ^[0-9a-fA-F]{64}$ ]] || die "the decrypted pair key is not 64 hex characters"
	printf '%s\n' "$k" | PAIRKEY_SRC=- cmd_keys
	rm -f "$IDENT"
}

# ---------------------------------------------------------------- leave
peer_heard() { # 0 when the peer's controller was heard on the link in the last 30 seconds
	command -v easycore-ha >/dev/null && command -v jq >/dev/null || return 1
	local st seen
	st=$(easycore-ha status -json 2>/dev/null) || return 1
	seen=$(jq -r 'if (.peer.lost // true) then empty else (.peer.seen_link // .peer.seen_mgmt // empty) end' <<<"$st" 2>/dev/null) || return 1
	[ -n "$seen" ] || return 1
	[ $(($(date +%s) - $(date -d "$seen" +%s 2>/dev/null || echo 0))) -le 30 ]
}
cmd_leave() {
	[ -e "$NODEYAML" ] || die "$NODEYAML does not exist: this node is not a pair node"
	apt_need jq:jq >&2
	if peer_heard; then
		die "the peer's controller is heard: both nodes would announce the same /32. Stop the peer's easycore-ha first (POST /api/v1/services/easycore-ha.service/stop on it), then leave here"
	fi
	if [ "$DRY" = 1 ]; then
		say "dry run: the peer is not heard. Would stop and disable easycore-ha.service, epdg-main.service, epdg-aaa.service and epdg-ha-active.target,"
		echo "take ha0 down and remove its networkd files, and keep $NODEYAML and $HAD under /etc/epdg/ha.left-TIME."
		return 0
	fi
	local ts left u
	ts=$(date -u +%Y%m%d-%H%M%S) left=/etc/epdg/ha.left-$(date -u +%Y%m%d-%H%M%S)
	for u in easycore-ha.service epdg-main.service epdg-serve.service epdg-aaa.service epdg-ha-active.target; do
		systemctl disable --now "$u" 2>/dev/null || systemctl stop "$u" 2>/dev/null || true
	done
	install -d -m 0700 "$left"
	cp -a "$NODEYAML" "$left/node.yaml"
	rm -f "$NODEYAML"
	if [ -d "$HAD" ]; then
		cp -a "$HAD/." "$left/"
		find "$HAD" -maxdepth 1 -type f \( -name 'pair.key*' -o -name 'wg.*' -o -name 'pair-recipient.key' \) -delete
	fi
	ip link show dev ha0 >/dev/null 2>&1 && ip link del dev ha0 2>/dev/null || true
	rm -f "$NETD/05-epdg-ha0.netdev" "$NETD/05-epdg-ha0.network" "$NETD/epdg-ha0.key"
	networkctl reload 2>/dev/null || true
	logger -t easycore-epdg-kit -p authpriv.notice "pair dissolved on $(hostname -s) ($ts); identity kept in $left" 2>/dev/null || true
	say "left the pair: the controller and the stack's units are stopped and disabled, ha0 is gone; the identity is kept in $left"
	echo "Next: remove the pair keys from the site file, then deploy/network.sh and deploy/install.sh (without --ha): the node runs as a single ePDG."
}

# ---------------------------------------------------------------- status
cmd_status() {
	local f u
	for f in "$NODEYAML" "$HAD/pair.key" "$PENDING" "$WGKEY" "$NETKEY" "$HAD/epdg.yaml" /etc/default/easycore-epdg "$PREFIX/compose.ha.yml" "$PREFIX/compose.aa.yml" /usr/local/bin/easycore-ha; do
		if [ -e "$f" ]; then printf '  present  %s\n' "$f"; else printf '  missing  %s\n' "$f"; fi
	done
	for u in easycore-ha.service epdg-ha-active.target epdg-aaa.service epdg-main.service epdg-serve.service easycore-epdg.service; do
		printf '  %-26s %s/%s\n' "$u" "$(systemctl is-enabled "$u" 2>/dev/null || true)" "$(systemctl is-active "$u" 2>/dev/null || true)"
	done
	echo "  ha0: $(ip -br addr show dev ha0 2>/dev/null | awk '{print $1, $2, $3}')"
	if command -v wg >/dev/null && ip link show dev ha0 >/dev/null 2>&1; then
		echo "  ha0 latest handshake (unix time, 0 = never): $(wg show ha0 latest-handshakes 2>/dev/null | awk '{print $2}')"
	fi
	if [ -e "$NODEYAML" ] && command -v easycore-ha >/dev/null; then
		easycore-ha check 2>&1 | head -20 | sed 's/^/  check: /' || true
		easycore-ha status 2>&1 | head -20 | sed 's/^/  /' || true
	fi
}

case $CMD in
keys) cmd_keys ;;
recipient) cmd_recipient ;;
export-key) cmd_export_key ;;
import-key) cmd_import_key ;;
leave) cmd_leave ;;
controller) cmd_controller ;;
render) cmd_render ;;
init) cmd_init ;;
status) cmd_status ;;
esac
