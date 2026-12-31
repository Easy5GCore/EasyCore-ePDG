# shellcheck shell=bash disable=SC2034
# Shared by install.sh, network.sh, pair.sh and backup.sh (sourced, never run): the site file, the address
# checks, and the one rule for writing a file: a target edited by hand is kept and the new version is written
# next to it as <file>.new (the last installed version is under $PREFIX/.base).

PROG=$(basename "$0")
PREFIX=${PREFIX:-/opt/epdg}
# ha_tag_ok TAG: an EasyCore-HA tag the pin may name: a release vX.Y.Z or a semver pre-release vX.Y.Z-<label>
# (letters, digits, dots and dashes, e.g. v0.6.0-aa.1). Anything else (empty, a branch, a commit) is refused.
ha_tag_ok() {
	[[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$ ]]
}

die() { echo "$PROG: $*" >&2; exit 1; }
say() { echo "== $*"; }

# --- ownership: when EasyManager owns this node (/etc/easycore-epdg/owner.json, written by easycore-epdg-api when
# an owner claims it), the scripts that change the host refuse, so a hand run cannot undo what the owner set.
# EasyManager's API runs them with EASYCORE_MANAGED_BY=easymanager. Read-only runs (--dry-run, --print, status) and
# backup.sh are never blocked. This is a guard against mistakes, not a security boundary: root can always
# release the owner (--release-owner, or easycore-epdg-api owner-release).
EASYCORE_ETC=${EASYCORE_ETC:-/etc/easycore-epdg}
OWNER_FILE=${OWNER_FILE:-$EASYCORE_ETC/owner.json}
RELEASE_OWNER=${RELEASE_OWNER:-0}
owner_field() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" "$OWNER_FILE" | head -n 1; }
owner_guard() {
	[ -e "$OWNER_FILE" ] || return 0
	[ "${EASYCORE_MANAGED_BY:-}" != easymanager ] || return 0
	if [ "$RELEASE_OWNER" = 1 ]; then
		[ "$(id -u)" = 0 ] || die "--release-owner needs root"
		echo "$PROG: releasing the owner $(owner_field manager_name) ($(owner_field manager_url)): this node is standalone again" >&2
		logger -t easycore-epdg-kit -p authpriv.notice "owner released by $PROG --release-owner (was $(owner_field manager_name))" 2>/dev/null || true
		rm -f "$OWNER_FILE"
		return 0
	fi
	die "Managed by EasyManager $(owner_field manager_name) ($(owner_field manager_url)). Make this change there, or run with --release-owner as root to take the ePDG back."
}

# --- claim at birth: the owner preseed. EasyManager makes the node's seed (cloud-init) with a verifier of a secret it keeps
# (the secret itself is never on the node). install.sh --owner-preseed FILE puts the verifier where the API reads it on its
# first start (root, 0600), and the API turns it into the node's offer and shreds it. See deploy/README.md "Management API".
owner_preseed_install() { # owner_preseed_install FILE
	local src=$1 dst=$EASYCORE_ETC/owner-preseed.json
	[ -f "$src" ] || die "--owner-preseed: no such file $src"
	[ ! -e "$OWNER_FILE" ] || die "--owner-preseed: this node is owned already ($OWNER_FILE): release it first"
	if ! grep -q '"product": *"easycore-epdg"' "$src" || ! grep -q '"verifier"' "$src"; then die "--owner-preseed: $src is not an easycore-epdg owner preseed"; fi
	if [ "${DRY:-0}" = 1 ]; then echo "would install the owner preseed $src as $dst (root, 0600) and remove $src"; return 0; fi
	install -d -m 0700 "$EASYCORE_ETC"
	install -m 0600 -o root -g root "$src" "$dst"
	# the seed's own copy: overwritten and removed (the API shreds the installed one and cloud-init's copies when it takes it)
	shred -u "$src" 2>/dev/null || rm -f "$src"
	echo "owner preseed installed ($dst): the management API takes it on its first start, and EasyManager claims the node"
}

# --- the site file: KEY=VALUE lines, only the known keys (it is read, never executed)
SITE_KEYS="EPDG_IP AAA_IP PGW_GTPC_IP MCC MNC XDP_IF XDP_MODE
 NODE_NAME TRANSIT_IF TRANSIT_IP TRANSIT_PREFIX TRANSIT_GW TRANSIT_MTU OSPF_AREA OSPF_IMPORT_NETS OSPF_DENY_NETS
 OSPF_AUTH_KEY OSPF_HELLO OSPF_DEAD OSPF_COST OSPF_BFD OSPF_BFD_INTERVAL OSPF_BFD_MULTIPLIER
 SERVICE_IPS_EXTRA NODE_LOOPBACK WIFI_ROUTES
 NODE_ID MGMT_IP LINK_IP UPSTREAM_RID WG_PORT
 PEER_NODE_NAME PEER_MGMT_IP PEER_TRANSIT_IP PEER_LOOPBACK PEER_LINK_IP PEER_WG_PUBLIC_KEY
 S2B_SOURCE SWM_IDENTITY
 AAA_STA STA_ANID STA_EAP_AKA
 EPDG_MODE SWU_BUCKETS SWU_PREFERRED
 SWU_WEIGHT_A SWU_WEIGHT_B BUCKET_AUTO_HANDBACK BUCKET_HOLD_DOWN BUCKET_MAX_MOVES CALL_QUIET_SEC CALL_RTP_BPS"
read_site() { # read_site FILE
	local k v line
	for k in $SITE_KEYS; do printf -v "$k" '%s' ''; done
	XDP_MODE=native TRANSIT_PREFIX=24 OSPF_AREA=0.0.0.0 WG_PORT=51820 S2B_SOURCE=service SWM_IDENTITY=shared AAA_STA=on STA_ANID=WLAN STA_EAP_AKA=on EPDG_MODE=active-standby
	SWU_WEIGHT_A=50 SWU_WEIGHT_B=50 BUCKET_AUTO_HANDBACK=on BUCKET_HOLD_DOWN=10m BUCKET_MAX_MOVES=6 CALL_QUIET_SEC=30 CALL_RTP_BPS=8000
	while IFS= read -r line || [ -n "$line" ]; do
		# split at the first "=": read with IFS="=" would drop the "=" a base64 value ends with
		k=${line%%=*} v=''
		[ "$k" = "$line" ] || v=${line#*=}
		k=$(printf '%s' "$k" | tr -d '[:space:]')
		case $k in '' | \#*) continue ;; esac
		v=${v%%#*}
		v=$(printf '%s' "$v" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/')
		case " ${SITE_KEYS//$'\n'/ } " in
		*" $k "*) printf -v "$k" '%s' "$v" ;;
		*) die "unknown setting $k in $1" ;;
		esac
	done <"$1"
}

ipv4() {
	[[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
	local o
	for o in "${BASH_REMATCH[@]:1}"; do [ "$((10#$o))" -le 255 ] || return 1; done
}
cidr4() { # a.b.c.d/n
	[[ $1 =~ ^([0-9.]+)/([0-9]{1,2})$ ]] || return 1
	local a=${BASH_REMATCH[1]} p=${BASH_REMATCH[2]}
	ipv4 "$a" && [ "$((10#$p))" -le 32 ]
}
netof() { # netof IP PREFIX -> the network address in CIDR form
	local a b c d m
	IFS=. read -r a b c d <<<"$1"
	m=$((0xFFFFFFFF << (32 - $2) & 0xFFFFFFFF))
	local n=$(((a << 24 | b << 16 | c << 8 | d) & m))
	printf '%d.%d.%d.%d/%d' $((n >> 24 & 255)) $((n >> 16 & 255)) $((n >> 8 & 255)) $((n & 255)) "$2"
}
# node_vars: the ePDG's per-node identity (deploy/epdg.yaml.in), from S2B_SOURCE and SWM_IDENTITY. The ePDG's file is
# synced from the active node of a pair to the standby, so on a pair it carries both nodes' own addresses
# (epdg.nodes, the same on both nodes) and the switches; each ePDG finds its own entry. On a single node,
# S2B_SOURCE=node puts S2b on NODE_LOOPBACK directly. The defaults render the file as before.
#   EPDG_NODES "a=<A loopback> b=<B loopback>" on a pair node, else empty
#   S2B_IP the configured S2b GTP-C/GTP-U address; S2B_FROM_NODE true: the node address instead (pair)
#   GTP_HOLD the service address, held on UDP 2123/2152 while S2b runs on the node address (pair)
#   SWM_PER_NODE true: SWm Origin-Host epdg-<node>.<realm> (pair)
#   AAA_APPS the Diameter applications of the AAA (deploy/aaa.config.in): sta too unless AAA_STA=off; STA_ANID is checked here
node_vars() {
	case $S2B_SOURCE in service | node) ;; *) die "S2B_SOURCE must be service or node: '$S2B_SOURCE'" ;; esac
	case $SWM_IDENTITY in shared | node) ;; *) die "SWM_IDENTITY must be shared or node: '$SWM_IDENTITY'" ;; esac
	case $AAA_STA in on | off) ;; *) die "AAA_STA must be on or off: '$AAA_STA'" ;; esac
	[[ $STA_ANID =~ ^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$ ]] || die "STA_ANID must be a name of letters, digits, . _ - (WLAN): '$STA_ANID'"
	case $STA_EAP_AKA in on | off) ;; *) die "STA_EAP_AKA must be on or off: '$STA_EAP_AKA'" ;; esac
	STA_EAP_AKA_BOOL=true
	[ "$STA_EAP_AKA" = on ] || STA_EAP_AKA_BOOL=false
	AAA_APPS='swm, s6b, swx'
	[ "$AAA_STA" = off ] || AAA_APPS="$AAA_APPS, sta"
	EPDG_NODES='' S2B_IP=$EPDG_IP S2B_FROM_NODE=false GTP_HOLD='' SWM_PER_NODE=false SWM_LOCAL=$EPDG_IP LEGACY_LISTEN=$EPDG_IP
	if [ -n "$NODE_ID" ]; then
		case $NODE_ID in a | b) ;; *) die "NODE_ID must be a or b: '$NODE_ID'" ;; esac
		need_set NODE_LOOPBACK PEER_LOOPBACK
		need_ipv4 NODE_LOOPBACK PEER_LOOPBACK
		if [ "$NODE_ID" = a ]; then EPDG_NODES="a=$NODE_LOOPBACK b=$PEER_LOOPBACK"; else EPDG_NODES="a=$PEER_LOOPBACK b=$NODE_LOOPBACK"; fi
		if [ "$S2B_SOURCE" = node ]; then S2B_FROM_NODE=true GTP_HOLD=$EPDG_IP; fi
		if [ "$SWM_IDENTITY" = node ]; then SWM_PER_NODE=true; fi
	else
		if [ "$S2B_SOURCE" = node ]; then
			need_set NODE_LOOPBACK
			need_ipv4 NODE_LOOPBACK
			S2B_IP=$NODE_LOOPBACK
		fi
		[ "$SWM_IDENTITY" = shared ] || die "SWM_IDENTITY=node is for a pair node (NODE_ID set); a single node has one identity"
	fi
	mode_vars
}

# mode_vars: EPDG_MODE and the SWu address buckets (SWU_BUCKETS, SWU_PREFERRED), checked and expanded. Sets
#   EPDG_MODE      active-standby (the default, also when empty) or dual-active
#   BUCKETS        the bucket addresses, in order; BUCKETS[0] is EPDG_IP
#   BUCKET_PREF    the preferred node (a or b) of each bucket
# SWU_BUCKETS in active-standby only widens the ePDG's IKE sockets (ikev2.listen_addrs); the mode decides the rest.
mode_vars() {
	local a b n i seen=' '
	[ -n "$EPDG_MODE" ] || EPDG_MODE=active-standby
	case $EPDG_MODE in active-standby | dual-active) ;; *) die "EPDG_MODE must be active-standby or dual-active: '$EPDG_MODE'" ;; esac
	BUCKETS=() BUCKET_PREF=() HOLD_DOWN_MIN=10
	balance_checks
	if [ -n "$SWU_BUCKETS" ]; then
		read -r -a BUCKETS <<<"$SWU_BUCKETS"
		n=${#BUCKETS[@]}
		for a in "${BUCKETS[@]}"; do
			ipv4 "$a" || die "SWU_BUCKETS in $SITE: '$a' is not an IPv4 address"
			case $seen in *" $a "*) die "SWU_BUCKETS lists $a twice" ;; esac
			seen="$seen$a "
		done
		{ [ "$n" -ge 2 ] && [ "$n" -le 16 ] && [ $((n % 2)) = 0 ]; } || die "SWU_BUCKETS must list 2 to 16 addresses, an even number (got $n)"
		[ "${BUCKETS[0]}" = "$EPDG_IP" ] || die "the first address of SWU_BUCKETS must be EPDG_IP ($EPDG_IP), bucket 0: '${BUCKETS[0]}'"
		for a in "${BUCKETS[@]}"; do
			[ "$a" != "$AAA_IP" ] || die "SWU_BUCKETS must not list AAA_IP ($AAA_IP)"
			for b in $SERVICE_IPS_EXTRA; do [ "$a" != "$b" ] || die "SWU_BUCKETS lists $a, which is also in SERVICE_IPS_EXTRA"; done
		done
		if [ -n "$SWU_PREFERRED" ]; then
			read -r -a BUCKET_PREF <<<"$SWU_PREFERRED"
			[ "${#BUCKET_PREF[@]}" = "$n" ] || die "SWU_PREFERRED must give one of a or b for each of the $n buckets (got ${#BUCKET_PREF[@]})"
			for a in "${BUCKET_PREF[@]}"; do case $a in a | b) ;; *) die "SWU_PREFERRED entries are a or b: '$a'" ;; esac; done
		else
			bucket_split "$n"
		fi
	else
		[ -z "$SWU_PREFERRED" ] || die "SWU_PREFERRED needs SWU_BUCKETS"
	fi
	if [ "$EPDG_MODE" = dual-active ]; then
		[ -n "$SWU_BUCKETS" ] || die "EPDG_MODE=dual-active needs SWU_BUCKETS (the SWu addresses the two nodes share, the first is EPDG_IP)"
		[ -n "$NODE_ID" ] || die "EPDG_MODE=dual-active is for a pair node (NODE_ID set)"
		[ "$S2B_SOURCE" = node ] || die "EPDG_MODE=dual-active needs S2B_SOURCE=node: both nodes serve, each is its own GTP peer of the core"
		[ "$SWM_IDENTITY" = node ] || die "EPDG_MODE=dual-active needs SWM_IDENTITY=node: both nodes serve, each is its own Diameter peer of the AAA"
		# EPDG_IP is bucket 0: not local on the node that does not hold it, so nothing binds it but the IKE sockets (IP_FREEBIND).
		# SWm leaves from this node's own address, the GTP hold sockets (no IP_FREEBIND) are off, and so is the transitional
		# admin listener on the service address. This file then differs per node: it is not synced (pair.sh epdg.yaml sync.trees)
		GTP_HOLD='' SWM_LOCAL=$NODE_LOOPBACK LEGACY_LISTEN='""'
	fi
}

# bucket_split K: BUCKET_PREF for K buckets from SWU_WEIGHT_A and SWU_WEIGHT_B. Node a prefers round(K*wA/(wA+wB)) of
# them, at least one per node with a weight, none for a weight of 0. A and B alternate while both have buckets left, so both
# nodes get low indexes (50/50 of 4: a b a b; 75/25 of 4: a b a a).
bucket_split() {
	local k=$1 wa=$((10#$SWU_WEIGHT_A)) wb=$((10#$SWU_WEIGHT_B)) na i ra rb
	if [ "$wa" = 0 ]; then na=0
	elif [ "$wb" = 0 ]; then na=$k
	else
		na=$(((2 * k * wa + wa + wb) / (2 * (wa + wb))))
		[ "$na" -ge 1 ] || na=1
		[ "$na" -le $((k - 1)) ] || na=$((k - 1))
	fi
	ra=$na rb=$((k - na))
	for ((i = 0; i < k; i++)); do
		if [ "$ra" -gt 0 ] && { [ $((i % 2)) = 0 ] || [ "$rb" = 0 ]; }; then BUCKET_PREF+=(a) ra=$((ra - 1))
		elif [ "$rb" -gt 0 ]; then BUCKET_PREF+=(b) rb=$((rb - 1))
		else BUCKET_PREF+=(a) ra=$((ra - 1)); fi
	done
}

# balance_checks: the load-balancing keys (SWU_WEIGHT_*, BUCKET_*, CALL_*), checked; BUCKET_HOLD_DOWN in minutes: HOLD_DOWN_MIN.
# They are rendered only in dual-active; the checks are always on, so a wrong value is found before the mode is switched.
balance_checks() {
	local k v
	for k in SWU_WEIGHT_A SWU_WEIGHT_B; do
		v=${!k}
		[[ $v =~ ^[0-9]{1,3}$ ]] && [ "$((10#$v))" -le 100 ] || die "$k must be 0 to 100: '$v'"
	done
	[ "$((10#$SWU_WEIGHT_A + 10#$SWU_WEIGHT_B))" -gt 0 ] || die "SWU_WEIGHT_A and SWU_WEIGHT_B must not both be 0: no node would take a bucket"
	case $BUCKET_AUTO_HANDBACK in on | off) ;; *) die "BUCKET_AUTO_HANDBACK must be on or off: '$BUCKET_AUTO_HANDBACK'" ;; esac
	[[ $BUCKET_HOLD_DOWN =~ ^([0-9]{1,4})([mh])$ ]] || die "BUCKET_HOLD_DOWN must be a number of minutes or hours (10m, 2h), 1m to 24h: '$BUCKET_HOLD_DOWN'"
	HOLD_DOWN_MIN=$((10#${BASH_REMATCH[1]}))
	[ "${BASH_REMATCH[2]}" = m ] || HOLD_DOWN_MIN=$((HOLD_DOWN_MIN * 60))
	{ [ "$HOLD_DOWN_MIN" -ge 1 ] && [ "$HOLD_DOWN_MIN" -le 1440 ]; } || die "BUCKET_HOLD_DOWN must be 1m to 24h: '$BUCKET_HOLD_DOWN'"
	[[ $BUCKET_MAX_MOVES =~ ^[0-9]{1,3}$ ]] && [ "$((10#$BUCKET_MAX_MOVES))" -ge 1 ] && [ "$((10#$BUCKET_MAX_MOVES))" -le 100 ] || die "BUCKET_MAX_MOVES must be 1 to 100: '$BUCKET_MAX_MOVES'"
	[[ $CALL_QUIET_SEC =~ ^[0-9]{1,4}$ ]] && [ "$((10#$CALL_QUIET_SEC))" -ge 1 ] && [ "$((10#$CALL_QUIET_SEC))" -le 3600 ] || die "CALL_QUIET_SEC must be 1 to 3600 seconds: '$CALL_QUIET_SEC'"
	[[ $CALL_RTP_BPS =~ ^[0-9]{1,8}$ ]] && [ "$((10#$CALL_RTP_BPS))" -ge 1 ] && [ "$((10#$CALL_RTP_BPS))" -le 10000000 ] || die "CALL_RTP_BPS must be 1 to 10000000 bytes per second: '$CALL_RTP_BPS'"
}

need_set() { # need_set KEY...: each must be non-empty
	local k
	for k in "$@"; do [ -n "${!k}" ] || die "$k is not set in $SITE"; done
}
need_ipv4() {
	local k
	for k in "$@"; do ipv4 "${!k}" || die "$k in $SITE is not an IPv4 address: '${!k}'"; done
}

# --- the kit's revision and image tags (install.sh builds them, backup.sh records them)
git_() { git -c safe.directory="$ROOT" -C "$ROOT" "$@"; }
kit_revs() {
	REV=$(git_ rev-parse --short=12 HEAD 2>/dev/null) || die "run from a git checkout of EasyCore-ePDG"
	[ -z "$(git_ status --porcelain --untracked-files=no)" ] || REV=$REV-dirty
	AAA_PIN=$(sed -n 's/^pin=//p' "$D/aaa/upstream/UPSTREAM")
	[[ $AAA_PIN =~ ^[0-9a-f]{40}$ ]] || die "deploy/aaa/upstream/UPSTREAM names no pin"
	EPDG_IMAGE=easycore-epdg:$REV
	AAA_IMAGE=easycore-epdg-aaa:$(aaa_tag "$D" "$AAA_PIN")
}

# aaa_tag DEPLOY_DIR PIN: the AAA image tag, the upstream pin and a hash of the kit's build of it (the Dockerfile and
# aaa/patches/*.patch), so a changed patch builds a new image. tools/make-bundle.sh computes the same.
aaa_tag() {
	local f h
	h=$(for f in "$1/aaa/Dockerfile" "$1"/aaa/patches/*.patch; do
		[ -f "$f" ] || continue
		printf '%s\n' "${f##*/}"
		cat "$f"
	done | sha256sum | cut -c1-8)
	printf '%s-%s' "${2:0:12}" "$h"
}

# --- packages, installed the way install.sh installs Docker (needrestart must never restart docker or frr)
apt_need() { # apt_need <command>:<package>...
	local pkgs=() p
	for p in "$@"; do command -v "${p%%:*}" >/dev/null || pkgs+=("${p#*:}"); done
	[ ${#pkgs[@]} -gt 0 ] || return 0
	command -v apt-get >/dev/null || die "install ${pkgs[*]} first"
	say "installing ${pkgs[*]}"
	apt-get update -q && NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${pkgs[@]}"
}

# --- writing files. FILES entries are "target|staged file|mode[|owner:group]"; staged files are under $ST.
# The mode of operation is set by the script: DRY=1 changes nothing (report_files, print_files, out_files).
# ADOPT=1 (--adopt) takes over files the kit never wrote (no .base copy), keeping each as <file>.pre-kit;
# a file the kit wrote and you edited since is still kept.
CHANGED=0 KEPT=0 CHANGED_FILES=() KEPT_FILES=()
put() { # put <target> <staged file> <mode> [owner:group]
	local dst=$1 new=$ST/$2 mode=$3 own=${4:-} base=$PREFIX/.base$1 opt=()
	[ -z "$own" ] || opt=(-o "${own%%:*}" -g "${own##*:}")
	install -d -m 0755 "$(dirname "$dst")" "$(dirname "$base")"
	if [ -e "$dst" ] && cmp -s "$new" "$dst"; then
		install -m 0644 "$new" "$base"
		rm -f "$dst.new"
		return
	fi
	if [ -e "$dst" ] && [ ! -e "$base" ] && [ "${ADOPT:-0}" = 1 ]; then
		# --adopt: a file the kit never wrote (a host set up by hand) is taken over; the old one is kept.
		cp -p "$dst" "$dst.pre-kit"
		echo "adopted $dst (the previous file is $dst.pre-kit)" >&2
	elif [ -e "$dst" ] && ! { [ -e "$base" ] && cmp -s "$dst" "$base"; }; then
		install -m "$mode" "${opt[@]}" "$new" "$dst.new"
		echo "kept your edited $dst; the new version is $dst.new" >&2
		KEPT=$((KEPT + 1))
		KEPT_FILES+=("$dst")
		return
	fi
	install -m "$mode" "${opt[@]}" "$new" "$dst"
	install -m 0644 "$new" "$base"
	rm -f "$dst.new"
	CHANGED=$((CHANGED + 1))
	CHANGED_FILES+=("$dst")
	echo "wrote $dst"
}
put_all() {
	local f dst src mode own
	for f in "${FILES[@]}"; do
		IFS='|' read -r dst src mode own <<<"$f"
		put "$dst" "$src" "$mode" "$own"
	done
}
changed() { # changed <glob>: was a target matching the glob written by put?
	local f
	for f in "${CHANGED_FILES[@]}"; do
		# shellcheck disable=SC2254
		case $f in $1) return 0 ;; esac
	done
	return 1
}
report_files() { # --dry-run: new / same / differs, with the diff
	local f dst src
	for f in "${FILES[@]}"; do
		IFS='|' read -r dst src _ <<<"$f"
		if [ ! -e "$dst" ]; then echo "new: $dst"
		elif cmp -s "$ST/$src" "$dst"; then echo "same: $dst"
		else echo "differs: $dst"; diff -u "$dst" "$ST/$src" | sed 's/^/  /' || true; fi
	done
}
print_files() { # --print: every rendered file on standard output
	local f dst src
	for f in "${FILES[@]}"; do
		IFS='|' read -r dst src _ <<<"$f"
		echo "### $dst"
		cat "$ST/$src"
	done
}
out_files() { # --out DIR: every rendered file under DIR, at its target path
	local f dst src
	for f in "${FILES[@]}"; do
		IFS='|' read -r dst src _ <<<"$f"
		install -D -m 0644 "$ST/$src" "$1$dst"
	done
}

# settle_units: which ePDG unit may exist on this node, for the mode in the site file (after a real render, never --dry-run).
# dual-active: epdg-serve.service is the serving unit and the bucket manager its only starter; epdg-main.service is disabled,
# and stopped unless this node is the active one (a stop there would drop the service: Make Active moves the control role
# first, and the old active's controller releases it). active-standby: epdg-main.service as before, epdg-serve.service
# (when the controller installed it) disabled, and stopped unless this node is the active one.
settle_units() {
	[ "${DRY:-0}" = 0 ] || return 0
	command -v systemctl >/dev/null || return 0
	local role=''
	if command -v easycore-ha >/dev/null; then
		role=$(easycore-ha status -json 2>/dev/null | sed -n 's/^ *"role": *"\([a-z]*\)".*/\1/p' | head -n1) || true
	fi
	if [ "$EPDG_MODE" = dual-active ]; then
		systemctl disable epdg-main.service epdg-serve.service >/dev/null 2>&1 || true
		if [ "$role" != active ]; then
			systemctl stop epdg-main.service >/dev/null 2>&1 || true
		else
			echo "note: this node is the active one: epdg-main.service keeps running until Make Active moves the control role; restart the controller on this node then" >&2
		fi
	elif [ -f /etc/systemd/system/epdg-serve.service ]; then
		systemctl disable epdg-serve.service >/dev/null 2>&1 || true
		[ "$role" = active ] || systemctl stop epdg-serve.service >/dev/null 2>&1 || true
	fi
}

gen_default_env() { # /etc/default/easycore-epdg, read by EasyCore-HA's epdg-aaa.service and epdg-main.service
	cat <<EOF
# /etc/default/easycore-epdg: read by EasyCore-HA's epdg-aaa.service and epdg-main.service, and copied to
# the standby by the file sync (list it under sync.paths). Written by deploy/install.sh --ha.
EPDG_PROJECT=${PROJECT:-epdg}
EPDG_COMPOSE=$PREFIX/compose.yml
EPDG_COMPOSE_HA=$PREFIX/compose.ha.yml
EPDG_COMPOSE_AA=$PREFIX/compose.aa.yml
EOF
}

merge_overrides() { # merge_overrides epdg|aaa <rendered file> <overrides file>: the owner's stack settings, over the template
	[ -s "$3" ] || return 0
	local bin=/usr/local/bin/easycore-epdg-api
	[ -x "$bin" ] || die "$3 exists but $bin does not: run deploy/api.sh install first (the management API merges the overrides)"
	"$bin" merge-overrides "$1" "$2" "$3" || die "merging $3 into the rendered file failed (see above)"
}
