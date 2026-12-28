#!/usr/bin/env bash
# Builds the ePDG release bundle: one tarball that upgrades a node with nothing fetched from the internet.
#
#   tools/make-bundle.sh [--out DIR] [--ha-dist DIR] [--min-upgrade-from V] [--sign-key FILE] [--skip-build]
#
# Run from a clean checkout of EasyCore-ePDG (the bundle is HEAD). It writes DIR/easycore-epdg-<version>.tar.gz
# (default DIR: dist/) and prints its path and sha256. The tarball holds
#
#   kit.bundle                the kit: a git bundle of HEAD (the node fetches its checkout from it)
#   images/epdg.tar           the ePDG image, `docker save`d under the tag deploy/install.sh looks for
#   images/aaa.tar            the AAA image, likewise
#   bin/easycore-epdg-api     the management API (built here, in the golang image deploy/pair.pin names)
#   ha/                       easycore-ha and its units (--ha-dist DIR: the output of `pair.sh controller`'s build;
#                             without it the bundle carries no controller and a node keeps the one it runs)
#   release.json              the manifest (EasyCore-HA's release format: every file with its sha256; the full commit)
#   release.sig               with --sign-key: the ed25519 signature of release.json
#
# Upload it to EasyManager (POST /api/v1/releases) and upgrade from it: it verifies the signature against its keys, or
# you pin the sha256 this script prints. The images are built as deploy/install.sh builds them (keep the two in step).
#   --skip-build   take the two images and the API binary as they are (the images must exist locally)
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
D=$ROOT/deploy
OUT=$ROOT/dist HA_DIST='' MIN_FROM='' KEY='' SKIP=0
while [ $# -gt 0 ]; do
	case $1 in
	--out) OUT=${2:?--out needs a directory}; shift 2 ;;
	--ha-dist) HA_DIST=${2:?--ha-dist needs a directory}; shift 2 ;;
	--min-upgrade-from) MIN_FROM=${2:?--min-upgrade-from needs a version}; shift 2 ;;
	--sign-key) KEY=${2:?--sign-key needs a key file}; shift 2 ;;
	--skip-build) SKIP=1; shift ;;
	-h | --help) sed -n '2,/^set -euo/{/^set -euo/d;/^# shellcheck/d;p}' "$0"; exit 0 ;;
	*) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
	esac
done
die() { echo "make-bundle.sh: $*" >&2; exit 1; }
say() { echo "== $*"; }
git_() { git -c safe.directory="$ROOT" -C "$ROOT" "$@"; }

[ -z "$(git_ status --porcelain --untracked-files=no)" ] || die "the checkout has local changes: a bundle is a commit, commit them first"
COMMIT=$(git_ rev-parse HEAD)
REV=${COMMIT:0:12}
VERSION=$(sed -n 's/^VERSION?=//p' "$ROOT/Makefile")+easycore.$REV
AAA_PIN=$(sed -n 's/^pin=//p' "$D/aaa/upstream/UPSTREAM")
[[ $AAA_PIN =~ ^[0-9a-f]{40}$ ]] || die "deploy/aaa/upstream/UPSTREAM names no pin"
EPDG_IMAGE=easycore-epdg:$REV
# the AAA tag: the pin and a hash of the Dockerfile and aaa/patches/*.patch (the same as deploy/lib.sh aaa_tag)
AAA_HASH=$(for f in "$D/aaa/Dockerfile" "$D"/aaa/patches/*.patch; do
	[ -f "$f" ] || continue
	printf '%s\n' "${f##*/}"
	cat "$f"
done | sha256sum | cut -c1-8)
AAA_IMAGE=easycore-epdg-aaa:${AAA_PIN:0:12}-$AAA_HASH
GO_IMAGE=$(sed -n 's/^GO_IMAGE=//p' "$D/pair.pin")
command -v docker >/dev/null || die "docker is needed (docker build, docker save)"

WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
T=$WORK/tree
mkdir -p "$T/images" "$T/bin"

say "the kit: git bundle of $REV"
git_ bundle create "$T/kit.bundle" HEAD 2>&1 | sed 's/^/  /'

if [ "$SKIP" = 0 ]; then
	# the same commands as deploy/install.sh build()
	have() { docker image inspect "$1" >/dev/null 2>&1; }
	if ! have "$AAA_IMAGE"; then
		say "building $AAA_IMAGE"
		docker build --network host --progress plain -f "$D/aaa/Dockerfile" -t "$AAA_IMAGE" \
			--label org.opencontainers.image.source=https://github.com/Easy5GCore/EasyCore-ePDG --label "org.opencontainers.image.revision=$AAA_PIN" "$D/aaa"
	fi
	if ! have "$EPDG_IMAGE"; then
		say "building $EPDG_IMAGE"
		docker build --network host --progress plain -f "$D/epdg/Dockerfile" -t "$EPDG_IMAGE" \
			--label org.opencontainers.image.source=https://github.com/Easy5GCore/EasyCore-ePDG --build-arg "VERSION=$VERSION" --label "org.opencontainers.image.revision=$REV" "$ROOT"
	fi
	say "building easycore-epdg-api $REV"
	docker run --rm --network host -v "$ROOT/mgmt:/src:ro" -v "$T/bin:/out" -e "REV=$REV" "$GO_IMAGE" sh -ec '
		cp -r /src /build && cd /build
		CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X github.com/Easy5GCore/EasyCore-ePDG/mgmt/internal/mgmt.Version=$REV" -o /out/easycore-epdg-api ./cmd/easycore-epdg-api
	'
else
	[ -x "$ROOT/mgmt/easycore-epdg-api" ] || [ -n "${EPDG_API_BIN:-}" ] || die "--skip-build: set EPDG_API_BIN to the API binary"
	cp "${EPDG_API_BIN:-$ROOT/mgmt/easycore-epdg-api}" "$T/bin/easycore-epdg-api"
fi
say "docker save the images"
docker save -o "$T/images/epdg.tar" "$EPDG_IMAGE"
docker save -o "$T/images/aaa.tar" "$AAA_IMAGE"

if [ -n "$HA_DIST" ]; then
	[ -x "$HA_DIST/easycore-ha" ] || die "--ha-dist: no $HA_DIST/easycore-ha"
	mkdir -p "$T/ha"
	cp -r "$HA_DIST"/. "$T/ha/"
fi

say "the manifest"
if [ -x "$T/bin/easycore-epdg-api" ] && "$T/bin/easycore-epdg-api" version >/dev/null 2>&1; then
	API=$T/bin/easycore-epdg-api
else
	API=${EPDG_API_TOOL:-easycore-epdg-api} # a build that cannot run here (another architecture): use one that can
fi
"$API" bundle-manifest "$T" "$VERSION" "$COMMIT" ${MIN_FROM:+"$MIN_FROM"}
[ -z "$KEY" ] || "$API" bundle-sign "$T" "$KEY"

mkdir -p "$OUT"
TGZ=$OUT/easycore-epdg-$VERSION.tar.gz
tar -C "$T" --sort=name --owner=0 --group=0 --numeric-owner -czf "$TGZ" .
SHA=$(sha256sum "$TGZ" | cut -d' ' -f1)
echo "$TGZ"
echo "sha256 $SHA"
