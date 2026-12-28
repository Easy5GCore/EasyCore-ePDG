#!/usr/bin/env bash
# Development tool: refreshes deploy/aaa/upstream from vectorcore-aaa at PIN.
# Only what the build needs is kept: the Erlang sources, the Diameter
# dictionaries, rebar.config/rebar.lock, the licence, the notice and the
# README. Local changes to the vendored source live in deploy/aaa/patches/*.patch
# (applied by the Dockerfile with patch -p1 in name order) and must still apply
# after a refresh: check the build, and rebase a patch that no longer applies.
# The sample config (it carries upstream's own addresses), the logs
# and the images are left out. After a refresh: rebuild the image
# (deploy/install.sh builds it when the tag is new) and run a Wi-Fi attach.
set -euo pipefail
PIN=${1:?usage: vendor-upstream.sh <vectorcore-aaa commit, 40 hex>}
[[ $PIN =~ ^[0-9a-f]{40}$ ]] || { echo "give the full 40-character commit" >&2; exit 2; }
REPO=https://github.com/vectorcore-mobile/vectorcore-aaa
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl -fsSL "$REPO/archive/$PIN.tar.gz" | tar -xz -C "$tmp" --strip-components=1
new=upstream.new
rm -rf -- "$new" && mkdir -p "$new"
cp -r "$tmp/src" "$tmp/include" "$tmp/dia" "$new/"
cp "$tmp/rebar.config" "$tmp/rebar.lock" "$tmp/COPYING" "$tmp/NOTICE.md" "$tmp/README.md" "$new/"
{
	echo "pin=$PIN"
	echo "source=$REPO/tree/$PIN"
	echo "licence=AGPL-3.0 (COPYING)"
	echo "vendored=$(date -u +%F)"
} >"$new/UPSTREAM"
rm -rf -- upstream && mv "$new" upstream
du -sh upstream
