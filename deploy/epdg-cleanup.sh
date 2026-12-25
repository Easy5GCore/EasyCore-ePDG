#!/usr/bin/env bash
# Clears what a stopped ePDG leaves in the host's network namespace (it runs with host networking):
# the XDP program, the xfrm interface and the xfrm states and policies. Run by easycore-epdg.service after a
# stop. An HA pair node does not use it: easycore-ha cleans up after a release or a kill itself.
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")" || exit 0
XDP_IF=$(sed -n 's/^ *xdp_interface: *//p' epdg/epdg.yaml)
if [ -n "$XDP_IF" ]; then
	ip link set dev "$XDP_IF" xdpgeneric off 2>/dev/null
	ip link set dev "$XDP_IF" xdp off 2>/dev/null
fi
ip link del vc-xfrm0 2>/dev/null
ip xfrm state flush
ip xfrm policy flush
exit 0
