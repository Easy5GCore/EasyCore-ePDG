# Deploying the EasyCore ePDG

This directory builds and installs the ePDG host of an EasyCore cluster: the ePDG from this repository and its
3GPP AAA, each in a Docker container with host networking. It works on a single host or on the two nodes of an
ePDG HA pair, which [EasyCore-HA](https://github.com/Easy5GCore/EasyCore-HA) runs (`packaging/epdg`).

All addresses below are documentation addresses: use your own.

## What runs

| Container | Image | Built from | Listens on |
| --- | --- | --- | --- |
| `epdg` | `easycore-epdg:<commit>` | this repository, at the checked-out commit (`deploy/epdg/Dockerfile`) | `EPDG_IP`: UDP 500 and 4500 (SWu), UDP 2123 and 2152 (S2b), TCP 8080 (read-only API) |
| `aaa` | `easycore-epdg-aaa:<pin>` | [vectorcore-aaa](https://github.com/vectorcore-mobile/vectorcore-aaa), vendored in `deploy/aaa/upstream` at the commit `deploy/aaa/upstream/UPSTREAM` names (AGPL-3.0, `COPYING`) | `AAA_IP`: TCP 3868 (SWm from the ePDG, SWx with the HSS, S6b from the PGW) |

Both images are built on the host by `install.sh`. Nothing is pulled from a registry except the base images
(`golang`, `debian`, `erlang`) and the AAA's rebar3 dependencies.

```
Phone ── SWu (IKEv2, EAP-AKA, IPsec) ──▶ epdg ── S2b (GTPv2-C, GTP-U) ──▶ core SMF/PGW-C, UPF
                                          │
                                          └─ SWm ──▶ aaa ◀── SWx ── core HSS
                                                         ◀── S6b ── core SMF/PGW-C
```

## Files

| File | What it is |
| --- | --- |
| `install.sh` | Builds the two images and installs the stack. Run as root from a checkout of this repository. |
| `site.env.example` | The host's settings: the two service addresses, the core's PGW-C, the PLMN and the XDP interface. |
| `compose.yml.in` | The compose file (`/opt/epdg/compose.yml`). |
| `epdg.yaml.in` | The ePDG's configuration (`/opt/epdg/epdg/epdg.yaml`). |
| `aaa.config.in` | The AAA's configuration (`/opt/epdg/aaa/aaa.config`). |
| `gen-certs.sh` | Makes a private CA and the ePDG's IKEv2 certificate once (`/opt/epdg/certs`). |
| `easycore-epdg.service.in` | The single-host unit: starts the stack at boot, stops the ePDG before the AAA. |
| `epdg-cleanup.sh` | Clears the XDP program, `vc-xfrm0` and the xfrm state a stopped ePDG leaves behind. |
| `epdg/Dockerfile` | The ePDG image, built from this repository. |
| `aaa/Dockerfile`, `aaa/upstream/` | The AAA image and its vendored source. `aaa/vendor-upstream.sh <commit>` refreshes it. |

What `install.sh` writes:

```
/opt/epdg/compose.yml                    the stack
/opt/epdg/epdg/epdg.yaml                 the ePDG
/opt/epdg/aaa/aaa.config                 the AAA
/opt/epdg/certs/{ca.crt,epdg.crt,epdg.key}   made once, kept afterwards
/opt/epdg/run/{epdg-log,aaa-log}/        logs
/var/lib/epdg/state/                     the ePDG's GTP-C restart counter
/etc/sysctl.d/90-easycore-epdg.conf      forwarding on, reverse-path filtering off
/etc/docker/daemon.json                  only when absent: Docker without iptables rules, bounded logs
/etc/systemd/system/easycore-epdg.service   single host only
/etc/default/easycore-epdg               HA pair node only (read by EasyCore-HA's units)
```

A file you edited by hand is never overwritten: `install.sh` keeps it and writes the new version next to it as
`<file>.new` (it compares with the copy it installed last, under `/opt/epdg/.base`). `install.sh --dry-run`
shows what would change and touches nothing.

## Before you start

- Ubuntu 26.04 LTS, as root. `install.sh` installs Docker, its compose plugin and buildx when they are missing.
- The host network: the two service addresses as /32s (on a dummy interface announced into OSPF, or on a LAN
  interface), a route to the phones' Wi-Fi network with the ePDG address as source, and the core reachable. The
  EasyOpen5GS [reference lab guide](https://github.com/Easy5GCore/EasyOpen5GS/blob/main/docs/guides/reference-lab.md#9-the-epdg-vm)
  shows a complete L3 setup. On an HA pair the two addresses float, and EasyCore-HA puts them on the active node.
- The core's side, in EasyOpen5GS (Core setup, the **EasyIMS** step: the AAA server and the ePDG address): the HSS
  and the SMF connect to the AAA as `aaa.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` on `AAA_IP:3868`, and the DNS
  answers `epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org` with `EPDG_IP` (phones look it up).

## Install on a single host

```sh
git clone https://github.com/Easy5GCore/EasyCore-ePDG.git
cd EasyCore-ePDG
sudo install -D -m 0644 deploy/site.env.example /etc/epdg/site.env
sudoedit /etc/epdg/site.env
sudo deploy/install.sh
```

The first run builds both images (a few minutes), writes the files, enables `easycore-epdg.service` and starts
the stack, and then waits until the ePDG answers on `http://EPDG_IP:8080/api/v1/status`.

Check it:

```sh
systemctl status easycore-epdg
docker compose -p epdg -f /opt/epdg/compose.yml ps
curl -s http://203.0.113.10:8080/api/v1/status
```

## Install on an HA pair

On **both** nodes, with the **same** site file (`EPDG_IP` and `AAA_IP` are the pair's floating addresses):

```sh
sudo deploy/install.sh --ha
```

`--ha` builds the images and writes the files like a single install, plus `/etc/default/easycore-epdg`, and
starts and enables nothing: only `easycore-ha` starts the containers, on the active node. Then follow
EasyCore-HA's [`packaging/epdg/README.md`](https://github.com/Easy5GCore/EasyCore-HA/blob/main/packaging/epdg/README.md):

1. Install `easycore-ha` and its units, and copy `packaging/epdg/compose.ha.yml` to `/opt/epdg/compose.ha.yml`.
2. Write `/etc/epdg/ha/epdg.yaml`, the same on both nodes, with the stack's files in the file sync:
   ```yaml
   sync:
     paths: [/etc/default/easycore-epdg, /opt/epdg/compose.yml, /opt/epdg/compose.ha.yml]
     trees: [/opt/epdg/epdg, /opt/epdg/aaa, /opt/epdg/certs]
   ```
   and `epdg-aaa.service` listening on `tcp AAA_IP:3868`, `epdg-main.service` on `udp EPDG_IP:500`, `:4500`,
   `:2123`, `:2152` and `tcp EPDG_IP:8080`, with `xdp: [XDP_IF]` and `tcx: [vc-xfrm0]`.
3. `easycore-ha init` on each node, then enable `easycore-ha.service` on both.

Install Node A first. Its certificate reaches Node B by the file sync, so both nodes present the same one.

## Upgrade

Single host: `git pull` and `sudo deploy/install.sh`. The ePDG image is tagged with the commit, so a new commit
builds a new image, the compose file names it, and the stack restarts with it. Nothing restarts when nothing
changed.

HA pair:

1. On the **active** node: `git pull` and `sudo deploy/install.sh --ha`. This builds the new image and writes the
   new files. The running containers keep running.
2. The standby receives the files within 30 seconds (file sync) and the new image from the active node (image sync).
   Until the copy is done it shows `Image Missing` and cannot take over.
3. Make the standby active (**Make Active** on any EasyCore HA diagram). It starts on the new image. The old active
   node has the new image and files too, and uses them the next time it becomes active.

## Certificates

Phones authenticate with EAP-AKA and do not check the ePDG's certificate, but the ePDG does not start without one,
and TS 33.402 8.2.4.3 needs `keyUsage digitalSignature` on it. `gen-certs.sh` makes a private CA and a certificate
for `epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org` once. To use your own, put `ca.crt`, `epdg.crt` and
`epdg.key` in `/opt/epdg/certs` before the first install.

## Notes

- `swm.destination_host` stays unset in `epdg.yaml`. The pinned vectorcore-aaa answers an SWm STR that carries
  Destination-Host with 5001 and its handler crashes, so the ePDG would wait 3 s for an STA. With a direct AAA peer,
  realm routing is enough.
- Native XDP (`XDP_MODE=native`) on virtio-net needs the interface MTU at 3000 or less.
- Docker runs without iptables rules (`/etc/docker/daemon.json`). Both containers use host networking, so they
  need none, and Docker's rules can set the FORWARD policy to DROP.
- An HA pair needs Docker's systemd cgroup driver (the default on cgroup v2). `install.sh --ha` says so when it
  is not.
