# Deploying the EasyCore ePDG

This directory builds and installs the ePDG host of an EasyCore cluster: the ePDG from this repository and its
3GPP AAA, each in a Docker container with host networking. It works on a single host or on the two nodes of an
ePDG HA pair, which [EasyCore-HA](https://github.com/Easy5GCore/EasyCore-HA) runs (`packaging/epdg`).

All addresses below are documentation addresses: use your own.

## What runs

| Container | Image | Built from | Listens on |
| --- | --- | --- | --- |
| `epdg` | `easycore-epdg:<commit>` | this repository, at the checked-out commit (`deploy/epdg/Dockerfile`) | `EPDG_IP`: UDP 500 and 4500 (SWu), UDP 2123 and 2152 (S2b), TCP 8080 is not here: the admin API binds `127.0.0.1` |
| `aaa` | `easycore-epdg-aaa:<pin>-<hash>` | [vectorcore-aaa](https://github.com/vectorcore-mobile/vectorcore-aaa), vendored in `deploy/aaa/upstream` at the commit `deploy/aaa/upstream/UPSTREAM` names (AGPL-3.0, `COPYING`), with the kit's patches `deploy/aaa/patches/*.patch`; `<hash>` is 8 hex of the Dockerfile and the patches, so a changed patch builds a new image | `AAA_IP`: TCP 3868 (SWm from the ePDG, SWx with the HSS, S6b from the PGW, STa from a TWAG) |

Both images are built on the host by `install.sh`. Nothing is pulled from a registry except the base images
(`golang`, `debian`, `erlang`) and the AAA's rebar3 dependencies.

The AAA's patches (`deploy/aaa/patches`, applied in name order by the Dockerfile; the build fails if one does not apply):

- `0001` adds tests only: an S6b STR for a superseded session (the SMF sends the old session's STR after the new
  session's AAR for the same IMSI and APN) ends that Session-Id only and keeps the PGW registration the new AAR made.
- `0002` **SWm peer loss** (`swm_peer_hold_ms`). When an ePDG's Diameter connection to the AAA goes away, the AAA does
  not end its SWm sessions at once: the ePDG may only be failing over or reconnecting. It ends them when that ePDG
  reconnects with a different Origin-State-Id (it restarted and lost its sessions; at once, when the new connection is
  up), or when it stays disconnected longer than `swm_peer_hold_ms` (milliseconds, `vectorcore_aaa` section of
  `aaa.config`, default 99000: the EasyCore-HA failover time, peer lost 3 s + confirm 6 s + promotion deadline 90 s;
  0 turns the timed purge off, the Origin-State-Id rule stays). A reconnect inside the hold with the same
  Origin-State-Id, or without one, ends nothing. Ending a session works like an SWm STR without the STA; the user's
  last session also sends SWx SAR USER_DEREGISTRATION to the HSS. Each purge logs one line with the peer, the reason
  (restarted or hold expired) and the number of sessions. Peers are told apart by Origin-Host: with
  `SWM_IDENTITY=node` each node of a pair is its own peer. The AAA accepts one connection per Origin-Host; a second CER
  with the same one is refused (4003) until the old connection is gone, which the ePDG's reconnect backoff rides out.

- `0003` **STa peer loss** (`sta_peer_hold_ms`). The same for a TWAG (trusted WLAN access gateway, STa, TS 29.273): the
  AAA keys the TWAG's STa session by its Origin-Host, keeps it for `sta_peer_hold_ms` (default 99000, 0 turns the timed
  purge off) after the TWAG's connection goes away, and ends it at once when the TWAG reconnects with a different
  Origin-State-Id (it restarted). Ending a session works like an STa STR without the STA; the user's last session also
  sends SWx SAR USER_DEREGISTRATION. Each purge logs `STa peer <host> lost (restarted|hold expired): N STa session(s) ended`.
  The patch also keeps an STa failure away from SWm: the STa server runs under a supervisor of its own (it is restarted
  alone, and given up on after more than 5 crashes in 10 s while SWm, SWx and S6b go on) and no longer stops the shared Diameter
  service when it ends. And the trusted-WLAN identity `WLAN` is no longer logged as a warning.
- `0004` **STa: EAP-AKA next to EAP-AKA', and the ANID in the MAR.** On STa the AAA now runs EAP-AKA (type 23) as well as
  EAP-AKA' (type 50), chosen by the first digit of the phone's NAI (TS 23.003 19.3.4): `0` = EAP-AKA, `6` = EAP-AKA';
  anything else is EAP-AKA', as before. It sends the matching EAP-AKA(')-Identity request and challenge, and its SWx MAR asks
  the HSS for `EAP-AKA` (no network name, no ANID) or `EAP-AKA'`. The MAR of EAP-AKA' carries the access network identity
  twice: in the ANID AVP (code 1504, TS 29.273 8.2.2.1) and, as before, in SIP-Authentication-Context. `STA_EAP_AKA=off`
  (`sta_eap_aka` in `aaa.config`) turns type 23 off on STa. SWm is unchanged.

```
Phone ── SWu (IKEv2, EAP-AKA, IPsec) ──▶ epdg ── S2b (GTPv2-C, GTP-U) ──▶ core SMF/PGW-C, UPF
                                          │
                                          └─ SWm ──▶ aaa ◀── SWx ── core HSS
                                                         ◀── S6b ── core SMF/PGW-C
```

### STa for a TWAG (Hotspot 2.0)

The AAA serves STa (TS 29.273) on the same Diameter address as SWm, SWx and S6b, so the TWAG pair of a trusted
Wi-Fi (Hotspot 2.0) access can authenticate phones against the core's HSS and register their PDN connection through the
same AAA the S6b registration finds. `AAA_STA` and `STA_ANID` in the site file (and in the ePDG settings API) control it:

| Site key | Default | What the kit renders |
| --- | --- | --- |
| `AAA_STA` | `on` | `on`: `{apps, [swm, s6b, swx, sta]}` in `aaa.config`, so the AAA's capabilities answer also names STa. `off`: `{apps, [swm, s6b, swx]}`, as before this release. Advertising STa changes nothing for the other peers: the ePDG reads only the Result-Code of the CEA, and the core's HSS and SMF pick the application they share |
| `STA_ANID` | `WLAN` | `eap_aka_prime_network_name`: the access network identity in EAP-AKA' on STa. A phone on a trusted WLAN computes with `WLAN` (TS 24.302 6.4.2.4.5), so the AAA must use the same or every STa authentication fails its AT_MAC check. SWm (EAP-AKA, type 23, from the IKEv2 phones) has no network name and does not use it. Change it only for a TWAG that sends another identity |

| `STA_EAP_AKA` | `on` | `sta_eap_aka`: `{sta_eap_aka, true}` lets STa run EAP-AKA (type 23) next to EAP-AKA' (type 50), by the NAI's first digit (0 = EAP-AKA, 6 = EAP-AKA', anything else EAP-AKA'). iPhones document EAP types 18 and 23 for Hotspot 2.0, not 50. EAP-AKA needs no network name. `off`: EAP-AKA' only |

The same on both nodes of a pair. A bare IMSI that itself starts with 0 reads as prefix 0, so phones must send the prefix of
the EAP identity (they do). Other STa settings are in the settings API under the AAA (`diameter.sta_peer_hold_ms`,
`env.dia_sta_*`).

Peers of the AAA (it only listens; `diameter.peers` stays `[]`):

| Peer | Application | Origin-Host | Notes |
| --- | --- | --- | --- |
| ePDG | SWm | `epdg.epc...` (`SWM_IDENTITY=shared`) or `epdg-a.epc...`, `epdg-b.epc...` | `swm_peer_hold_ms` |
| TWAG node | STa | its own, one per node (for example `twag-a.<your domain>`) | `sta_peer_hold_ms`; a TWAG node must not share an Origin-Host with another node: the AAA accepts one connection per Origin-Host |
| Core HSS | SWx | the HSS's | the AAA sends it MAR and SAR |
| Core SMF/PGW-C | S6b | the SMF's | AAR/STR; for a TWAG session the SMF registers the PDN connection with the same AAA |

There is no allow list: the AAA accepts a capabilities exchange from any peer that shares an application with it (a peer
with none is refused with 5010) and tells peers apart by Origin-Host. Keep Diameter port 3868 on `AAA_IP` reachable by
the TWAG nodes and nobody else (the network is the access control). The AAA's address is the floating one, so the TWAG
nodes follow the AAA across a failover.

Known limits: for EAP-AKA' on STa the AAA sends the HSS an SWx MAR with the scheme `EAP-AKA'`, the access network identity
in the ANID AVP and in SIP-Authentication-Context, and expects CK' and IK' back. The core's HSS must support that scheme
(an HSS that only knows `EAP-AKA` answers 5006 and the phone is rejected); EAP-AKA (type 23) works with such an HSS. A RAR or ASR to a TWAG goes to the first
connected STa peer.

## Files

| File | What it is |
| --- | --- |
| `install.sh` | Builds the two images and installs the stack. Run as root from a checkout of this repository. |
| `site.env.example` | The host's settings: the two service addresses, the core's PGW-C, the PLMN and the XDP interface, and the network and pair keys below. |
| `network.sh` | The L3 host network from the site file: transit NIC, service /32s, policy routing, FRR with OSPF. |
| `pair.sh` | The HA pair: the keys, the controller (EasyCore-HA, pinned in `pair.pin`), the pair link `ha0` and the controller's configuration. |
| `backup.sh`, `restore.sh` | An age-encrypted backup of the host, and what `install.sh --restore` does with it. |
| `api.sh` | Builds and installs the management API (`easycore-epdg-api`, source in `mgmt/`): see "Management API". |
| `easycore-epdg-hostjob-guard.service.in` | The boot guard (`api.sh` installs it): reverts a management NIC, firewall or SSH access change that was never confirmed, before the network starts. |
| `tests/guard.sh`, `tests/ospf_auth.sh` | Test the owner guard and the OSPF authentication and timers rendering (no root needed). |
| `lib.sh`, `agerun.sh` | Shared helpers (site file, the hand-edit rule, age with a passphrase file). Sourced, never run. |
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
/opt/epdg/run/{epdg-log,aaa-log}/        the AAA's logs; the ePDG logs to the console (journal of epdg-main.service, docker logs), epdg-log stays empty
/var/lib/epdg/state/                     the ePDG's GTP-C restart counter
/etc/sysctl.d/90-easycore-epdg.conf      forwarding on, reverse-path filtering off
/etc/docker/daemon.json                  only when absent: Docker without iptables rules, bounded logs
/etc/systemd/system/easycore-epdg.service   single host only
/etc/default/easycore-epdg               HA pair node only (read by EasyCore-HA's units)
```

A file you edited by hand is never overwritten: `install.sh` keeps it and writes the new version next to it as
`<file>.new` (it compares with the copy it installed last, under `/opt/epdg/.base`). `install.sh --dry-run`
shows what would change and touches nothing; `install.sh --print` prints the rendered files (no root needed).

## Before you start

- Ubuntu 26.04 LTS, as root. `install.sh` installs Docker, its compose plugin and buildx when they are missing.
- The host network: the two service addresses as /32s (on a dummy interface announced into OSPF, or on a LAN
  interface), a route to the phones' Wi-Fi network with the ePDG address as source, and the core reachable.
  [Host network (L3)](#host-network-l3) sets it up from the site file; the EasyOpen5GS
  [reference lab guide](https://github.com/Easy5GCore/EasyOpen5GS/blob/main/docs/guides/reference-lab.md#9-the-epdg-vm)
  shows the same by hand. On an HA pair the two addresses float, and EasyCore-HA puts them on the active node.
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
the stack, and then waits until the ePDG's admin API answers on `http://127.0.0.1:8080/api/v1/status`. The admin API is on the loopback address on purpose: it lists subscribers, and the service address is the one the phones reach over Wi-Fi.

Check it:

```sh
systemctl status easycore-epdg
docker compose -p epdg -f /opt/epdg/compose.yml ps
curl -s http://127.0.0.1:8080/api/v1/status
```

## Host network (L3)

`network.sh` renders the host's L3 network from the site file, for a host that reaches the core over a routed
transit link with OSPF. Skip it if you set the network up yourself. Set the network keys in `/etc/epdg/site.env`
(`TRANSIT_IF`, `TRANSIT_IP`, `TRANSIT_GW`, `OSPF_IMPORT_NETS`, optionally `TRANSIT_MTU`, `OSPF_DENY_NETS`,
`SERVICE_IPS_EXTRA`, `NODE_LOOPBACK`, `WIFI_ROUTES`; see `site.env.example`), then:

```sh
deploy/network.sh --dry-run      # what would change, as a diff against the installed files
deploy/network.sh --print        # the rendered files, nothing else
sudo deploy/network.sh           # a single host
sudo deploy/network.sh --ha      # a pair node
```

It writes systemd-networkd files (`/etc/systemd/network`): a dummy `svc0` that holds the service /32s, an optional
dummy `dummy-node` with `NODE_LOOPBACK`, the transit address with its optional MTU, a second routing table (200,
default via `TRANSIT_GW`) and the rules that use it (traffic from a service /32 leaves on transit; traffic to
`OSPF_IMPORT_NETS` and to the transit network stays in the main table), and the Wi-Fi routes with `EPDG_IP` as
source. It writes `/etc/frr/frr.conf`: OSPF on the transit interface (router id = `TRANSIT_IP`, no authentication,
broadcast, priority 0), `svc0` and `dummy-node` passive, and an import filter that installs only /32s from
`OSPF_IMPORT_NETS` (never `OSPF_DENY_NETS`), with the node loopback (else `EPDG_IP`) as their source address: the ePDG
installs its ESP states with the source of its route to the phone.

- `--ha`: `svc0` holds no service /32. easycore-ha adds `EPDG_IP`, `AAA_IP` and the Wi-Fi routes on the active
  node, so the routes are left out of the transit file. `NODE_LOOPBACK` is required.
- FRR is **restarted, never reloaded**, and only when `frr.conf` or the transit configuration changed: a
  networkd reconfigure of the transit NIC makes the kernel drop zebra's nexthop groups, and only a restart brings the
  OSPF routes back. The script prints a warning first; the OSPF adjacency drops for a few seconds. Run it on
  the standby first.
- A file you edited by hand is kept and the new version is written as `<file>.new` (the same `.base` rule as
  `install.sh`). On a pair node easycore-ha adds one `ip ospf cost` line under `interface svc0` in `frr.conf`; the
  script carries it over and does not count it as an edit.
- It installs `frr` when it is missing, enables it, and sets `ospfd=yes` in `/etc/frr/daemons`.

## HA pair

An ePDG pair is two hosts with the same stack and EasyCore-HA's `easycore-ha` as controller. The two nodes share the
stack settings and the pair key; the network and pair keys of the site file differ per node (marked "per node" in
`site.env.example`). The pair link `ha0` is a WireGuard tunnel between the nodes' transit addresses; it carries the
heartbeats and the file sync and is never announced into OSPF. Nothing here starts or enables the controller or the
ePDG: every script ends by printing the next step.

In order. Node A first, then node B; "both" means the step runs on each node.

These steps are the kit's own scripts, and the management API runs every one of them (see
[Pairing by API](#pairing-by-api)): a pair can be set up, kept and dissolved with no shell on either node. The order is
the same either way.

1. **Both: the site file.** Copy `site.env.example` to `/etc/epdg/site.env` and fill in the stack keys (identical on both
   nodes) and the per-node keys. For the other node's WireGuard public key (`PEER_WG_PUBLIC_KEY`) come back after step 4.
2. **Both: the host network.** `sudo deploy/network.sh --ha`.
3. **Both: the stack.** `sudo deploy/install.sh --ha` builds the images and writes the files; it starts nothing.
4. **Both: the keys.** `sudo deploy/pair.sh keys`. On node A it makes the pair key (`/etc/epdg/ha/pair.key.pending`,
   0600) and the WireGuard key (`/etc/epdg/ha/wg.key`, 0600), and prints the WireGuard **public** key. Neither
   private value is ever printed. Node B must get the **same pair key**:
   ```sh
   # on node A (as root; the key travels over ssh and is never shown)
   cat /etc/epdg/ha/pair.key.pending | ssh root@NODE_B "/path/to/EasyCore-ePDG/deploy/pair.sh keys --pair-key-file -"
   ```
   Without ssh between the nodes, the key moves age-encrypted: on node B `pair.sh recipient` prints a one-use age public
   key (and keeps the identity, 0600, for an hour); on node A `pair.sh export-key --recipient AGE1...` prints the pair
   key encrypted to it; on node B `pair.sh import-key < that text` decrypts it (and removes the identity) and takes it as
   the pair key. Whoever carries the text learns nothing. Then run `pair.sh keys` on node B (it makes its own WireGuard
   key and prints its public key). Each node's public key goes into the other node's site file as `PEER_WG_PUBLIC_KEY`. A
   WireGuard key is never shared, and the public keys are not secret.
5. **Both: the controller.** `sudo deploy/pair.sh controller` builds `easycore-ha` at the tag and commit named in
   `deploy/pair.pin` (v0.6.0), inside a `golang` container with host networking (Docker runs without iptables rules
   here), and installs the binary to `/usr/local/bin` and the units to `/etc/systemd/system`. The build refuses a tag that
   does not point at the pinned commit. To upgrade the controller, change the pin, commit, and run this again on each
   node (restart `easycore-ha` on the standby first).
6. **Both: the configuration.** `sudo deploy/pair.sh render` writes the `ha0` networkd files (the WireGuard key is copied
   to `/etc/systemd/network/epdg-ha0.key`, readable by `systemd-network` only), `/etc/epdg/ha/epdg.yaml` (floating
   addresses, the Wi-Fi routes, the listening sockets, the file sync of the stack's files), `/etc/default/easycore-epdg`
   and `/opt/epdg/compose.ha.yml`. `--dry-run` shows the diff; `--print` prints the files.
7. **Both: the identity.** `sudo deploy/pair.sh init` runs `easycore-ha init` with the values of the site file; it writes
   `/etc/epdg/node.yaml` and `/etc/epdg/ha/pair.key` and removes the pending key file. It refuses to run on an
   initialised node without `--force`.
8. **Check.** `sudo deploy/pair.sh status` (read-only) and `easycore-ha check` on each node. The `ha0` link must show a
   handshake.
9. **Start.** On node A, then node B: `sudo systemctl enable --now easycore-ha.service`. A becomes active (it holds the
   floating addresses and runs the stack), B copies the stack's files and the images from A and stays standby. Install
   node A first: its certificate reaches node B through the file sync, so both present the same one.

Allow UDP `WG_PORT` between the transit addresses, and the controller's ports on the pair link
(`packaging/epdg/README.md` in EasyCore-HA lists them). `--dry-run` works on every `pair.sh` command.

### Per-node identity (S2b and SWm)

By default the pair has one identity: S2b GTP-C and GTP-U from `EPDG_IP` and one SWm Origin-Host. Two site keys give
each node its own; set the same value on both nodes, and only once both run this release (an older kit refuses an
unknown site key).

| Site key | Default | What the kit renders |
| --- | --- | --- |
| `S2B_SOURCE` | `service` | `node` on a pair: `gtp.s2b_from_node: true` and `gtp.hold_address: EPDG_IP` in the synced `epdg.yaml`, so each node's ePDG uses its own `NODE_LOOPBACK` for S2b and keeps UDP 2123/2152 on `EPDG_IP` bound (what arrives is discarded); and `restart_counter: ""` in the controller's `/etc/epdg/ha/epdg.yaml`, so each node keeps its own GTP Restart Counter (it is its own GTP peer). On a single node: `local_gtpc`/`local_gtpu` = `NODE_LOOPBACK` |
| `SWM_IDENTITY` | `shared` | `node` (a pair only): `swm.origin_host_per_node: true`, Origin-Host `epdg-a.epc...` and `epdg-b.epc...` |

On a pair node the synced `epdg.yaml` always carries `epdg.nodes: "a=<A loopback> b=<B loopback>"` (from
`NODE_LOOPBACK`, `PEER_LOOPBACK` and `NODE_ID`; the same on both nodes), and each ePDG finds its own entry by the
address on its host. `GET /api/v1/status` (`identity`) shows what it resolved. `local_gtpc`, `local_gtpu` and the
controller's listener checks stay on `EPDG_IP`, so every mix of old and new daemon, file and controller configuration
stays healthy: an old daemon ignores the new keys and uses `EPDG_IP`; a new daemon on node addresses still holds
`EPDG_IP`'s GTP ports for the checks, but only once its real S2b and GTP-U sockets are up.

Switching a live pair to node addresses, with no drop beyond one ordinary Make Active (at a quiet moment):

1. **The core first.** The core must accept S2b from the node addresses: in the EasyOpen5GS plan set
   `ims.epdg_nodes` to the two node loopbacks and deploy the core (its firewall sets and DNS ACL take the union with
   the ePDG service address; nothing else changes). With the SMF's S2b options of the active-active work
   (`replace_cross_peer`, `peer_restart_cleanup`, `path_failure_hold`), enable them too.
2. **The active node, then the standby.** Set `S2B_SOURCE=node` (and `SWM_IDENTITY=node` if wanted) in the site file
   (`PUT /api/v1/settings`) and apply with no restart (`POST /api/v1/settings/apply` with `"restart": []`). The active
   node first: its `epdg.yaml` is the one the file sync copies, so the standby's own render then matches it. The
   active ePDG keeps running with what it read at start (S2b on `EPDG_IP`); its controller is stale (`config`) and is not
   restarted while active. The standby's controller is restarted by the API within 15 s.
3. **Check the standby:** `GET /api/v1/ha` shows no `stale_reason`, and its `epdg.yaml` has `s2b_from_node: true`.
4. **Make Active** to the standby. Its ePDG starts with S2b on its own loopback (`GET /api/v1/status` `identity`:
   `s2b_local_gtpc` = its `NODE_LOOPBACK`, `gtpc_hold_address` = `EPDG_IP`); the phones re-attach through it as on
   any switchover. The old active node is now the standby; its controller refreshes within 15 s.
5. Later switchovers each start the ePDG on that node's own address.

Back to the service address: the same steps with `S2B_SOURCE=service` (the controller's checks never change, so either
order of daemon and controller is healthy).

### Dual-active (buckets)

By default one node of the pair serves the ePDG and the other waits (`EPDG_MODE=active-standby`). In `dual-active` the
ePDG serves on **both** nodes. The phones' SWu address is split into K **buckets**: K /32s (`SWU_BUCKETS`, 2 to 16, an
even number, the first is `EPDG_IP`), each held by exactly one node at a time and announced into OSPF by it. The core's DNS
answers every bucket, so phones spread over both nodes, and a node that fails hands its buckets to the other. The AAA
(`AAA_IP`, `epdg-aaa`) stays active-standby under the same controller: the node that runs it is the **control** node, and
Make Active still moves only that role.

| Site key | Default | What the kit renders |
| --- | --- | --- |
| `EPDG_MODE` | `active-standby` | `dual-active`: the controller's `/etc/epdg/ha/epdg.yaml` gets `mode: dual-active` and a `buckets` section (the addresses with their preferred node, the `epdg-serve.service` listeners on every bucket, UDP 500 and 4500, the node loopback on 2123 and 2152, the Wi-Fi routes without `src`); `/etc/default/easycore-epdg` names both overrides in either mode (`EPDG_COMPOSE_HA=/opt/epdg/compose.ha.yml`, `EPDG_COMPOSE_AA=/opt/epdg/compose.aa.yml`, both installed from the controller's packaging; the file sync copies it to a peer that may run the other mode); `network.sh` makes the dummy links `swu0`..`swu<K-1>` with their passive OSPF stanzas. Needs `S2B_SOURCE=node`, `SWM_IDENTITY=node`, `SWU_BUCKETS` and a pair |
| `SWU_BUCKETS` | (empty) | The bucket addresses. Set (in either mode), the ePDG's `ikev2.listen_addrs` lists them: IKE listens on every one |
| `SWU_PREFERRED` | `a b a b ...` | The node that takes each bucket by default, one of `a` or `b` per bucket |

**Load balancing, status and history.** A call runs on the node that holds the phone's tunnel, and the tunnel lands on the
node that holds the SWu address the phone connected to. So weighting acts **when a phone attaches** (which addresses each
node holds now), never on a call in progress; a bucket never moves while calls are up on it unless an operator forces it.

| Site key | Default | Meaning |
| --- | --- | --- |
| `SWU_WEIGHT_A`, `SWU_WEIGHT_B` | 50, 50 | 0 to 100, not both 0. The preferred split of the buckets: node A prefers round(K x A / (A + B)), at least one for each node with a weight, none for a weight of 0 (that node is emptied by hand-back). The buckets alternate between the nodes within the split, so both get low indexes (50/50 of 4: `a b a b`; 75/25 of 4: `a b a a`; 100/0: `a a a a`). `SWU_PREFERRED`, when set, overrides the computed split |
| `BUCKET_AUTO_HANDBACK` | `on` | `off`: buckets stay where a failover left them until an operator hands them back |
| `BUCKET_HOLD_DOWN` | `10m` | 1m to 24h: how long a preferred node waits before it takes a bucket back |
| `BUCKET_MAX_MOVES` | 6 | 1 to 100: moves per 10 minutes across the pair (a forced move is not counted) |
| `CALL_QUIET_SEC`, `CALL_RTP_BPS` | 30, 8000 | A tunnel is call-free when no media above that rate (bytes per second) passed in that many seconds |

They render into the controller's `buckets:` section (`weights`, `auto_handback`, `hold_down`, `max_moves_per_10m`,
`call_free`). A `POST /api/v1/settings/apply` that changes **only** these keys (and `SWU_PREFERRED`) on a dual-active node renders the
controller's file again and runs `easycore-ha buckets reload`: nothing restarts, no network file is touched, no 120 s confirm.
Any other key in the same apply is the ordinary apply. History: `GET /api/v1/buckets/events?after=&limit=` is the controller's
feed (`bucket_adopt`, `bucket_release`, `bucket_move`, `conflict`, `pinned`, `weight_change`) and `GET /api/v1/epdg/events?after=&limit=`
is the daemon's (`tunnel_up`, `tunnel_down`, `call_start`, `call_end`); both are `{boot_id, next, events}`, read with `after=<next>`
and not audited. On an active-standby node `GET /api/v1/buckets` answers `{"mode":"active-standby"}`.

In dual-active `epdg-serve.service` is the serving unit and the bucket manager is its only starter: `install.sh --ha` and
`pair.sh render` disable `epdg-main.service` (and stop it, except on the node that is the active one, where it runs until Make
Active moves the control role; the controller is restarted there after that); back in active-standby they disable
`epdg-serve.service` and leave `epdg-main.service` as before. The controller's `serving.reads` lists what restarts the
serving daemon drained when the file sync changes it (`/etc/default/easycore-epdg`, `compose.yml`, `compose.aa.yml`, the
certificates; not the AAA's files). The node firewall's base rules open UDP 7847 (the bucket manager's peer channel) from the
two pair-link addresses only. `settings/apply` with `restart: ["epdg"]` restarts this node's serving daemon, drained
(`easycore-ha serve restart -node <this node>`); EasyManager applies on each node in turn.

In dual-active the ePDG's own `epdg.yaml` names this node's own address: `swm.local_addr` is `NODE_LOOPBACK` (S2b is on it too,
`S2B_SOURCE=node`), `gtp.hold_address` and the transitional admin listener on `EPDG_IP` are off (the hold sockets have no
`IP_FREEBIND`, and `EPDG_IP` is not local on the node without bucket 0), and the file is not synced between the nodes (each renders its own;
apply on both). The node firewall's base rules keep TCP 3868 open to every source, so SWm from both node loopbacks reaches the AAA.

`active-standby` renders exactly what it rendered before this mode existed (`deploy/tests/as_golden.sh` proves it).
A bucket's /32 is never configured by the kit: the controller adds it on the node that holds it, and the kit only keeps the
`swu<i>` links, their FRR stanzas (the controller's `ip ospf cost` lines on them are carried over by `network.sh` as svc0's
is) and the routing-policy rules that send the buckets' traffic out of the transit NIC.

**What the management API gives** (owner token, audited; the answers are the controller's, `easycore-ha buckets -json`
and `easycore-ha bucket ... -json`, unchanged):

| Call | What |
| --- | --- |
| `GET /api/v1/buckets` | (`{"mode":"active-standby"}` when the node is not dual-active) Mode, term, per-node serving state, every bucket (holder, state, sessions, calls, last move). `GET /api/v1/status` and `/ha` carry `mode`, and in dual-active `buckets` |
| `POST /api/v1/buckets/move {"address","to","force"}` | One bucket to node `a` or `b`; refused (409 `buckets.refused`, the controller's reason and `skipped_calls` in `result`) while calls are up, unless `force` |
| `POST /api/v1/buckets/drain {"node","force"}`, `/undrain {"node"}` | All of a node's buckets to the peer (the node keeps serving, takes none), and back |
| `POST /api/v1/buckets/handback`, `/rebalance` | Preferred holders take their buckets back now (call-free), ignoring the hold-down |
| `POST /api/v1/epdg/restart {"node":"a\|b\|both","force"}` | A job. Dual-active: the drained restart of the serving daemon (`easycore-ha serve restart`), the nodes one after the other. Active-standby: today's restart of the ePDG unit on this node |
| `GET /api/v1/epdg/swu-addresses`, `POST .../{addr}/accept {"accept"}`, `POST .../{addr}/release {"cause","skip_calls",...}` | The daemon's per-address view and operations, forwarded unchanged (`skip_calls` is sent explicitly, true when you leave it out). Audited |
| `GET /api/v1/certs/{ca.crt\|epdg.crt}/pem` | The PEM of the CA or the ePDG's IKE certificate (certificate blocks only; never a key) |
| `POST /api/v1/ha/mode {"mode","confirm":true,"values","restart_controller","force"}` | This node's step of the mode switch below, as a job. 409 `ha.mode_needs_manager` unless an EasyManager owns this node |

`POST /api/v1/settings/apply` with `"restart": ["epdg"]` in dual-active is the drained restart of both nodes
(`easycore-ha serve restart -node both`), not a plain restart; EasyManager applies on each node in turn. `POST /api/v1/upgrade` in dual-active drains this node's buckets first (the upgrade is
refused while calls are up on them, unless `"force": true`), upgrades as usual, and undrains; a failed upgrade leaves the node
drained (undrain it by hand once it is fixed). The control role's rules are unchanged (active first, Make Active, then the other).

**Switching a live pair to dual-active** (a quiet moment; both nodes run a kit and a controller of v0.6.0-aa.2 or newer,
`deploy/pair.pin` raised and `pair.sh controller` run on both; the core's plan not yet changed). The two modes interoperate: the
HA identity covers the same addresses in both ({`AAA_IP`, `EPDG_IP` (bucket 0), extras}), so a dual-active node pairs with an
active-standby one and Make Active works between them; the heartbeat carries the mode (`peer.mode`, a `pair-mode` warning while they
differ). EasyManager runs it as a job; every mode change is `POST /api/v1/ha/mode` on the **control standby only** (this call is
refused on the active node, in both directions: Make Active to the peer first). Each call renders (`network.sh --ha`,
`install.sh --ha`, `pair.sh render`, which also settles the units) and then restarts the controller. S is the control standby,
X its active node:

1. **S to dual-active.** `POST /api/v1/ha/mode {"mode":"dual-active","confirm":true,"values":{"S2B_SOURCE":"node","SWM_IDENTITY":"node","SWU_BUCKETS":"..."}}`
   (the values only if the site file lacks them). Check `GET /api/v1/buckets` on S: serving ready, `peer_mode` active-standby,
   `bucket0_follows_control` true, bucket 0 not held by S.
2. **Make Active** from X to S (`POST /api/v1/ha/switchover` on X, once X shows its peer standby, eligible, caught up and
   `identity_ok`). S is then active and holds bucket 0 (`EPDG_IP`); X is standby.
3. **X to dual-active:** the same `POST /api/v1/ha/mode` on X (about 35 s after step 2, once S holds every bucket). Check both
   nodes: `peer_mode` dual-active, `bucket0_follows_control` false.
4. `POST /api/v1/buckets/handback`: the preferred split (or after the hold-down).
5. **The core.** In the packet core's plan set `ims.epdg_swu` to the bucket addresses and deploy: DNS now answers every one.

**Rollback** to active-standby (X the control role's active node, S its standby):

1. Core: empty `ims.epdg_swu` and deploy; wait the DNS TTL and the phones' cache.
2. `POST /api/v1/buckets/drain {"node":"<S>"}`: S holds nothing, X holds every bucket.
3. On S: `POST /api/v1/ha/mode {"mode":"active-standby","confirm":true}`. It first runs `easycore-ha buckets retire -json` (the
   node releases its buckets, stops serving, removes the guard table and the bucket routes; refused with calls on them unless
   `force`; refused on the active node), then writes the site, renders, settles the units and restarts the controller. A node
   that still holds a bucket refuses before that unless `force`.
4. Make Active from X to S.
5. On X (now standby): the same call with `"force": true` (`buckets retire -force`).

A rollback of a failed switch is the reverse order; a dual-active render is undone with a forced active-standby render on a
standby. While the pair is mixed, the dual-active node serves `EPDG_IP` only while its serving ePDG is up.

`compose.aa.yml` stays on the node after a rollback; it is not read in active-standby. A hand edit of any rendered file
here (`compose.aa.yml`, `10-swu<i>.network`, the controller's `epdg.yaml`) is kept like every other: a re-render writes the
new version next to it as `<file>.new` (`GET /api/v1/files`, `POST /api/v1/settings/kept/...`).

### Pairing by API

Every step above has a call on the [management API](#management-api), run by the same scripts. EasyManager's
`POST /api/v1/cluster/pairs/epdg/bootstrap` follows this order for two nodes it owns as single ePDGs; by hand:

| Step | Call (owner token) |
| --- | --- |
| 1, 7 the site file | `PUT /api/v1/settings` (NODE_ID, NODE_LOOPBACK, LINK_IP, UPSTREAM_RID, WG_PORT, PEER_*), `PEER_WG_PUBLIC_KEY` when both nodes have their keys |
| 2, 3, 6 host network, stack, `render` | `POST /api/v1/settings/apply`, then `/settings/confirm`. A single node's own unit (`easycore-epdg.service`) is stopped and disabled first: `POST /services/easycore-epdg.service/stop` and `/disable` |
| 4 the pair key | node B: `GET /api/v1/ha/pair/recipient` (`pair.sh recipient`); node A: `POST /api/v1/ha/pair/keys {"recipient": "age1..."}` (`pair.sh keys`, then `export-key`) returns `bundle` and A's `wg_public_key`; node B: `POST /api/v1/ha/pair/key {"bundle": "..."}` (`pair.sh import-key`). `wg_public_key` is also in `GET /api/v1/ha` |
| 5 the controller | `POST /api/v1/ha/controller {"rebuild": false}` (job: `pair.sh controller`) |
| 7 the identity | `POST /api/v1/ha/init {"force": false}` (job: `pair.sh init`) |
| 8 check | `GET /api/v1/ha` (`check.ok`) |
| 9 start | `POST /api/v1/services/easycore-ha.service/enable` and `/start` (or `enable` with `{"now": true}`), node A first |

Later: `POST /api/v1/ha/reseed` asks the controller for the standby's re-seed. **Rekey**: on one node
`POST /ha/pair/keys {"recipient", "rotate": true}` makes a new pending pair key (`pair.sh keys --rotate`) and returns it
encrypted; on the other `POST /ha/pair/key {"bundle", "rotate": true}` takes it as pending; then on each node, standby
first, `POST /ha/rekey {"restart": true}` (job: `pair.sh init --force`, then restart `easycore-ha`). The switchover key
changes with the pair key: read it again (`GET /ha/switchover-key`) and give it to the core. **Leave**:
`POST /ha/leave {"acknowledge": true}` dissolves the pair on this node (`pair.sh leave`: stops and disables the controller
and the stack's units, takes `ha0` down, keeps the identity under `/etc/epdg/ha.left-TIME`), clears the pair keys from the
site file, and runs `network.sh` and `install.sh` as a single host. It is refused (409 `ha.peer_heard`) while the peer's
controller is heard, because both nodes would announce the same /32: stop the peer's `easycore-ha` first.

The installed files and what they are:

```
/etc/epdg/site.env                       the settings (per node keys differ)
/etc/epdg/ha/pair.key(.pending)          the pair key: the same on both nodes
/etc/epdg/ha/wg.key, wg.pub              this node's WireGuard key (0600) and its public key
/etc/epdg/ha/epdg.yaml                   the controller's configuration (the same on both nodes)
/etc/epdg/node.yaml                      this node's identity (easycore-ha init)
/etc/systemd/network/05-epdg-ha0.*       the pair link; epdg-ha0.key is the WireGuard key's copy for networkd
/usr/local/bin/easycore-ha, /etc/systemd/system/{easycore-ha.service,epdg-aaa.service,epdg-main.service,
                                  epdg-ha-active.target,epdgha.slice}   the controller
/var/lib/easycore-epdg-kit/              the controller build, kept for the next node
```

### Taking over a host set up by hand

On a host whose network or pair files were written by hand (or by your own scripts), the kit keeps every
file it did not write and puts its version next to it as `<file>.new`. Once `--dry-run` shows that the
differences are the ones you expect, take the files over with `--adopt`: each is replaced by the kit's
version and the old one is kept as `<file>.pre-kit`. From then on the kit manages them, and a later hand
edit is kept as usual. Adopt the standby first, make it active, then adopt the other node.

```sh
sudo deploy/network.sh --ha --dry-run      # read the differences
sudo deploy/network.sh --ha --adopt        # restarts FRR if frr.conf changes
sudo deploy/pair.sh render --adopt
```

## Backup and restore

```sh
sudo deploy/backup.sh --passphrase-file /root/backup.pass /root/epdg-a.age     # or: --recipient age1...
sudo deploy/install.sh [--ha] --restore /root/epdg-a.age --passphrase-file /root/backup.pass
```

`backup.sh` writes one age-encrypted tar (0600; `age` comes from apt, installed like Docker). It holds the site file,
`/opt/epdg/certs`, the rendered configs (`/opt/epdg/epdg`, `/opt/epdg/aaa`, the compose files and the `.base` copies),
`/etc/epdg/ha` (the HA configuration, the pair key and the WireGuard key), `/etc/epdg/node.yaml`, the networkd copy of
the WireGuard key, the management API's own files in `/etc/easycore-epdg` (`owner.json` with the hash of the owner token,
`api.env`, the API's TLS key and certificate: a restored node keeps its owner and its pin, so EasyManager still reaches it
with the token it holds; an open owner code or preseed is never saved), and a `manifest.json` with the kit commit, the image tags, the AAA pin, the controller tag, the
host name, the node letter, the time, and the sha256, mode and owner of every file. It holds private keys: keep it
off the host. Encrypt with a passphrase file (first line) or to one or more age public keys (`--recipient`); decrypt
with `--passphrase-file` or `--identity KEYFILE`. There is no unencrypted backup.

`install.sh --restore FILE`:

1. decrypts it, checks the manifest, **every sha256** and that the archive holds nothing else; one wrong byte stops it;
2. refuses a backup of the other node letter unless `--force`. This host's letter is `--node a|b`, else its
   `node.yaml`, else its site file; a fresh host has none and takes the backup's;
3. puts the files back under the hand-edit rule: a file you edited since the last install is kept and the backup's
   version is written as `<file>.new`; the `.base` copies come back with their files, so edits made on the old
   host stay edits. A key, a certificate or the owner record already on the host is never replaced (the backup's is `<file>.new`);
4. runs the normal install (builds the images at the current checkout, so the image tags can differ from the backup's),
   and for a pair node prints the next steps. A backup of a pair node restores as `--ha` and starts nothing.

`--dry-run` with `--restore` decrypts, verifies and lists what would be written, and writes nothing. To replace a
failed pair node: install the OS, clone this repository, restore the backup of that node, then
`deploy/network.sh --ha`, `deploy/pair.sh controller`, `deploy/pair.sh render` and enable `easycore-ha.service`;
`init` is not needed, because `node.yaml` and the pair key came back. Back up each node separately, after any change
of the site file, the certificates or the pair.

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

**What the upgrade does by itself on a pair node** (the API's upgrade job, and so EasyManager's): after `install.sh --ha`
and `pair.sh controller` it runs `pair.sh render`, which rewrites the controller's `/etc/epdg/ha/epdg.yaml`, the
`ha0` files, `/etc/default/easycore-epdg` and `compose.ha.yml` only where they differ (an unchanged file is not touched,
`networkctl reload` runs only when a network file changed, and a hand-edited file is kept with a `.new` next to it). The
controller keeps what it read at start, so `GET /api/v1/ha` reports it as stale, with `controller.stale_reason`:
`binary` (the installed binary was replaced) or `config` (`/etc/epdg/ha/epdg.yaml` was written after the process
started). A stale controller is restarted by the API on a standby node within 15 seconds, never on the active one.

This release adds per-node identity (see [Per-node identity](#per-node-identity-s2b-and-swm)): every new `epdg.yaml` key
is in a section an older daemon reads and ignores (only an unknown section stops it), and with the site keys at their
defaults the ePDG behaves as before (S2b and SWm identity unchanged; `epdg.nodes` alone changes nothing). The SWm
Origin-State-Id is now fixed per process; the new AAA image (patch `0002`) uses it to tell an ePDG restart from a
reconnect. Set the new site keys only after both nodes are upgraded.

The admin API moved to the loopback address in one release, and an upgrade runs across mixed versions (the active node
keeps its old daemon until Make Active; a node's controller still has the old `/etc/epdg/ha/epdg.yaml` until it is
restarted as a standby). So that every combination stays healthy, this release is **transitional**: the daemon keeps a
second admin API listener on the service address (`api.legacy_listen_address: EPDG_IP`) that serves only connections
whose source is an address of this host, and closes every other connection before reading a byte (phones and other
hosts get nothing). An old controller (status check on the service address) and an old management API keep working
against a new daemon; a new management API follows a daemon that started before the move (it tries the configured
address first, then the service address, and remembers the one that answered for 10 seconds). The controller's
refreshed configuration (loopback `status_url`) takes effect the next time the node is the standby, which EasyManager's
upgrade order guarantees for both nodes. The legacy listener and the fallback are removed in a later release.

### Offline: the release bundle

A node that cannot reach the internet upgrades from a **release bundle**. Build it from a clean checkout with
`make bundle` (`tools/make-bundle.sh --help`; needs Docker): one tarball with the kit as a git bundle of `HEAD`, the two
`docker save` images under the tags `install.sh` looks for, `easycore-epdg-api`, optionally the controller
(`--ha-dist DIR`, what `pair.sh controller` builds) and `release.json`, the manifest in EasyCore-HA's release format
(product `easycore-epdg`, version `<VERSION>+easycore.<rev12>`, the full commit, every file with its sha256).
`--sign-key FILE` adds `release.sig`, an ed25519 signature of the manifest.

On the node: `POST /api/v1/releases` (the tarball as the body, `X-Release-SHA256` to pin an unsigned bundle) verifies it
against the keys in `/etc/easycore-epdg/release-keys.d` (or the pin), refuses a tampered file, and stages it under
`/var/lib/easycore-epdg-api/releases/<version>`; `GET /api/v1/releases` lists and `DELETE /api/v1/releases/{version}`
deletes. Then `POST /api/v1/upgrade {"release": "<version>"}` runs the documented upgrade from it, as one job: the tree
is hashed again, the checkout is fetched from the bundle's `kit.bundle` and must be the manifest's commit, the images are
`docker load`ed (so `install.sh` builds nothing), then `install.sh`, `pair.sh controller --from <bundle>/ha` and
`pair.sh render` on a pair node, and the API is reinstalled detached with `api.sh install --binary` (the job record
survives the API's restart). A running `easycore-ha` keeps its old binary until it restarts, and the API sees that: `GET /api/v1/ha`
and `GET /api/v1/status` carry `controller: {running_version, installed_version, stale}` (stale: the process runs a
binary that was replaced on disk; `running_version` is only given when it is the installed one). A stale controller
on a standby node is restarted by the API itself, once per stale process, with an audit entry
`restart_controller.auto`. It never restarts the controller on the active node: that node's stale controller is
refreshed by the same check the next time it is the standby, with no manual step. `POST /api/v1/ha/restart-controller`
(a job; refused on the active node) does the same restart on demand, which EasyManager calls on the old active node
after the switchover.

## Certificates

Phones authenticate with EAP-AKA and do not check the ePDG's certificate, but the ePDG does not start without one,
and TS 33.402 8.2.4.3 needs `keyUsage digitalSignature` on it. `gen-certs.sh` makes a private CA and a certificate
for `epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org` once. To use your own, put `ca.crt`, `epdg.crt` and
`epdg.key` in `/opt/epdg/certs` before the first install. Later, the owner installs its own with
`PUT /api/v1/certs` (`{"ca", "certificate", "key", "confirm": true}`): the pair and the chain to the CA are checked, the
digital-signature key usage is required, the old files are kept in `/opt/epdg/certs.bak-<time>` and the ePDG restarts.

## Management API

`easycore-epdg-api` is the door EasyManager owns this ePDG through, the same way it owns the packet core and EasyIMS.
`install.sh` installs it (`deploy/api.sh install`; skip it with `--no-api`): a Go daemon built from `mgmt/`, a systemd
service (`easycore-epdg-api.service`), HTTPS on the management address (`MGMT_IP`, port 8443) with a self-signed
certificate made at install. It runs as root, because it drives this kit's scripts; it answers nobody but the owner.
There are no users and no web UI. `deploy/api.sh status` shows the service, the certificate fingerprint and the owner.

**The API's own certificate and key.** The certificate (self-signed, 3650 days) belongs to the API, not to the ePDG's
IKEv2 side. EasyManager pins the node's **key** (SPKI, `spki` in `GET /api/v1/owner/nodes`), not just the certificate,
so signing the certificate again keeps the pin: `sudo deploy/api.sh install --new-cert` signs the **same key** again
(`--new-key` makes a new key, which the owner must pin again). To change the key without a root shell and without losing
the owner, in two steps over the old, trusted connection: `POST /api/v1/tls/stage` makes the next key and certificate
(`source` issue, or upload with `certificate` and `key`) and shows `next_spki` (also in `GET /api/v1/owner/nodes`); the
owner records it and acknowledges it with `POST /api/v1/owner/pins/ack {"spki"}`; `POST /api/v1/tls/activate {"spki"}`
serves it, refused with `409 tls.not_acknowledged` before the acknowledgement unless `"force": true` (then the owner
stops trusting the node until it pins it again, and the answer says so). `GET /api/v1/tls` shows what is served and
staged; `DELETE /api/v1/tls/stage` drops a stage. The old key is refused by the owner once it has seen the new one served.
EasyManager does all of this in one call: `POST /api/v1/cluster/pins/roll {"node": "epdg-a", "activate": true}`.

**Claim it** (the node shows a one-use code, EasyManager claims with it, the protocol is EasyCore-HA's `ownerclaim`):

```sh
sudo deploy/api.sh status                  # note the certificate fingerprint (SHA-256)
sudo easycore-epdg-api owner-code          # the code, valid 1 hour, one use
```

The code names the node's management address and its certificate fingerprint. In EasyManager, **Adopt and Own**, ePDG:
**Take Ownership of Node A** (or B) and paste that node's code; compare the fingerprint EasyManager shows with the one
`api.sh status` printed. By API: `POST /api/v1/cluster/own` on EasyManager with
`{"product": "epdg", "node": "a", "code": "eepdg-owner1:..."}`. **Each node of a pair is claimed with its own code** (no
owner record is copied between the nodes: a claim on one node never depends on the other being up). A pair is owned
when both are; with one it is "Partly Owned". A single ePDG is claimed as node `a` and reads "Owned".

The code is made on the node only, by design: as root (`easycore-epdg-api owner-code`, or `owner-code -json` for
`{"code", "expires", "address", "fingerprint"}`), which asks the running API through its **root socket**
(`/run/easycore-epdg-api/local.sock`, 0600 in a 0700 directory, only the owner-code and health routes; the CLI makes the
code itself when the API is not running), or with `POST /api/v1/owner/code` from the node itself (any other caller gets
`403 owner.local`). Where the hypervisor's guest agent runs, its API runs `easycore-epdg-api owner-code -json` as root
without SSH.

**Claim at birth.** A node EasyManager creates needs no code read out: `install.sh --owner-preseed FILE` puts the owner
preseed EasyManager made for it (`/etc/easycore-epdg/owner-preseed.json`, root, 0600) where the API reads it, and shreds
FILE. The preseed holds only a verifier of a secret EasyManager keeps (the node never holds the secret), the manager's
name and URL, the addresses the claim must come from (the API refuses others, 403 `owner.caller`) and an expiry (2 hours
at most). On its first start the API turns it into the node's offer, bound to the certificate it has just made, and
shreds the preseed and cloud-init's copies of the user data (`/var/lib/cloud/instance/user-data.txt*`). EasyManager claims
with the secret and learns the node's pin from the authenticated hello reply (EasyCore-HA `ownerclaim`, preseed mode).

The owner record is `/etc/easycore-epdg/owner.json` (root, 0600): the manager's name and URL, its certificate
fingerprint, its node list, and the SHA-256 of the owner token. The token is never stored on the node.

**While an owner exists** the scripts that change the host (`install.sh`, `network.sh`, `pair.sh keys|controller|render|init|recipient|import-key|leave`,
and so `install.sh --restore`) refuse with "Managed by EasyManager <name> (<url>). Make this change there, or run with
`--release-owner` as root to take the ePDG back." Read-only runs (`--dry-run`, `--print`, `pair.sh status`) and
`backup.sh` are never blocked. The API runs the scripts with `EASYCORE_MANAGED_BY=easymanager`, which the guard accepts.
This is a guard against mistakes, not a security boundary: root can always release the owner, with `--release-owner`
or `easycore-epdg-api owner-release` (audited to syslog and the API's audit log). Run `deploy/tests/guard.sh` to test it. The other shell tests: `preseed.sh` (`--owner-preseed`), `pair_keys.sh` (the pair key transport; needs root, age, openssl, jq) and `backup_owner.sh` (a restore keeps the owner; throw-away containers only).

**What the API does** (every call needs the owner token; every write is audited to `/var/log/easycore-epdg/api-audit.jsonl`
and syslog, runs one at a time as a job, and `GET /api/v1/jobs/{id}` has its log tail):

| Call | What |
| --- | --- |
| `GET /api/v1/status`, `/version` | Node, pair role, `easycore-ha` status, units, the stack's own admin API (127.0.0.1:8080), kit commit, owner |
| `GET`, `PUT /api/v1/settings` | The whole site file as a typed model, validated; changes are written in place (comments stay). A key edited by hand since the API's last write is never changed unless `accept_hand_edits` is sent |
| `POST /api/v1/settings/apply`, `/confirm`, `/revert` | Runs `network.sh`, `install.sh` and `pair.sh render` in the managed mode, as a job (`dry_run` shows the diff). A network change arms a 120 s confirm: without `confirm`, the previous settings come back. `"network": true` re-runs `network.sh` although no network key changed, to apply what a kit update renders differently (for example an FRR timer); FRR restarts only when `frr.conf` changes, and there is nothing to confirm. On a dual-active pair node a network change (`network.sh --dry-run` shows a file that differs) is drained: the node's buckets move to the peer first (call-free; `"force": true` drains although calls are up), FRR restarts, and the node is undrained and its buckets handed back, so the peer never takes them as unrouted while the OSPF adjacency is down. Files the kit kept (`<file>.new`) are reported |
| `GET`, `PUT /api/v1/settings/epdg` and `/settings/aaa` | Every key of the ePDG's own configuration (`epdg.yaml`, all 61 keys the program reads) and of the AAA's (`aaa.config`: the template's keys, the lager keys, and the per-application `env.dia_*` keys the AAA reads that the template does not write; they are added to its environment on merge; tests fail when either catalogue drifts from the source) as a typed model: the effective value, the kit's default, an overridden flag, help, ranges. `PUT` validates (the ePDG's own rules) and writes only the changes, as overrides in `/etc/epdg/epdg.overrides.yaml` and `/etc/epdg/aaa.overrides.config`. `install.sh` merges them into the rendered files on every render (`easycore-epdg-api merge-overrides`), so an upgrade or a re-render never loses a setting; `backup.sh` saves them. Apply with `POST /settings/apply` and `"restart": ["epdg","aaa"]`: on a pair the active node's unit restarts, the standby only gets the files. Applying restarts the ePDG: connected Wi-Fi Calling phones reconnect |
| `GET /api/v1/files`, `GET`, `PUT /api/v1/files/{path}` | The files the kit wrote (everything with a copy under `/opt/epdg/.base`, plus `/etc/docker/daemon.json` and `/etc/frr/daemons`): path, kind, sha256, state (`in_sync`, `hand_edited`, `untracked`, `missing`) and `new_pending`. `GET {path}` returns the text (OSPF keys masked), the base and the kept `.new`. `PUT` hand edits only `epdg.yaml`, `aaa.config`, `compose.yml`, `compose.ha.yml` and `/etc/epdg/ha/epdg.yaml` (validated like the overrides; `hash` refuses a stale write): the file then differs from its base, so a re-render keeps it. Network files, units, FRR and sysctl are read only: their change would skip the 120 s confirm. Restart the service for an edit to take effect |
| `POST /api/v1/settings/kept/{path}` | Resolves a kept `<file>.new`: `{"action":"adopt"}` installs the kit's new version (the hand edit is lost, the base follows) on the editable files, `{"action":"discard"}` removes the `.new` and keeps the hand edit on any managed file |
| `GET /api/v1/epdg/{health,status,clients,clients/IMSI,clients/IMSI/diag,sessions,sessions/IMSI,stats,stats/bpf,stats/gtpu,stats/ipsec,metrics}` | The ePDG's admin API on this node's loopback address, forwarded (GET only, strict path allowlist, IMSI is 5 to 15 digits; `unknown-spi` is the ring of requests for IKE SAs the ePDG has no state for). 503 on the standby or when the stack is down |
| `POST /api/v1/epdg/clients/{imsi}/release` | Releases every tunnel of a subscriber: S2b Delete Session, SWm STR, and an IKE Delete to the phone. Body `{"cause": "reactivation" \| "none"}`; `reactivation` (the default) adds REACTIVATION_REQUESTED_CAUSE (TS 24.302 8.1.2.3) so the phone sets the tunnel up again at once. Waits up to 10 s behind a DPD or MOBIKE request of the ePDG's own. Owner token, audited as `epdg.release`; the answer is the daemon's (`released` per tunnel). EasyManager reaches it through `/api/v1/epdg/{a\|b}/api/v1/epdg/clients/{imsi}/release` |
| `GET /api/v1/system/...`, `/logs/...` | The operating system of the node, all under the owner token: see [OS settings](#os-settings) |
| `GET /api/v1/diag`, `POST /diag/{ping,traceroute,dig,port,dump,sockets,journal,capture}`, `GET /diag/jobs[/{id}]`, `GET`, `DELETE /diag/captures/{id}`, `POST /support/bundle`, `GET`, `DELETE /support/bundle/{id}` | Troubleshooting with no shell: bounded ping, traceroute or mtr, dig, TCP/UDP port check, `ip` and `ss` dumps, journal reads of the kit's units, a capped tcpdump capture (one at a time, 120 s, 64 MiB), and a support bundle (a tar.gz with a manifest: versions, unit status, journals, configuration with secrets masked, HA state, network, disk). The same endpoints and job shape as the packet core, EasyIMS and EasyDNS (shared EasyCore-HA `diag` package). Captures and bundles are audited on start, download and delete |
| `GET /api/v1/services`, `GET /services/{name}`, `POST /services/{name}/restart`, `GET /logs`, `GET /logs/files/{build,audit}` | The kit's systemd units and compose containers; restart only those; journald and container logs |
| `GET /api/v1/alerts/active` | This node's own alerts, worked out on each call, in the shape EasyIMS, EasyOpen5GS and EasyDNS answer (`rule`, `key`, `title`, `detail`, `severity`, `since`, `firing`, `last_sent`, `rule_title`; `firing` is always true). Rules: `container_down` (the `aaa` or `epdg` container missing or not running; nothing on a standby or in maintenance), `ike_errors` and `swm_errors` (IKE and SWm/Diameter failure lines in the container logs of the last 5 minutes: warning from 5, critical from 50), `ha_state` (fault, isolated, failing health checks, peer not seen, peer heartbeats failing authentication), `disk_low` (warning from 85 %, critical from 95 %), `cert_expiry` (the IKE and AAA certificates and the API's own: warning under 30 days, critical under 7 or expired). The kit sends nothing itself: EasyManager's alert engine polls it and holds the channels |
| `GET /api/v1/metrics/node` | The host's node-exporter metrics (Prometheus text) for EasyManager to federate. `deploy/api.sh install` installs `prometheus-node-exporter` bound to `127.0.0.1:9100` (no port is opened; the same as EasyDNS), and the API reads it for the owner token. 503 when the exporter is not running |
| `GET /api/v1/routing` | The transit link as FRR sees it, read only: the OSPF neighbours (state, dead timer) and, with `OSPF_BFD=yes`, the BFD sessions (status, timers, detection time, up and down counts) |
| `POST /api/v1/services/{name}/start`, `stop`, `enable`, `disable` | The kit's units only (job); `enable` and `disable` take `{"now": true}`; the API never stops or disables itself |
| `POST /api/v1/backups/full` | Runs `backup.sh` with a passphrase from the request and streams the age file |
| `POST /api/v1/restore` | Upload and passphrase, run as a job through `install.sh --restore` |
| `POST /api/v1/backups/inspect` | Mock restore, step 1. `multipart/form-data` with `file` and `passphrase` (as `/restore`), or a raw `application/octet-stream` body with the passphrase in `X-Backup-Passphrase`. Decrypts (age, in the API) and unpacks into a 0700 stage under `/run/easycore-epdg-api/inspect` (tmpfs; `<state>/inspect` when it does not fit), checks the manifest and every sha256 as the restore does, and answers `{"stage", "expires"}`. 422: wrong or missing passphrase; 400: not a backup, damaged or tampered; 409: two stages exist already. Stages expire after 30 minutes and leftovers are removed at start. Writes nothing to live state |
| `GET /api/v1/backups/inspect/{stage}/items` | Every file in the backup against the live file it would be restored over: `{"stage", "items": [{id, group, kind, name, status, diffable, summary}]}`. `status`: `added` (not on the host), `changed` (the restore overwrites it), `unchanged`, `kept` (the restore keeps the host's file: a key, certificate or owner record already there, or a file edited by hand; the backup's is written as `.new`). The kit's restore never deletes, so there is no `removed`. `group` is `files` or `secrets` (keys, HA keys, owner record); `kind` is `file`, `certificate` or `private-key`. Sorted: changed, added, removed, then kept, then unchanged. The `.base` copies are not listed |
| `GET /api/v1/backups/inspect/{stage}/items/{id}` | `{id, name, language, current, backup, masked, truncated, note}` for the diff view (`id` is the list's, e.g. `f:/opt/epdg/epdg/epdg.yaml`, url-escaped). Secret values (names with key, secret, passw, psk, token, private, hash or digest in env, YAML, JSON and conf text; OSPF `message-digest-key` and `authentication-key`; the HA pair key and WireGuard key files) show as `«secret 1a2b3c4d»`: the start of an HMAC-SHA256 under a random per-stage key held in memory, so equal values compare equal and nothing else leaves the host. A certificate shows subject, SANs, expiry and SPKI sha256; a private key its type and fingerprint. At most 1 MiB of text per side (`truncated`); a binary file is `diffable: false` with size and sha256 |
| `DELETE /api/v1/backups/inspect/{stage}` | Drops the stage and its files |
| `GET /api/v1/ha`, `POST /ha/switchover`, `POST /ha/maintenance` | `easycore-ha` status and `check`, the pair link, this node's `wg_public_key`, whether a pair key and a new one (`pending_pair_key`) wait here; a switchover from the active node (the packet core keeps its own switchover key and path, so Make Active also works from every core diagram); maintenance on or off |
| `GET /api/v1/ha/pair/recipient`, `POST /ha/pair/keys`, `POST /ha/pair/key` | The pair key between the nodes, age-encrypted to a one-use recipient (see [Pairing by API](#pairing-by-api)) |
| `POST /api/v1/ha/init`, `/ha/controller`, `/ha/rekey`, `/ha/leave` | `pair.sh init`, `controller`, `init --force` with the pending key (and a controller restart), and `leave`, as jobs |
| `POST /api/v1/ha/reseed` | The controller's re-seed of the standby, on its control socket |
| `GET /api/v1/ha/switchover-key` | The key the packet core signs Make Active with, `{key, key_id}`: HMAC of the pair key, so it opens the signed switchover and nothing else. A secret: owner only, audited with its `key_id`, never logged, never cached. EasyManager gives it to the core (`PUT /ha/cluster/epdg/switchover-key`) |
| `POST /api/v1/releases`, `GET /api/v1/releases`, `DELETE /api/v1/releases/{version}` | The release bundle store (see "Offline: the release bundle"): a verified upload, the list, delete |
| `POST /api/v1/ha/restart-controller` (alias `POST /api/v1/ha/controller/restart`; a body `{"confirm":true}` is accepted and not needed) | A job: `systemctl restart easycore-ha.service` so it runs the binary an upgrade installed, then waits up to 60 s until the new process runs the installed binary and config (`controller.stale` false); the job result carries `running_version`, and the job fails if it is still stale. Refused 409 `ha.active` while this node holds the control role (Make Active to the peer first) and 409 `buckets.held` in dual-active while it holds buckets (drain first). The API also does it by itself on a standby whose controller is stale (`controller.stale` and `controller.stale_reason`, `binary` or `config`, in `GET /ha`) |
| `POST /api/v1/upgrade {release}` | The same upgrade from a staged release bundle: no git fetch from the internet, no image build, no Go build |
| `POST /api/v1/upgrade` | `ref` + `expected_commit` fetched from github.com/Easy5GCore/EasyCore-ePDG, or an uploaded git bundle with its sha256; then the documented upgrade (`install.sh`, `pair.sh controller`, `pair.sh render`) as a job. A pair is upgraded active first, then Make Active, then the other node, which EasyManager orchestrates |
| `GET /api/v1/certs`, `POST /certs/regenerate` | The ePDG and AAA certificates and their expiry; new ones through `gen-certs.sh` |
| `GET`, `PUT`, `POST /api/v1/owner...` | The owner record, rotate the token, release. `GET /owner/nodes` lists both nodes with their API certificate fingerprints; the peer's is read by a TLS handshake with its management address (`fingerprint_source: probe`; EasyManager compares it with the pin it holds) |

A standalone node (no `NODE_ID`: one ePDG, no pair, no failover, still L3 and owned by EasyManager as node `a`) has no
`easycore-ha`, so the API answers the public role document the packet core reads for its cluster view
(`GET http://<MGMT_IP>:7846/ha/role`: one node `a`, `role` single, not paired, the service addresses it holds). It serves
it only while `NODE_ID` is empty and gives the port up within 10 s when the node gets a pair identity (`easycore-ha` then
serves the role). Set the node's management address on the core with `PUT /ha/cluster/epdg` (one address).

Jobs are kept on disk (`/var/lib/easycore-epdg-api/jobs` for the kit's own jobs, `/var/lib/easycore-epdg-api/hostjobs` for the
OS settings, 0600): they survive a restart of the API, and `GET /api/v1/jobs` and `/jobs/{id}` show both. A job that
was running when the API stopped is shown `failed` with the reason, because nothing resumes it; check the node and run it
again. `EPDG_IP` and `AAA_IP` are network settings: changing them arms the 120 s confirm like the transit keys, and a
revert on a pair node renders `ha0` and the controller's files again.

The API's own state: `/etc/easycore-epdg` (owner, certificate) and `/var/lib/easycore-epdg-api` (settings bases, jobs, the
pending network revert). Documentation addresses only: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`.

## OS settings

Everything on the node that EasyManager (or you, by API) may want to change is an endpoint of the management API, under
`/api/v1` and the owner token; nothing has to be done in a shell. The shapes are the same on every Easy5GCore product
(EasyCore-HA's `oscfg` renders and validates them). A write is a job that runs inside the API (it is root) through
EasyCore-HA's `hostjob`: `200` with the result when it has finished, `202` when it waits for a confirm or runs on in its
own systemd unit; follow it with `GET /api/v1/jobs/{id}`. A refused request is `422` (`os.invalid`), a busy lock class
`409` (`os.busy`), a job that failed `500` (`os.failed`, the change was rolled back).

| Endpoint | What | Confirm |
| --- | --- | --- |
| `GET`, `PUT /system/host` `{hostname, domain, timezone}` | Host name, domain (the FQDN in `/etc/hosts`), time zone. The lines of `/etc/hosts` the API does not own stay | none |
| `GET`, `PUT /system/time`, `POST /system/time/set {time}`, `POST /system/time/sync` | Time sources (chrony), Ubuntu's pools on or off, `allow` networks, local stratum, zone; set the clock by hand (refused while synchronised); step to the sources now | none; chrony that does not start puts the old files back |
| `GET /system/versions` | API, kit commit, EasyCore-HA pinned and installed, OS, kernel, docker, frr, chrony | |
| `GET`, `PUT /system/network/management`, `POST .../confirm`, `POST .../revert` | The management NIC: `{interface or mac, addresses, gateway, gateway_on_link, mtu, dhcp, resolvers or dns/search}` | 120 s, on the new address |
| `GET /system/os-updates`, `POST .../apply`, `POST .../restart`, `GET`, `PUT .../policy` | Upgradable and security packages, reboot required, services on outdated libraries; `apply` is `apt-get upgrade` non-interactive with `--force-confold`, and holds `docker-ce*`, `containerd.io` and `frr*`; `restart` restarts the listed services except the kit's own, docker, ssh, the API and systemd; `policy {security_auto}` is unattended-upgrades (never reboots) and needrestart (list only) | none |
| `POST /system/reboot`, `POST /system/shutdown` `{switch_first, force}` | On a standalone or standby node: at once. On the active node of a pair: `switch_first` hands the role over, waits until the peer is active, then acts; without it the call is refused (`409 os.active`) unless `force`. Runs detached; a shutdown means only the hypervisor starts the node again | none |
| `GET /system/storage`, `POST /system/storage/grow` | Disk use, block devices, the growth plan; `growpart` and `resize2fs` or `xfs_growfs` for the root file system (not on LVM) | none |
| `GET`, `PUT /system/swap` `{enabled, size_mb, swappiness}` | The one swap file `/swapfile` and `/etc/fstab`; refused when it would leave under 512 MB free | none |
| `GET`, `PUT /system/sysctl` `{values}` | The operator file `/etc/sysctl.d/99-easycore-operator.conf`; the kit's `90-easycore-epdg.conf` keys are refused, as are keys that run programs; the kernel's refusal restores the file | none |
| `GET`, `PUT /system/access`, `POST .../confirm`, `POST .../revert` | The sshd drop-in (password login, root login, port), operator accounts, their sudo membership and `authorized_keys` (public keys only) | 120 s |
| `GET`, `PUT /system/firewall`, `POST .../confirm`, `POST .../revert` | nftables, one table `easycore_fw`; `mode` off, appliance or scoped (`management_from`), extra `open` rules | 120 s |
| `GET`, `PUT /logs/destinations` | Syslog forwarding (rsyslog, udp or tcp) | none |
| `GET /logs/files/build`, `/logs/files/audit` | The image build log (`?tag=epdg` or `aaa`) and the API's audit log, last `lines` | |

**Management NIC.** A fresh node is configured by cloud-init's `/etc/netplan/50-cloud-init.yaml`. The first `PUT` adopts it
into systemd-networkd: the static settings are read from the netplan file (one ethernet NIC only; a file that configures
anything else is refused), written as `/etc/systemd/network/10-easycore-mgmt.network`, the DNS servers as the resolved
drop-in, and the netplan file is moved to `50-cloud-init.yaml.pre-easycore` (cloud-init is told not to write it again).
The API listens on the old and the new address while the change waits (`IP_FREEBIND`, so the new address may not exist
yet); **the confirm only counts when it arrives on the new address**, from the new path, and then the new address goes into
`EPDG_API_LISTEN` in `api.env` and the old listener closes; a confirm on the old address is `409 management.wrong_address`.
`MGMT_IP` in the site file follows when it named a removed address (apply the settings so the pair files follow). On a
pair the change is per node. After the confirm the API's certificate is signed again for the new address, the way
`api.sh install --new-cert` does it: **the key stays** (the owner's SPKI pin holds), the new listen address joins the SAN and
the old one leaves it unless the NIC still holds it; the host name stays. A certificate staged for a later key change is
signed again with its own key (its acknowledged SPKI holds too). A certificate that was uploaded (not self-signed) is not
touched and the job log says so. The API serves the new certificate at its next handshake, with no restart.

**Lock-out protections.**

- A management, firewall or access change that is not confirmed in 120 s is undone. The revert is a transient systemd timer
  (`easycore-epdg-revert-<id>`) that runs `easycore-epdg-api hostjob revert <id>`, so it fires even if the API died or was
  restarted; the API's own sweep backs it up.
- The timers do not survive a reboot: `easycore-epdg-hostjob-guard.service` runs first at boot, before the network, the
  firewall and sshd, and reverts every change that was applied but never confirmed. It also settles the reboot and
  shutdown jobs that ended with the host.
- Management: DHCP cannot replace a static address (the confirm could not be tied to an address); the NIC cannot be
  changed; the gateway must be on a connected subnet (or `gateway_on_link`); the new addresses cannot be a service,
  transit or loopback address of the node; a second change while one waits is refused.
- Firewall: `scoped` needs `management_from` and it must contain the address you call from; the rules are checked with
  `nft -c` before they are loaded; the base rules keep management (8443, 22), the pair link `ha0`, WireGuard, the HA
  ports (UDP 7843, TCP 7845-7847), IKE, ESP, GTP-C and GTP-U, Diameter, the admin API, OSPF and BFD open. Only the
  management ports are limited to `management_from`. The rules are written with the ports of the time of the change: after
  changing `WG_PORT` or the API port, `PUT` the firewall again.
- Access: with password login off, at least one account must hold a key; `sshd -t` must pass before sshd is reloaded;
  a new SSH port is refused while the firewall is on and has no rule for it; accounts are never deleted (a revert removes
  keys and sudo membership, not the account).
- Docker runs without iptables rules here, so the firewall is the only packet filter; it owns one nftables table and
  touches nothing else.

`install.sh` and `api.sh install` install `nftables`, `chrony`, `rsyslog` and `cloud-guest-utils` (`growpart`) when they
are missing. The OSPF key and timers of the transit link are site keys (`OSPF_AUTH_KEY`, `OSPF_HELLO`, `OSPF_DEAD`,
`OSPF_COST`) in `PUT /api/v1/settings`; the key is never shown (`********`). BFD on that link is `OSPF_BFD=yes`
(`OSPF_BFD_INTERVAL` ms, default 1000, and `OSPF_BFD_MULTIPLIER`, default 3): the router then drops a dead node in about
3 s instead of the 40 s dead interval, so the other pair node takes its addresses over in seconds. The router must run
BFD for OSPF on the link too; until it does the sessions stay down and OSPF works as before. `GET /api/v1/routing` shows
the sessions.

## Notes

- `swm.destination_host` stays unset in `epdg.yaml`. The pinned vectorcore-aaa answers an SWm STR that carries
  Destination-Host with 5001 and its handler crashes, so the ePDG would wait 3 s for an STA. With a direct AAA peer,
  realm routing is enough.
- Native XDP (`XDP_MODE=native`) on virtio-net needs the interface MTU at 3000 or less.
- Docker runs without iptables rules (`/etc/docker/daemon.json`). Both containers use host networking, so they
  need none, and Docker's rules can set the FORWARD policy to DROP.
- An HA pair needs Docker's systemd cgroup driver (the default on cgroup v2). `install.sh --ha` says so when it
  is not.
