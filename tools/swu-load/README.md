# swu-load

Synthetic Wi-Fi Calling UEs for the ePDG. It brings up N IKEv2 / EAP-AKA SWu tunnels from Docker containers on a
dev host, keeps them up like a phone would, and measures how long they take to come back after an IKE Delete, a
silent loss (DPD) or a move of an SWu address between two ePDG nodes.

All addresses below are documentation addresses; replace them with your ePDG service addresses.

## What a UE does

- IKE_SA_INIT with `ENCR_AES_CBC_256`, `PRF_HMAC_SHA2_256`, `AUTH_HMAC_SHA2_256_128`, DH group 19 (ecp256), NAT-T
  (every container sits behind Docker's NAT).
- IDi `0<IMSI>@nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`, IDr = the APN (`ims`), EAP-AKA with Milenage computed
  from K/OPc, configuration request for `INTERNAL_IP4_ADDRESS` and the P-CSCF address (TS 24.302). The ePDG
  must authenticate with a certificate that chains to the CA you pass with `--ca`; validation is never skipped.
- Keeps the tunnel up with DPD. Reconnects after:
  - a peer-initiated IKE Delete without cause: waits `--delete-delay` (1 s), reconnects (cause `delete`);
  - an IKE Delete carrying `REACTIVATION_REQUESTED_CAUSE` (TS 24.302 7.2.4.2, notify 40961): reconnects at once to
    the same address (cause `reactivation`);
  - DPD failure or a lost address: charon retransmits (4 tries, 2 s base timeout, backoff 1.8), then the UE retries
    with 2, 4, 8 ... 30 s back-off (cause `dpd` or `lost`). With `--epdg-name` it re-resolves the name on every
    non-reactivation reconnect and rotates through the answers after failures.

## Client choice

strongSwan 6.0.1 (charon + vici), built from source in the image with the `eap-aka-3gpp` plugin (Milenage from
a 32-byte K||OPc secret) and the `p-cscf` plugin (requests and logs the P-CSCF address). It is the only maintained
open-source IKEv2 initiator that does EAP-AKA with Milenage and the 3GPP configuration attributes, and the
Debian packages do not ship `eap-aka-3gpp`, hence the source build. Two small patches are applied
(`image/strongswan-swu.patch`):

1. `charon.swu_idr`: send the APN as IDr while the ePDG is still authenticated by its own certificate identity (stock
   strongSwan ties IDr to the identity it then requires from the certificate).
2. `charon.swu_reactivation`: the test responder attaches `REACTIVATION_REQUESTED_CAUSE` to its IKE Delete.

The `amf` field of the subscribers file is not used: the AMF always comes from the network's AUTN. SQN is not checked
by the UE (`seq_check` off), as a load tool must not fail on a lab HSS sequence. strongSwan prints notify 40961 under
its private name `BEET_MODE`; the agent knows both names.

## Run

```
# subscribers file: {"plmn":"00101","apn":"ims","subscribers":[{"imsi":"...","k":"hex32","opc":"hex32","amf":"8000"}]}
# keep it and the CA outside the repository (*.local.json / *.local.pem are gitignored)
cd tools/swu-load
make image                      # first use only; 'swu-load up' builds it when missing
export SWU_LOAD_SUBSCRIBERS=~/swu-load-subscribers.local.json

# 16 UEs spread round-robin over two SWu addresses
./swu-load up 16 --ca ~/epdg-ca.local.pem --epdg 203.0.113.10 --epdg 203.0.113.11
# or one name resolved per UE by a DNS server
./swu-load up 16 --ca ~/epdg-ca.local.pem --epdg-name epdg.example.org --dns 203.0.113.53

./swu-load watch                # live table + timestamped event log (drops and re-establishments)
./swu-load status [--json]      # IMSI shown as the last 4 digits (--full-imsi to show all)
./swu-load traffic --call 1 --kbps 40   # UDP at RTP cadence (50 pkt/s) through the tunnel; --stop to end
./swu-load mark move-1          # set a mark right before you move an address
./swu-load report               # reconnect percentiles since the mark
./swu-load down                 # delete the IKE SAs, remove containers and network
```

Options of `up`: `--mcc/--mnc` (default from the file's plmn), `--apn`, `--dpd 15` / `--dpd-timeout 30` (seconds), `--epdg-auth eap|pubkey` (default eap: the UE always offers EAP-only authentication, RFC 5998, and an ePDG that takes it authenticates with the EAP MSK, not its certificate),
`--delete-delay 1`, `--stagger 0.25` (seconds between UE starts), `--dns`. `down --purge` also deletes the event logs.

Measuring a move: `swu-load up 16 ...`, `traffic --call 1`, `traffic --call 2`, open `watch` in a second terminal,
`mark move-1`, move the address between the nodes, wait until `status` shows all UEs up, `report`.

## Reading the report

```
report since mark 'move-1' (14:02:11)
  drops: 8 on 8 UE(s), re-established: 8, failed attempts: 3, still down: 0
  first drop to last re-establish: 9.40s
  reconnect      n=8   min=1.21 p50=3.90 p90=8.80 p95=9.10 p99=9.35 max=9.40 mean=4.60  (s)
    cause=dpd    n=8   ...
    to 203.0.113.11  n=8 ...
```

- `reconnect` is measured from the moment the UE notices the loss (IKE Delete received, DPD given up) to the new
  CHILD SA being up. For a silent loss the DPD detection time (`--dpd` + retransmits) comes on top, so the user-visible
  outage is longer: `first drop` is the first detection, not the first lost packet.
- `cause`: `reactivation`, `delete`, `dpd` (retransmit give-up), `lost` (anything else).
- `to ADDR`: the address of the re-established tunnel (shows which node took the UE).
- `failed attempts`: connection attempts that failed (target not answering yet); each retry is in the event log.
- `status` columns: RECON = completed re-establishments, LAST = last reconnect time, OUTAGE = current outage of a UE
  that is down, CALL = traffic generator running.

## Self-test

`make selftest` builds the image and runs it against a strongSwan responder (an ePDG stand-in with a throw-away CA
and the EAP-AKA server side from the same keys, docker network 198.51.100.0/24). It proves tunnels, P-CSCF and inner
address, re-establishment after a plain IKE Delete and after a Delete with `REACTIVATION_REQUESTED_CAUSE` (to the same
address), DPD recovery after a silent loss, per-UE DNS assignment and the call traffic, then removes everything.
The responder answers IDr with the APN (stock strongSwan limitation), so its certificate carries `DNS:ims`; a real ePDG
answers with its own FQDN. `make test` runs the CLI unit tests. Set `SWU_SELFTEST_KEEP=1` to keep the containers.

## Notes

- Needs Docker, the host kernel modules `xfrm_user` and `esp4` (each container has its own IPsec state), and
  `NET_ADMIN` for the containers. The containers use their own user-defined bridge (`swu-load`) and Docker's NAT.
- State and generated secrets live in `$SWU_LOAD_STATE` (default `/var/tmp/swu-load-state`, mode 0700). The secrets
  (`agent.json`) are removed by `down`. Nothing secret is printed or written inside the repository.
- Use synthetic subscribers only, never a real phone's IMSI.
