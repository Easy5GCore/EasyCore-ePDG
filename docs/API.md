# Administrative API Reference

VectorCore ePDG exposes an HTTP API for operational visibility into
connected subscribers, IKE/IPsec state, S2b sessions, GTP-U bearers, and the
BPF dataplane, and one action: releasing a subscriber's tunnels. It is built with [Huma](https://github.com/danielgtaylor/huma)
and is disabled by default.

This document covers the API as actually implemented (`internal/api/`).

## Enabling the API

```yaml
api:
  enabled: true
  listen_address: "127.0.0.1"
  listen_port: 8080
```

| Key | Default | Description |
|---|---|---|
| `enabled` | `false` | Start the admin API listener |
| `listen_address` | `0.0.0.0` | Bind address (the EasyCore kit sets `127.0.0.1`) |
| `listen_port` | `8080` | Bind port |
| `metrics_imsi_label` | `false` | Add an `imsi` label to `epdg_pdn_sessions` and `epdg_bearers` on `GET /metrics` |

The API is plain HTTP, not HTTPS, and has **no authentication** — anyone who
can reach `listen_address:listen_port` can read subscriber IMSIs, UE IPs, and
SPIs, and can release a subscriber's tunnels. Bind to `127.0.0.1` or a
management-only interface/VLAN unless you put a reverse proxy or firewall
ACL in front of it. Never bind the SWu service address the phones reach.

**In the EasyCore kit** (`deploy/`) the daemon binds `127.0.0.1:8080` only. The HA
controller reads `http://127.0.0.1:8080/api/v1/status` for its health check, and
the kit's management API forwards the calls to it for EasyManager
(`/api/v1/epdg/...`, owner token). An upgraded node moves to the loopback address
when `install.sh` and `pair.sh render` write the new files. For one release the kit
also sets `api.legacy_listen_address` (the service address): a transitional second
listener that serves only connections from this host itself, so a controller or
management API of the previous release keeps working during an upgrade (see
`deploy/README.md`). Phones and other hosts get nothing there.

## Conventions

- Base path for all data endpoints: **`/api/v1`**
- All responses are JSON. There is no `$schema` field and no `Link` header
  (Huma builds them from the request's `Host`, so they are switched off).
- All endpoints are `GET` except `POST /clients/{imsi}/release` and the two
  `POST /swu-addresses/{addr}/...` calls, the only ones that change state. There is nothing to authenticate.
- No CORS headers are sent (`Access-Control-Allow-Origin` is absent on every
  response, including `OPTIONS`) — a browser will refuse to let cross-origin
  JavaScript read the response. The embedded `/docs` UI works because it's
  served from the same origin as the API; there is no supported way to call
  this API from a browser-based dashboard hosted elsewhere. `curl`/server-side
  callers are unaffected, since CORS is a browser-enforced control only.
- Errors use Huma's standard problem-details shape:

  ```json
  {
    "title": "Not Found",
    "status": 404,
    "detail": "no client found for IMSI 000000000000000"
  }
  ```

## Interactive docs

| Path | Purpose |
|---|---|
| `/docs` | Interactive API docs UI (Stoplight Elements; note: **not** under `/api/v1` — it's at the server root) |
| `/openapi.json`, `/openapi.yaml` | OpenAPI 3.1 spec |
| `/openapi-3.0.json`, `/openapi-3.0.yaml` | OpenAPI 3.0 spec (for older tooling) |
| `/schemas/{name}.json` | JSON Schema for each response type, referenced by `$schema` |

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/health` | Liveness check |
| GET | `/api/v1/status` | Version, uptime, active client count |
| GET | `/api/v1/clients` | All attached subscribers (summary) |
| GET | `/api/v1/clients/{imsi}` | One subscriber (summary) |
| GET | `/api/v1/clients/{imsi}/diag` | Full troubleshooting detail for one subscriber, including bearers |
| GET | `/api/v1/sessions` | All sessions, with IKE/CHILD SA and S2b detail |
| GET | `/api/v1/sessions/{imsi}` | One session, with IKE/CHILD SA and S2b detail |
| GET | `/api/v1/stats` | Aggregate counts: clients, IKE SAs, CHILD SAs, bearers |
| GET | `/api/v1/stats/bpf` | Raw BPF dataplane counters (XDP downlink, TC uplink, map occupancy) |
| GET | `/api/v1/stats/gtpu` | GTP-U packet counters derived from the BPF counters above |
| GET | `/api/v1/stats/ipsec` | ESP packet/byte counters from the kernel XFRM states |
| GET | `/api/v1/events` | Tunnel and call history (ring, `after`/`limit` paging) |
| GET | `/api/v1/swu-addresses` | Per SWu (IKE listen) address: tunnels, sessions, calls, active media, linked addresses |
| POST | `/api/v1/swu-addresses/{addr}/accept` | Stop or resume answering IKE_SA_INIT on one SWu address |
| POST | `/api/v1/swu-addresses/{addr}/release` | Release the tunnels of one SWu address |

`{imsi}` lookups match the first session for that IMSI regardless of APN.
If a subscriber has no active session, these return `404`.

---

### GET /health

```bash
curl -s http://localhost:8080/api/v1/health
```

```json
{"status": "ok"}
```

### GET /status

```bash
curl -s http://localhost:8080/api/v1/status
```

```json
{
  "version": "0.3.0d",
  "build_date": "2026-06-18T05:31:57Z",
  "uptime_seconds": 459,
  "active_clients": 1,
  "identity": {
    "node": "a",
    "node_address": "192.0.2.11",
    "swm_origin_host": "epdg-a.epc.mnc001.mcc001.3gppnetwork.org",
    "s2b_local_gtpc": "192.0.2.11",
    "s2b_local_gtpu": "192.0.2.11",
    "gtpc_hold_address": "192.0.2.10",
    "gtpu_hold_address": "192.0.2.10",
    "ike_listen_addresses": ["192.0.2.10"]
  },
  "swm_origin_state_id": 1767225600,
  "swu_addresses": [{"address": "192.0.2.10", "accepting": true}]
}
```

`swu_addresses` lists every IKE listen address with its accept state (see `POST /swu-addresses/{addr}/accept`).

`identity` (EasyCore) is what the ePDG resolved at start: `node` and `node_address` are its entry in `epdg.nodes`
(absent when there is none, or none on this host; `note` then says why a per-node setting was not applied),
`swm_origin_host` the SWm Origin-Host in use, `s2b_local_gtpc`/`s2b_local_gtpu` the S2b addresses in use,
`gtpc_hold_address`/`gtpu_hold_address` the address UDP 2123/2152 are held on (bound, what arrives is discarded;
see `gtp.hold_address`), and `ike_listen_addresses` the SWu addresses IKE listens on. `swm_origin_state_id` is the
SWm Origin-State-Id of this process: it changes only when the process restarts (RFC 6733 8.16).

### GET /clients

```bash
curl -s http://localhost:8080/api/v1/clients
```

```json
[
  {
    "imsi": "311435300070599",
    "ue_ip": "10.150.3.222",
    "outer_ip": "192.168.105.90:4500",
    "apn": "ims",
    "state": "Active"
  }
]
```

`state` is the session FSM state: `New`, `EAPAuthenticating`,
`EAPAuthenticated`, `S2bCreateSessionSent`, `S2bAccepted`, `GTPUInstalling`,
`DatapathInstalling`, `Active`, `CleaningUp`, `Failed`, or `Deleted`.
`outer_ip` is `ip:port` of the UE's outer (SWu) tunnel endpoint, not the inner
PAA.

### GET /clients/{imsi}

```bash
curl -s http://localhost:8080/api/v1/clients/311435300070599
```

Same shape as one entry of `/clients`. `404` if not found.

### GET /clients/{imsi}/diag

The primary troubleshooting endpoint — everything needed to debug one
subscriber in one call.

```bash
curl -s http://localhost:8080/api/v1/clients/311435300070599/diag
```

```json
{
  "imsi": "311435300070599",
  "ue_ip": "10.150.3.222",
  "outer_ip": "192.168.105.90:4500",
  "apn": "ims",
  "state": "Active",
  "ike_spi_i": "0x3aa9eff94e415370",
  "ike_spi_r": "0xf93a263d28f4cce0",
  "esp_spi_in": "0xce2f40eb",
  "esp_spi_out": "0xd4eee4",
  "pgw_control_ip": "10.90.250.92",
  "pgw_control_teid": 2148655105,
  "default_bearer": {
    "ebi": 5,
    "local_teid": 4271597964,
    "pgw_teid": 2150039553,
    "qci": 0,
    "uplink_packets": 0,
    "uplink_bytes": 0,
    "downlink_packets": 0,
    "downlink_bytes": 0
  },
  "dedicated_bearers": [
    {
      "ebi": 6,
      "local_teid": 3153404994,
      "pgw_teid": 2150047745,
      "qci": 2,
      "uplink_packets": 0,
      "uplink_bytes": 0,
      "downlink_packets": 0,
      "downlink_bytes": 0
    }
  ],
  "last_activity": "2026-06-18T05:39:53.684543758Z"
}
```

`uplink_packets`, `uplink_bytes`, `downlink_packets`, and `downlink_bytes` on
each bearer are populated from per-TEID eBPF counter maps
(`dl_bearer_counters`/`ul_bearer_counters`), synced into
`Bearer.Counters` (`internal/gtpu/dataplane.go`) every 60s by
`Manager.syncBearerCounters`. Verified via unit tests; not yet verified
against live kernel packet flow in a real lab.

### GET /sessions, GET /sessions/{imsi}

Lower-level view than `/clients`, oriented around IKE/CHILD SA and S2b
identifiers rather than bearers.

```bash
curl -s http://localhost:8080/api/v1/sessions
```

```json
[
  {
    "imsi": "311435300070599",
    "ue_ip": "10.150.3.222",
    "outer_ip": "192.168.105.90:4500",
    "apn": "ims",
    "state": "Active",
    "ike_sa": {
      "spi_i": "0x3aa9eff94e415370",
      "spi_r": "0xf93a263d28f4cce0"
    },
    "child_sa": {
      "esp_spi_in": "0xce2f40eb",
      "esp_spi_out": "0xd4eee4"
    },
    "s2b": {
      "pgw": "10.90.250.92",
      "control_teid": 2148655105,
      "data_teid": 2150039553
    }
  }
]
```

`s2b` is omitted if the session has no S2b state yet (e.g. still in EAP).

### GET /stats

```bash
curl -s http://localhost:8080/api/v1/stats
```

```json
{
  "active_clients": 1,
  "active_ike_sas": 1,
  "active_child_sas": 1,
  "active_bearers": 4
}
```

### GET /stats/bpf

Raw, unaggregated counters straight from the BPF per-CPU stats maps —
the most useful endpoint for diagnosing where packets are being dropped.

```bash
curl -s http://localhost:8080/api/v1/stats/bpf
```

```json
{
  "xdp_downlink": {
    "seen": 4686,
    "cfg_miss": 0,
    "gtp_port": 3969,
    "gtp_tpdu": 3965,
    "teid_miss": 0,
    "teid_hit": 3965,
    "paa_mismatch": 0,
    "paa_match": 3965,
    "adjust_fail": 0,
    "decap_pass": 3965
  },
  "tc_uplink": {
    "seen": 668,
    "not_ipv4": 0,
    "ue_miss": 0,
    "adjust_fail": 0,
    "store_fail": 0,
    "encap_ok": 668,
    "redir_fail": 0
  },
  "map_occupancy": {
    "teid_map_entries": 4,
    "ue_session_map_entries": 1
  }
}
```

`xdp_downlink` counters (`internal/gtpu/bpf/xdp_gtpu_decap.c`), in pipeline
order — each stage is a subset of the one before it:

| Counter | Meaning |
|---|---|
| `seen` | Any IPv4/UDP packet reaching the XDP hook on the GTP-U interface — includes non-GTP-U UDP traffic on that NIC (e.g. S2b GTPv2-C control messages), so it's normal for this to be larger than `gtp_port` |
| `cfg_miss` | Destination IP didn't match the configured local GTP-U IP |
| `gtp_port` | Passed the UDP/2152 destination port check |
| `gtp_tpdu` | Confirmed G-PDU (T-PDU) message type |
| `teid_miss` | TEID not in `teid_map` → `XDP_PASS`'d up to the UDP control socket (echo, or an unrecognized bearer) |
| `teid_hit` | TEID found in `teid_map` |
| `paa_mismatch` | Inner destination IP didn't match the bearer's stored PAA → `XDP_DROP` |
| `paa_match` | Inner destination IP matched → proceeding to decap |
| `adjust_fail` | `bpf_xdp_adjust_head` (header strip) failed |
| `decap_pass` | Outer GTP-U/UDP/IP header stripped, `XDP_PASS`'d to the kernel for routing into XFRM — this is the true "downlink delivered" count |

`tc_uplink` counters (`internal/gtpu/bpf/tc_gtpu_encap.c`), on the
`vc-xfrm0` interface (decrypted UE traffic only — no control-plane noise):

| Counter | Meaning |
|---|---|
| `seen` | Any IPv4 packet entering the uplink TC hook |
| `not_ipv4` | Non-IPv4 packet, passed through untouched |
| `ue_miss` | Source IP not found in `ue_session_map` |
| `adjust_fail` | `bpf_skb_adjust_room` (making space for the GTP-U header) failed |
| `store_fail` | `bpf_skb_store_bytes` (writing the GTP-U/UDP/IP header) failed |
| `encap_ok` | Successfully encapsulated — the true "uplink delivered" count |
| `redir_fail` | `bpf_redirect_neigh` to the egress interface failed |

Because `vc-xfrm0` only ever carries this ePDG's own decrypted UE traffic,
`seen` and `encap_ok` will be equal whenever there's no actual packet loss
— that's expected, not a bug. If `seen` and `encap_ok` ever diverge, check
`ue_miss`/`adjust_fail`/`store_fail`/`redir_fail` to see where packets are
being lost.

### GET /stats/gtpu

A friendlier subset of `/stats/bpf`, plus tunnel/bearer counts.

```bash
curl -s http://localhost:8080/api/v1/stats/gtpu
```

```json
{
  "downlink_rx_packets": 4686,
  "downlink_tx_packets": 3965,
  "dropped_bad_teid": 0,
  "dropped_bad_peer": 0,
  "dropped_unsupported": 0,
  "dropped_malformed": 0,
  "uplink_rx_packets": 668,
  "uplink_tx_packets": 668,
  "active_tunnels": 1,
  "active_bearers": 4
}
```

| Field | Source |
|---|---|
| `downlink_rx_packets` | `xdp_downlink.seen` |
| `downlink_tx_packets` | `xdp_downlink.decap_pass` |
| `dropped_bad_teid` | `xdp_downlink.teid_miss` |
| `dropped_bad_peer` | Always `0` — no code path currently classifies a downlink drop as "wrong peer" |
| `dropped_unsupported` | GTP-U control-socket packets with an unhandled message type |
| `dropped_malformed` | GTP-U control-socket packets that failed to parse |
| `uplink_rx_packets` | `tc_uplink.seen` |
| `uplink_tx_packets` | `tc_uplink.encap_ok` |

### GET /stats/ipsec

```bash
curl -s http://localhost:8080/api/v1/stats/ipsec
```

```json
{
  "active_ike_sas": 1,
  "active_child_sas": 1,
  "esp_packets_in": 8,
  "esp_packets_out": 11,
  "esp_bytes_in": 3953,
  "esp_bytes_out": 7323
}
```

Read directly from the kernel's XFRM ESP SA counters (`ip -s xfrm state`),
filtered to this ePDG's XFRM interface and aggregated across all CHILD SAs.
Direction (`_in` vs `_out`) is tracked internally by SPI, not by the
kernel's `XFRMA_SA_DIR` attribute — that kernel attribute's wire format
isn't consistent across kernel builds and was found to break SA
installation entirely on some 6.x kernels (see `internal/xfrm/xfrm.go`).

### GET /metrics

Prometheus text format (0.0.4), served on the same listener at `/metrics`
(not under `/api/v1`). Added after itskimffs/vectorcore-ePDG commit 381f1ee.

```bash
curl -s http://localhost:8080/metrics
```

```
epdg_build_info{version="0.5.0d"} 1
epdg_ike_sas 2
epdg_child_sas 2
epdg_pdn_sessions{apn="ims",pdn_type="ipv4"} 2
epdg_bearers{apn="ims",pdn_type="ipv4",qci="1",type="dedicated"} 1
epdg_bearers{apn="ims",pdn_type="ipv4",qci="5",type="default"} 2
epdg_bearer_packets_total{apn="ims",pdn_type="ipv4",qci="1",direction="uplink"} 241
epdg_bearer_bytes_total{apn="ims",pdn_type="ipv4",qci="1",direction="uplink"} 30848
```

| Metric | Type | Labels |
|---|---|---|
| `epdg_build_info` | gauge | `version` |
| `epdg_ike_sas`, `epdg_child_sas` | gauge | – |
| `epdg_pdn_sessions` | gauge | `apn`, `pdn_type`, `imsi` if `metrics_imsi_label` |
| `epdg_bearers` | gauge | `apn`, `pdn_type`, `qci`, `type` (`default`/`dedicated`), `imsi` if `metrics_imsi_label` |
| `epdg_bearer_packets_total`, `epdg_bearer_bytes_total` | counter | `apn`, `pdn_type`, `qci`, `direction` (`uplink`/`downlink`) |

- `pdn_type` follows the PAA. This ePDG sets up IPv4 PDN connections only,
  so it is `ipv4`; the label is kept for IPv6 PDN connections.
- The default bearer's QCI is the Bearer Level QoS in the Create Session
  Response, or the requested QCI when the PGW leaves it out (it includes it
  only when it differs, TS 29.274 Table 7.2.2-2). Dedicated bearers use the
  QCI from Create/Update Bearer Request.
- The traffic counters are the inner packets/bytes of the per-bearer BPF
  counters, polled every 60 s and read once more when a bearer is removed or
  its QCI changes, so they only grow. A scrape shows traffic up to the last
  poll.

## Architecture notes

- The API is strictly read-only: it has no access to any state-mutating
  method on the session manager, GTP-U manager, or XFRM/S2b/IKE clients —
  only `Snapshot()`, `FindByIMSIAPN()`, `SessionSnapshot()`, `Stats()`,
  `XDPCounters()`, `TCCounters()`, and `BPFMapOccupancy()`.
- It runs as its own `http.Server` (`internal/api/server.go`), started and
  stopped alongside the other components (IKEv2, S2b, SWm, GTP-U) from
  `cmd/epdg/main.go`.

## Release a subscriber's tunnels

### POST /clients/{imsi}/release

Tears down every tunnel of the subscriber the way every other teardown does:
S2b Delete Session Request to the PGW, SWm Session-Termination-Request to the
AAA, XFRM and GTP-U removed, and an IKEv2 INFORMATIONAL request to the phone
with a Delete payload for the IKE SA (TS 24.302 7.4.3.1 i: protocol ID 1, no
SPIs; the CHILD SAs go with it).

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/clients/311435300070599/release \
  -H 'Content-Type: application/json' -d '{"cause":"reactivation"}'
```

| Body field | Values | Meaning |
|---|---|---|
| `cause` | `reactivation` (default), `none` | `reactivation` adds the private notify REACTIVATION_REQUESTED_CAUSE (type 40961, TS 24.302 8.1.2.3 and 8.2.9.6: protocol ID 0, SPI size 0, no data) after the Delete, so the phone re-establishes the tunnel for the same PDN connection at once (TS 24.302 7.2.4.2). `none` is a plain release. |

If the ePDG has a request of its own outstanding on that IKE SA (a DPD probe or
a MOBIKE return-routability check), IKEv2's window of one (RFC 7296 2.3) means
the Delete cannot go out in parallel: it waits for the phone's response, for at
most 10 s. After that the tunnel is torn down without the Delete and the result
says so (`delete_sent: false`, `note`).

```json
{
  "imsi": "311435300070599",
  "cause": "reactivation",
  "released": [
    {
      "spi_i": "0x3aa9eff94e415370",
      "remote": "198.51.100.90:4500",
      "state": "established",
      "delete_sent": true,
      "reactivation": true,
      "waited_ms": 0,
      "released": true
    }
  ]
}
```

`404` when the IMSI has no tunnel, `422` for an unknown `cause`, `503` when the
IKE server is not connected. One entry per tunnel (a subscriber can hold several).

## Phone measurement data (Phase 0)

`GET /clients`, `/clients/{imsi}`, `/clients/{imsi}/diag`, `/sessions` and
`/sessions/{imsi}` carry an additive `ike_caps` object (absent when the IKE SA
is gone), recorded per IKE SA and dropped with it:

| Field | Meaning |
|---|---|
| `notifies_init`, `notifies_auth` | Notify types (decimal, sorted, at most 32) seen in the phone's IKE_SA_INIT and IKE_AUTH requests |
| `vendor_ids` | Vendor ID payloads (hex, at most 8, 64 bytes each) |
| `redirect_supported` | REDIRECT_SUPPORTED (16406, RFC 5685) was sent |
| `mobike_supported` | MOBIKE_SUPPORTED (16396, RFC 4555) was sent in IKE_AUTH |
| `ue_informational_count` | INFORMATIONAL requests from the phone (retransmissions not counted) |
| `ue_liveness_count`, `last_ue_liveness` | The empty ones: the phone's own DPD, and when the last one came |
| `ue_liveness_min_interval_ms`, `ue_liveness_avg_interval_ms` | Gaps between the empty ones |
| `duplicate_requests` | Retransmitted requests (IKE_SA_INIT, IKE_AUTH, INFORMATIONAL) |
| `local_addr` | The ePDG's SWu address of this IKE SA: the one the phone connected to, used for the IKE replies, the ePDG's own requests and the ESP SAs (EasyCore, `ikev2.listen_addrs`) |

One Info log line per IKE SA ("UE IKE capabilities") carries the capability set.

### GET /unknown-spi

Requests that arrived for an IKE SA the ePDG has no state for (after a restart,
an expired half-open SA, a stray phone). Responses are not recorded. The ePDG
answers with INVALID_IKE_SPI (rate limited, RFC 7296 2.21.4); the ring is
fixed at the last 256 entries, oldest first, with the count since start.
Info log lines for them are limited to one per remote address per 10 s, with a
suppressed count.

```json
{
  "total": 3,
  "entries": [
    {"time": "2026-12-28T10:00:00Z", "remote": "198.51.100.90:4500", "exchange_type": 37,
     "message_id": 12, "flags": 0, "size": 80, "spi_i": "0x3aa9eff94e415370", "spi_r": "0xf93a263d28f4cce0", "port_4500": true}
  ]
}
```

## Per-SWu-address operations (active-active)

With the ePDG pair in dual-active mode each node serves several SWu service addresses ("buckets"), and the HA
controller moves one address from a node to the other. These calls give it what it needs. `{addr}` is one of the
configured IKE listen addresses (`ike_listen_addresses`); any other address answers `404`.

### GET /swu-addresses

```bash
curl -s 'http://127.0.0.1:8080/api/v1/swu-addresses?quiet_sec=30&rtp_bps=8000'
```

```json
{"addresses": [{"address": "192.0.2.30", "local": true, "accepting": true, "ike_sas": 12, "sessions": 12,
  "calls": 1, "active_media": 1, "linked_addresses": ["192.0.2.40"], "init_dropped": 0}]}
```

| Field | Meaning |
|---|---|
| `local` | The address is on a host interface now (a wildcard listen address counts as local). |
| `accepting` | IKE_SA_INIT on the address is answered. |
| `ike_sas`, `sessions` | IKE SAs (not being torn down) of the address, and those that have a session. |
| `calls` | IKE SAs whose session has a bearer with QCI 1 or 2 (the default bearer's QCI, or a dedicated bearer). |
| `active_media` | IKE SAs with ESP traffic above `rtp_bps` (bit/s, both directions together) over the last `quiet_sec` seconds. Taken from the kernel XFRM byte counters, sampled every 5 s and at each request. An SA the daemon has seen only once counts its whole counter as the traffic of the window. |
| `linked_addresses` | Other addresses with an IKE SA of the same IMSI: a subscriber with tunnels on two addresses ties them together. |
| `init_dropped` | IKE_SA_INIT dropped on the address while it was not accepting, since start. |

Query parameters: `quiet_sec` (1-120, default 30), `rtp_bps` (default 8000).

### POST /swu-addresses/{addr}/accept

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/swu-addresses/192.0.2.30/accept \
  -H 'Content-Type: application/json' -d '{"accept":false}'
```

`false`: an IKE_SA_INIT arriving on that address is dropped silently, with no response (counted in `init_dropped`).
Existing IKE SAs and the other addresses are untouched. The state is not persisted: a restart accepts everything.
Answer: `{"address":"192.0.2.30","accepting":false}`.

### POST /swu-addresses/{addr}/release

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/swu-addresses/192.0.2.30/release \
  -H 'Content-Type: application/json' -d '{"cause":"reactivation","skip_calls":true}'
```

| Body field | Default | Meaning |
|---|---|---|
| `cause` | `reactivation` | As for `POST /clients/{imsi}/release`: `reactivation` adds REACTIVATION_REQUESTED_CAUSE (40961) to the IKE Delete, `none` is a plain release. |
| `skip_calls` | `true` | Leave alone the IKE SAs with a call (QCI 1 or 2 bearer) or active media. |
| `quiet_sec`, `rtp_bps` | `30`, `8000` | The active-media check, as above. |
| `parallel` | `32` | At most this many IKE SAs are released at once. |
| `reason` | `release` | The `cause` recorded in the history (`GET /events`) for the tunnels released: `release`, `move` (the address is being moved to the peer node), `failover` or `restart`. |
| `deadline_ms` | `2500` | Overall bound. Releases still running at the deadline are reported in `failed` and finish in the background. |

Every IKE SA on the address (not skipped) goes through the same release as `POST /clients/{imsi}/release`: the IKE
INFORMATIONAL Delete to the UE, S2b Delete Session, SWm Session-Termination-Request and the local state.

```json
{"released": 11, "skipped_calls": ["001010000000001"], "failed": [], "duration_ms": 412}
```

`skipped_calls` holds the IMSI of every SA left alone (`spi:<hex>` for an SA without one); `failed` holds
`"<imsi>: <reason>"` strings.

## History: tunnels and calls

### GET /events

```bash
curl -s 'http://127.0.0.1:8080/api/v1/events?after=0&limit=1000'
```

```json
{"boot_id": "9f2c41d07ab35e18", "next": 4, "events": [
  {"seq": 1, "at": "2026-12-28T10:00:00Z", "type": "tunnel_up", "imsi": "001010000000001", "address": "192.0.2.30",
   "node": "a", "inner_ip": "10.45.0.2", "apn": "ims"},
  {"seq": 2, "at": "2026-12-28T10:00:05Z", "type": "call_start", "imsi": "001010000000001", "address": "192.0.2.30",
   "node": "a", "inner_ip": "10.45.0.2", "apn": "ims", "ebi": 6, "qci": 1},
  {"seq": 3, "at": "2026-12-28T10:01:05Z", "type": "call_end", "imsi": "001010000000001", "address": "192.0.2.30",
   "node": "a", "inner_ip": "10.45.0.2", "apn": "ims", "ebi": 6, "qci": 1, "cause": "pgw", "duration_s": 60},
  {"seq": 4, "at": "2026-12-28T10:30:00Z", "type": "tunnel_down", "imsi": "001010000000001", "address": "192.0.2.30",
   "node": "a", "inner_ip": "10.45.0.2", "apn": "ims", "cause": "ue", "duration_s": 1800}]}
```

The history is an in-memory ring (`api.events_ring` in `epdg.yaml`, default 100000). `seq` rises by one per event;
`boot_id` is new at every process start and the seq restarts at 1 with it, so a poller that sees a new `boot_id`
starts again from `after=0`. A poller passes the `next` of one answer as `after` of the next; with nothing new,
`next` equals `after`. Recording never waits for a reader: a poller that falls so far behind that the ring has
overwritten events it has not read gets `lost` (the number of events missed) and continues from the oldest one kept.
Query parameters: `after` (default 0), `limit` (1-10000, default 1000). The ring is not persisted.

| Field | Meaning |
|---|---|
| `node` | This node's id in `epdg.nodes`; `""` on a single node. |
| `address` | The SWu address of the IKE SA (the address the phone connected to). |
| `inner_ip`, `apn` | The phone's inner address and the APN, on every event of the tunnel. |

Types:
- `tunnel_up`: the final IKE_AUTH response went out.
- `tunnel_down`: `cause` is `ue` (the phone deleted it or re-attached), `epdg` (the PGW released the PDN connection, or
  an internal failure), `dpd` (the phone stopped answering liveness probes), `release` (an administrative release,
  per subscriber or per address), `move` (the per-address release said `"reason":"move"`), `failover` or `restart`
  (`"reason":"restart"` in the per-address release, and the ePDG's own shutdown). `duration_s` is the tunnel's age.
- `call_start`: the PGW created a dedicated bearer with QCI 1 (voice) or 2 (video); `ebi`, `qci`.
- `call_end`: the PGW deleted it (`cause: "pgw"`), or the tunnel went down with the call open
  (`cause: "tunnel_down"`, recorded just before the `tunnel_down`). `duration_s` is the call's length.
