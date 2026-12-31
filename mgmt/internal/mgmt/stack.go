package mgmt

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The stack settings: every key of the ePDG's own configuration (internal/config of the ePDG, rendered from
// deploy/epdg.yaml.in) and of the AAA's (deploy/aaa.config.in). The kit renders the baseline from its templates and the
// site file; what the owner changes is kept apart, in an overrides file that install.sh merges on every render
// (`easycore-epdg-api merge-overrides`), so an upgrade or a re-render never loses a setting.

// Kinds of stack settings.
const (
	kBool = "bool"
	kInt  = "int"
	kText = "text"
	kIP   = "ip"
	kEnum = "enum"
	kList = "list" // AAA apps: a comma separated list of enum values
	kTerm = "term" // an Erlang term, kept as typed (AAA peers)
)

// SField is one setting of the ePDG or the AAA.
type SField struct {
	Key      string   `json:"key" doc:"section.name, e.g. ikev2.dpd_delay"`
	Group    string   `json:"group"`
	Kind     string   `json:"kind" doc:"bool, int, text, ip, enum, list, term"`
	Label    string   `json:"label"`
	Help     string   `json:"help"`
	Enum     []string `json:"enum,omitempty"`
	Min      *int     `json:"min,omitempty"`
	Max      *int     `json:"max,omitempty"`
	Builtin  string   `json:"builtin_default" doc:"the program's own default when the kit's template does not set the key"`
	Required bool     `json:"required"`
	Optional bool     `json:"optional,omitempty" doc:"may be empty (the key is then not written)"`
	// Derived marks values the kit takes from the site file (PLMN, addresses): overriding them is allowed but unusual.
	Derived bool `json:"derived,omitempty"`

	aaa []aaaTarget
	// erl is the application environment key of a setting the kit's template does not write: the merge adds
	// {erl, value} to the vectorcore_aaa environment (the AAA reads it with application:get_env).
	erl string
}

type aaaTarget struct {
	line string // a substring that selects the template line
	re   *regexp.Regexp
}

func intp(n int) *int { return &n }

func fb(key, group, label, help, def string) SField {
	return SField{Key: key, Group: group, Kind: kBool, Label: label, Help: help, Builtin: def}
}
func fi(key, group, label, help, def string, lo, hi int) SField {
	return SField{Key: key, Group: group, Kind: kInt, Label: label, Help: help, Builtin: def, Min: intp(lo), Max: intp(hi)}
}
func ft(key, group, label, help, def string) SField {
	return SField{Key: key, Group: group, Kind: kText, Label: label, Help: help, Builtin: def}
}
func fa(key, group, label, help, def string) SField {
	return SField{Key: key, Group: group, Kind: kIP, Label: label, Help: help, Builtin: def}
}
func fe(key, group, label, help, def string, e ...string) SField {
	return SField{Key: key, Group: group, Kind: kEnum, Label: label, Help: help, Builtin: def, Enum: e}
}
func (f SField) req() SField { f.Required = true; return f }
func (f SField) opt() SField { f.Optional = true; return f }
func (f SField) der() SField { f.Derived = true; return f }

// EPDGFields is the whole ePDG configuration, in the file's order (internal/config/config.go is the reference).
var EPDGFields = []SField{
	ft("epdg.name", "Identity", "ePDG FQDN", "The ePDG's own name, epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org: the name the phones resolve and the certificate carries.", "").req().der(),
	ft("epdg.realm", "Identity", "Realm", "The ePDG's Diameter realm, epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org.", "").req().der(),
	ft("epdg.mcc", "Identity", "MCC", "Home PLMN country code, 3 digits. The kit takes it from the site file (Settings).", "").req().der(),
	ft("epdg.mnc", "Identity", "MNC", "Home PLMN network code, 2 or 3 digits. The kit takes it from the site file (Settings).", "").req().der(),
	fe("epdg.mnc_length", "Identity", "MNC Length", "Digits of the MNC: 2 or 3.", "", "2", "3").req().der(),
	ft("epdg.nodes", "Identity", "Pair Nodes", "HA pair: both nodes' own addresses (node loopbacks), a=<address> b=<address>. The file is the same on both nodes; each ePDG finds its entry by the address on its host. The kit writes it on a pair node from NODE_LOOPBACK and PEER_LOOPBACK.", "").opt().der(),

	fe("logging.level", "Logging", "Log Level", "How much the ePDG logs. debug is very chatty: it logs per packet decisions.", "info", "debug", "info", "warn", "error").req(),
	ft("logging.file", "Logging", "Log File", "The log file inside the container (the kit maps it to the host's log directory).", "/var/log/vectorcore/epdg/epdg.log").opt(),
	fb("logging.console", "Logging", "Console (Journal)", "Also write the log to the container's console: it reaches the node's journal (epdg-main.service), the Logs view of the management API and log shipping. The kit turns it on and leaves Log File empty, so journald rotates the log.", "true"),

	fb("api.enabled", "Admin API", "Admin API Enabled", "The admin API on TCP 8080, on this node's loopback address. EasyManager's Subscribers, Sessions and Data Plane pages read it through the management API: turning it off blinds them.", "false"),
	fa("api.listen_address", "Admin API", "Listen Address", "The address the admin API binds. The kit binds 127.0.0.1: the admin API lists subscribers and must not be reachable from the SWu service address the phones use. The management API and the HA controller read it there.", "127.0.0.1"),
	fa("api.legacy_listen_address", "Admin API", "Legacy Listen Address", "TRANSITIONAL, removed in a later release. A second admin API listener on this address that serves only connections from this host itself, so a controller or management API of the previous release keeps working while an upgrade is under way. The kit sets the ePDG service address; empty switches it off.", "").opt(),
	fi("api.listen_port", "Admin API", "Listen Port", "TCP port of the admin API. EasyManager and the kit read it on the same port.", "8080", 1, 65535),
	fi("api.events_ring", "Admin API", "Event History Size", "How many tunnel and call events the ePDG keeps in memory for GET /api/v1/events (EasyManager's ePDG History reads them about once a second). A reader that falls behind loses the oldest.", "100000", 100, 5000000).opt(),
	fb("api.metrics_imsi_label", "Admin API", "IMSI Label On Metrics", "Adds an imsi label to the per-session metrics: one time series per subscriber. Off by default; a large population makes Prometheus heavy.", "false"),

	fa("ikev2.listen_addr", "IKEv2", "Listen Address", "The address of the IKEv2 listeners (UDP 500 and 4500). The kit binds the ePDG service address.", "0.0.0.0").req(),
	ft("ikev2.listen_addrs", "IKEv2", "Listen Addresses (Several)", "Several SWu addresses, space separated: one UDP 500/4500 socket pair each (bound even before the address is on the host), and each tunnel answers and sends its ESP from the address the phone reached. Replaces Listen Address when set; list the ePDG service address too. Empty: Listen Address alone.", "").opt(),
	fa("ikev2.listen_addr_v6", "IKEv2", "Listen Address (IPv6)", "An IPv6 address to listen on as well; empty keeps IPv4 only. :: listens on every IPv6 address.", "").opt(),
	ft("ikev2.listen_ifname", "IKEv2", "Listen Interface", "Restrict listening to one interface; empty listens on the address only.", "").opt(),
	ft("ikev2.cert_file", "IKEv2", "Certificate File", "The ePDG's X.509 certificate (PEM) inside the container. Made by the kit (Certificates).", ""),
	ft("ikev2.key_file", "IKEv2", "Private Key File", "The ePDG's private key (PEM) inside the container.", ""),
	ft("ikev2.ca_file", "IKEv2", "CA File", "The CA certificate used to validate the phones' certificates (PEM).", ""),
	fb("ikev2.dpd_enabled", "IKEv2", "Dead Peer Detection", "Probe idle phones and tear a tunnel down when one stops answering.", "true"),
	fi("ikev2.dpd_delay", "IKEv2", "DPD Delay (s)", "Idle seconds before a DPD probe is sent.", "30", 1, 86400),
	fi("ikev2.dpd_timeout", "IKEv2", "DPD Timeout (s)", "Seconds to wait for an answer to the probe before the tunnel is torn down.", "120", 1, 86400),
	fi("ikev2.max_concurrent_packets", "IKEv2", "Max Concurrent IKE Packets", "How many inbound IKE packets are processed at once. A ceiling against a flood.", "2048", 1, 1000000),
	fi("ikev2.half_open_sa_timeout", "IKEv2", "Half-Open SA Timeout (s)", "Seconds an unauthenticated IKE SA (IKE_SA_INIT done, IKE_AUTH not yet) may exist. Runs even with DPD off.", "30", 1, 3600),
	fi("ikev2.max_half_open_sas", "IKEv2", "Max Half-Open SAs", "New IKE_SA_INIT requests are rejected at or above this many unauthenticated SAs.", "4096", 1, 10000000),
	fi("ikev2.cookie_threshold", "IKEv2", "Cookie Threshold", "At or above this many half-open SAs the RFC 7296 COOKIE challenge is required for new requests.", "2048", 0, 10000000),

	ft("swm.local_addr", "SWm (Diameter To The AAA)", "Local Address", "The address the ePDG's SWm client connects from.", "").req().der(),
	fa("swm.peer_addr", "SWm (Diameter To The AAA)", "AAA Address", "The AAA's address: the ePDG's SWm peer.", "").req().der(),
	fi("swm.peer_port", "SWm (Diameter To The AAA)", "AAA Port", "Diameter port of the AAA.", "3868", 1, 65535).req(),
	fe("swm.proto", "SWm (Diameter To The AAA)", "Transport", "tcp or sctp. The kit's AAA listens on tcp.", "sctp", "tcp", "sctp").req(),
	ft("swm.origin_host", "SWm (Diameter To The AAA)", "Origin Host", "The ePDG's Diameter identity.", "").req().der(),
	ft("swm.origin_realm", "SWm (Diameter To The AAA)", "Origin Realm", "The ePDG's Diameter realm.", "").req().der(),
	ft("swm.destination_host", "SWm (Diameter To The AAA)", "Destination Host", "Deliberately unset by the kit: vectorcore-aaa answers an STR that carries it with 5001 and its handler crashes. Leave empty unless your AAA needs it.", "").opt(),
	ft("swm.destination_realm", "SWm (Diameter To The AAA)", "Destination Realm", "The realm the SWm requests are routed to.", "").req().der(),
	fi("swm.watchdog_interval_seconds", "SWm (Diameter To The AAA)", "Watchdog Interval (s)", "Seconds between Device-Watchdog requests on the SWm connection.", "30", 1, 3600).req(),
	fi("swm.watchdog_timeout_seconds", "SWm (Diameter To The AAA)", "Watchdog Timeout (s)", "Seconds to wait for a Device-Watchdog answer.", "10", 1, 3600).req(),
	fb("swm.origin_host_per_node", "SWm (Diameter To The AAA)", "Origin Host Per Node", "HA pair: the node's letter goes after the first label of the Origin Host (epdg-a.epc..., epdg-b.epc...), so each node is its own Diameter peer of the AAA. The kit sets it from the site file's SWM_IDENTITY.", "false").der(),

	fa("gtp.local_gtpc", "S2b (GTP To The PGW)", "Local GTP-C Address", "The address of the ePDG's GTP-C (UDP 2123).", "").req().der(),
	fa("gtp.local_gtpu", "S2b (GTP To The PGW)", "Local GTP-U Address", "The address of the ePDG's GTP-U (UDP 2152).", "").req().der(),
	fi("gtp.local_port", "S2b (GTP To The PGW)", "GTP-U Port", "The GTP-U port; 2152 is the standard.", "2152", 1, 65535).req(),
	fa("gtp.pgw_gtpc", "S2b (GTP To The PGW)", "PGW-C Address", "The PGW-C the sessions go to (the core's SMF). Used directly unless PGW discovery by DNS is on.", "").req().der(),
	fa("gtp.tun_addr", "S2b (GTP To The PGW)", "Tunnel Address", "The address of the tunnel interface; empty lets the ePDG choose.", "").opt(),
	fi("gtp.mtu", "S2b (GTP To The PGW)", "Tunnel MTU", "MTU of the inner traffic. 1400 leaves room for ESP and GTP-U on a 1500 network; lower it when phones behind a small Wi-Fi MTU fragment.", "1400", 576, 9000).req(),
	fb("gtp.validate_outer_peer", "S2b (GTP To The PGW)", "Validate Outer Peer", "Drop GTP-U that does not come from the session's PGW.", "true"),
	fb("gtp.strict_peer_check", "S2b (GTP To The PGW)", "Strict Peer Check", "Refuse GTP-C from an address that is not the session's PGW.", "true"),
	fi("gtp.max_sequence", "S2b (GTP To The PGW)", "Max GTP-C Sequence", "Caps the GTPv2-C sequence number. 0 uses the full 24-bit range; 8388607 is for Cisco StarOS qvpc-si interop.", "0", 0, 16777215),
	fi("gtp.echo_interval_seconds", "S2b (GTP To The PGW)", "GTP-C Echo Interval (s)", "Echo Request per PGW with sessions, to notice a PGW restart. Values below 60 are raised to 60 (TS 23.007); 0 turns it off.", "60", 0, 86400),
	ft("gtp.restart_counter_file", "S2b (GTP To The PGW)", "Restart Counter File", "The state file of the GTPv2-C Restart Counter. Empty keeps the counter at 0.", ""),
	fb("gtp.s2b_from_node", "S2b (GTP To The PGW)", "S2b From The Node Address", "HA pair: S2b GTP-C and GTP-U use this node's own address from Pair Nodes instead of the Local GTP-C and GTP-U addresses, so each node is its own GTP peer of the core's SMF. The core must accept the node addresses first. The kit sets it from the site file's S2B_SOURCE.", "false").der(),
	fa("gtp.hold_address", "S2b (GTP To The PGW)", "Held Service Address", "UDP 2123 and 2152 are also bound on this address and whatever arrives is discarded, when S2b runs on another address: the HA controller's checks of the service address stay true, and a PGW still sending to the old address sees its path fail and cleans up. The kit sets the service address with S2B_SOURCE=node on a pair.", "").opt().der(),
	fb("gtp.release_on_error_indication", "S2b (GTP To The PGW)", "Release On Error Indication", "A GTP-U Error Indication from the PGW releases that PDN connection, like a PGW restart does.", "true"),

	fb("pgw_discovery.dns_enabled", "PGW Discovery", "DNS Discovery", "Find the PGW per attach by DNS (TS 29.303) instead of the fixed PGW-C address.", "false"),
	fb("pgw_discovery.allow_s5s8_fallback", "PGW Discovery", "Allow S5/S8 Fallback", "Fall back to x-s5-gtp / x-s8-gtp NAPTR records when DNS has no x-s2b-gtp record.", "false"),

	fe("bpf.xdp_attach_mode", "Data Plane (BPF/XDP)", "XDP Attach Mode", "native (driver XDP), generic or offload. Matches the site file's XDP Mode.", "generic", "generic", "native", "offload").req().der(),
	ft("bpf.xdp_interface", "Data Plane (BPF/XDP)", "XDP Interface", "The NIC that receives GTP-U from the PGW. The kit takes it from the site file.", "").req().der(),
	fi("bpf.map_max_entries", "Data Plane (BPF/XDP)", "BPF Map Size", "Entries of each BPF map: the ceiling of concurrent tunnels and bearers.", "4096", 1, 16777216),

	ft("apn.default", "APN And UE Configuration", "Default APN", "The APN used when the phone names none in IDr. Phones normally send ims.", "").req(),
	fb("pco.enabled", "APN And UE Configuration", "Protocol Configuration Options", "Pass the PCO exchange between the phone and the PGW.", "true"),
	fb("pco.request_dns_v4", "APN And UE Configuration", "Request DNS (IPv4)", "Ask the PGW for IPv4 DNS servers for the phone.", "false"),
	fb("pco.request_dns_v6", "APN And UE Configuration", "Request DNS (IPv6)", "Ask the PGW for IPv6 DNS servers for the phone.", "false"),
	fb("pco.request_pcscf_v4", "APN And UE Configuration", "Request P-CSCF (IPv4)", "Ask the PGW for the IPv4 P-CSCF the phone registers to. The IMS comes from the PGW's APCO.", "false"),
	fb("pco.request_pcscf_v6", "APN And UE Configuration", "Request P-CSCF (IPv6)", "Ask the PGW for the IPv6 P-CSCF.", "false"),
	fb("pco.include_apco", "APN And UE Configuration", "Include APCO", "Include the Additional PCO that carries the P-CSCF address from the PGW.", "false"),
	fb("pco.strict_decode", "APN And UE Configuration", "Strict PCO Decode", "Refuse a request whose PCO does not decode cleanly instead of ignoring the bad part.", "false"),

	fi("shutdown.timeout_seconds", "Shutdown", "Shutdown Timeout (s)", "How long the ePDG waits for a clean stop.", "5", 1, 3600).req(),
	fb("shutdown.release_sessions", "Shutdown", "Release Sessions On Stop", "Release every session before the ePDG stops (IKE delete, S2b delete, SWm STR), so the PGW and AAA do not keep them.", "true"),
}

var logLevels = []string{"debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"}

func aaaT(line, re string) aaaTarget { return aaaTarget{line: line, re: regexp.MustCompile(re)} }
func aaaQ(key string) aaaTarget {
	return aaaT("{"+key+",", `\{`+key+`,\s*"([^"]*)"\}`)
}
func aaaV(key string) aaaTarget {
	return aaaT("{"+key+",", `\{`+key+`,\s*([A-Za-z0-9_]+)\}`)
}
func (f SField) at(t ...aaaTarget) SField { f.aaa = t; return f }

// env marks a setting that is added to the vectorcore_aaa environment when the template does not hold it.
func (f SField) env(key string) SField {
	f.erl = key
	f.Optional = true
	if f.Kind == kInt {
		f.aaa = []aaaTarget{aaaV(key)}
	} else {
		f.aaa = []aaaTarget{aaaQ(key)}
	}
	return f
}

// appEnv is the four settings vectorcore-aaa reads per Diameter application (upstream aaa_diameter_*.erl).
func appEnv(app, label, host string) []SField {
	g := "Per-Application Diameter Identity (" + label + ")"
	return []SField{
		ft("env.dia_"+app+"_origin_host", g, label+" Origin Host", "Origin-Host the "+label+" application sends. Upstream's own default is "+host+"; the kit does not set it, so the listener's Origin Host is not used here.", host).env("dia_" + app + "_origin_host"),
		ft("env.dia_"+app+"_origin_realm", g, label+" Origin Realm", "Origin-Realm the "+label+" application sends. Upstream's own default is localdomain.", "localdomain").env("dia_" + app + "_origin_realm"),
		fi("env.dia_"+app+"_vendor_id", g, label+" Vendor ID", "Vendor-Id the "+label+" application sends.", "0", 0, 4294967295).env("dia_" + app + "_vendor_id"),
		fi("env.dia_"+app+"_transmit_timer", g, label+" Transmit Timer (ms)", "Milliseconds before an unanswered "+label+" request times out.", "10000", 1, 3600000).env("dia_" + app + "_transmit_timer"),
	}
}

// aaaBase is the vectorcore-aaa configuration the kit renders (deploy/aaa.config.in).
var aaaBase = []SField{
	ft("diameter.origin_host", "Diameter Identity", "Origin Host", "The AAA's Diameter identity (aaa.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org). The peers (ePDG, HSS, PGW) address it by this name.", "").req().at(aaaQ("origin_host")),
	ft("diameter.origin_realm", "Diameter Identity", "Origin Realm", "The AAA's Diameter realm.", "").req().at(aaaQ("origin_realm")),
	fi("diameter.vendor_id", "Diameter Identity", "Vendor ID", "Vendor-Id in the capabilities exchange; 0 for none.", "0", 0, 4294967295).at(aaaV("vendor_id")),
	fa("diameter.listen_ip", "Diameter Listener", "Listen Address", "The address the AAA listens on (the AAA service address). Peers connect to it: the ePDG (SWm), the core's HSS (SWx) and the PGW-C (S6b).", "").req().at(aaaQ("listen_ip")),
	fi("diameter.listen_port", "Diameter Listener", "Listen Port", "Diameter port.", "3868", 1, 65535).at(aaaV("listen_port")),
	fe("diameter.proto", "Diameter Listener", "Transport", "tcp or sctp.", "tcp", "tcp", "sctp").at(aaaV("proto")),
	SField{Key: "diameter.apps", Group: "Diameter Listener", Kind: kList, Label: "Applications", Help: "The Diameter applications the AAA serves: swm (ePDG), s6b (PGW), swx (HSS) and sta (a TWAG, trusted WLAN). The kit renders sta unless the site file says AAA_STA=off.", Builtin: "swm,s6b,swx,sta", Enum: []string{"swm", "s6b", "swx", "sta"}}.at(aaaT("{apps,", `\{apps,\s*\[([^\]]*)\]\}`)),
	SField{Key: "diameter.peers", Group: "Diameter Listener", Kind: kTerm, Label: "Peers (Erlang Term)", Help: "Statically configured peers the AAA connects out to, as an Erlang list. [] keeps the AAA passive: the peers connect to it (the kit's design).", Builtin: "[]"}.at(aaaT("{peers,", `\{peers,\s*(\[.*\])\}`)),
	fi("diameter.connect_timer", "Diameter Timers", "Connect Timer (ms)", "Milliseconds before a peer connection attempt is retried.", "30000", 1, 3600000).at(aaaV("connect_timer")),
	fi("diameter.watchdog_timer", "Diameter Timers", "Watchdog Timer (ms)", "Milliseconds between Device-Watchdog requests to an idle peer.", "30000", 1, 3600000).at(aaaV("watchdog_timer")),
	fi("diameter.watchdog_okay", "Diameter Timers", "Watchdog Okay Count", "Watchdog answers a reconnected peer must give before its requests are served (RFC 3539 REOPEN). 0 serves it at once: with 3 an ePDG that reconnects waits 3 watchdog intervals (90 s), and every authentication in that time fails.", "0", 0, 100).at(aaaT("watchdog_config", `\{okay,\s*([0-9]+)\}`)),
	fi("diameter.watchdog_suspect", "Diameter Timers", "Watchdog Suspect Count", "Missed answers that make a peer suspect (RFC 3539 suspect).", "1", 1, 100).at(aaaT("watchdog_config", `\{suspect,\s*([0-9]+)\}`)),
	fi("diameter.swm_peer_hold_ms", "Diameter Timers", "SWm Peer Hold (ms)", "How long an ePDG may stay disconnected before the AAA ends its SWm sessions (the last one of a user also deregisters it at the HSS). An ePDG that reconnects with a new Origin-State-Id (it restarted) has its sessions ended at once; one that comes back inside the hold with the same one keeps them. 99000 is the HA failover time (peer lost 3 s, confirm 6 s, promotion deadline 90 s); 0 ends them only on a restart.", "99000", 0, 86400000).at(aaaV("swm_peer_hold_ms")),
	fi("diameter.sta_peer_hold_ms", "Diameter Timers", "STa Peer Hold (ms)", "How long a TWAG may stay disconnected before the AAA ends its STa sessions (the last one of a user also deregisters it at the HSS). A TWAG that reconnects with a new Origin-State-Id (it restarted) has its sessions ended at once; one that comes back inside the hold with the same one keeps them. 99000 is the HA failover time like the SWm hold; 0 ends them only on a restart.", "99000", 0, 86400000).at(aaaV("sta_peer_hold_ms")),
	fb("diameter.sta_eap_aka", "EAP-AKA And AKA'", "STa Offers EAP-AKA", "STa also runs EAP-AKA (type 23) next to EAP-AKA' (type 50), chosen by the first digit of the phone's NAI: 0 = EAP-AKA, 6 = EAP-AKA' (anything else is EAP-AKA'). iPhones document EAP types 18 and 23 for Hotspot 2.0, not 50. EAP-AKA asks the HSS for EAP-AKA and needs no network name. false: EAP-AKA' only. The kit sets it from the site file's STA_EAP_AKA.", "true").at(aaaV("sta_eap_aka")),
	ft("aka.network_name", "EAP-AKA And AKA'", "AKA' Network Name", "The access network identity in EAP-AKA' on STa: WLAN for a trusted WLAN (TS 24.302 6.4.2.4.5; the kit sets it from the site file's STA_ANID). It enters the key derivation: the phone and the TWAG must use the same. SWm (EAP-AKA) does not use it.", "").req().at(aaaQ("eap_aka_prime_network_name")),
	fe("logging.console_level", "Logging", "Console Log Level", "Level of the AAA's console log (docker logs).", "info", logLevels...).at(aaaT("lager_console_backend", `\{level,\s*([a-z]+)\}`)),
	fe("logging.file_level", "Logging", "File Log Level", "Level of console.log.", "info", logLevels...).at(aaaT(`"console.log"`, `\{level,\s*([a-z]+)\}`)),
	fe("logging.error_level", "Logging", "Error Log Level", "Level of error.log.", "error", logLevels...).at(aaaT(`"error.log"`, `\{level,\s*([a-z]+)\}`)),
	fi("logging.file_size", "Logging", "Log File Size (bytes)", "Size at which console.log and error.log rotate.", "10485760", 1024, 1<<31).at(aaaT(`"console.log"`, `\{size,\s*([0-9]+)\}`), aaaT(`"error.log"`, `\{size,\s*([0-9]+)\}`)),
	fi("logging.file_count", "Logging", "Log Files Kept", "Rotated log files kept.", "3", 1, 1000).at(aaaT(`"console.log"`, `\{count,\s*([0-9]+)\}`), aaaT(`"error.log"`, `\{count,\s*([0-9]+)\}`)),
	ft("logging.log_root", "Logging", "Log Directory", "Directory of the AAA's log files, relative to its working directory (lager log_root).", "log").at(aaaQ("log_root")),
	fb("logging.colored", "Logging", "Coloured Console Log", "ANSI colours in the console log.", "false").at(aaaV("colored")),
	ft("logging.crash_log", "Logging", "Crash Log File", "File name of the Erlang crash log (lager crash_log), under the log directory.", "crash.log").at(aaaQ("crash_log")),
	fb("logging.error_logger_redirect", "Logging", "Redirect error_logger", "Send Erlang's error_logger reports to lager.", "true").at(aaaV("error_logger_redirect")),
	ft("env.origin_host", "Per-Application Diameter Identity (SWx)", "SWx Session Origin Host", "Origin-Host the SWx application builds its Session-Ids from (the plain origin_host environment key). Upstream's own default is epdg.localdomain.", "epdg.localdomain").env("origin_host"),
}

// AAAFields is the whole vectorcore-aaa configuration: the kit's template keys and the keys the AAA reads from
// its environment that the template does not write.
var AAAFields = func() []SField {
	f := append([]SField{}, aaaBase...)
	f = append(f, appEnv("swm", "SWm", "aaa.localdomain")...)
	f = append(f, appEnv("swx", "SWx", "epdg.localdomain")...)
	f = append(f, appEnv("s6b", "S6b", "aaa.localdomain")...)
	return append(f, appEnv("sta", "STa", "aaa.localdomain")...)
}()

// Stack is one of the two configurations.
type Stack struct {
	Kind      string // "epdg" or "aaa"
	Fields    []SField
	Template  string // deploy/<template>
	Overrides string // file name under /etc/epdg
	Rendered  string // under PREFIX
	Restart   string // what applying restarts
}

// Stacks by name.
var Stacks = map[string]*Stack{
	"epdg": {Kind: "epdg", Fields: EPDGFields, Template: "epdg.yaml.in", Overrides: "epdg.overrides.yaml", Rendered: "epdg/epdg.yaml", Restart: "the ePDG"},
	"aaa":  {Kind: "aaa", Fields: AAAFields, Template: "aaa.config.in", Overrides: "aaa.overrides.config", Rendered: "aaa/aaa.config", Restart: "the AAA"},
}

func (st *Stack) field(key string) (SField, bool) {
	for _, f := range st.Fields {
		if f.Key == key {
			return f, true
		}
	}
	return SField{}, false
}

// ---- values

var reIfaceName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// normalize validates one value against its field and returns its canonical text.
func (f SField) normalize(v string) (string, error) {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, "\n\r#\"'\\`$") {
		return "", errors.New("must not contain a newline, quote, # or shell characters")
	}
	if f.Kind == kTerm {
		return normTerm(v)
	}
	if v == "" {
		if f.Optional {
			return "", nil
		}
		return "", errors.New("must not be empty")
	}
	switch f.Kind {
	case kBool:
		b, err := strconv.ParseBool(v)
		if err != nil {
			return "", errors.New("must be true or false")
		}
		return strconv.FormatBool(b), nil
	case kInt:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return "", errors.New("must be a whole number")
		}
		if f.Min != nil && n < int64(*f.Min) || f.Max != nil && n > int64(*f.Max) {
			return "", fmt.Errorf("must be between %d and %d", *f.Min, *f.Max)
		}
		return strconv.FormatInt(n, 10), nil
	case kIP:
		a, err := netip.ParseAddr(v)
		if err != nil {
			return "", errors.New("is not an IP address")
		}
		return a.String(), nil
	case kEnum:
		for _, e := range f.Enum {
			if v == e {
				return v, nil
			}
		}
		return "", fmt.Errorf("must be one of %s", strings.Join(f.Enum, ", "))
	case kList:
		var out []string
		for _, x := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
			ok := false
			for _, e := range f.Enum {
				ok = ok || e == x
			}
			if !ok {
				return "", fmt.Errorf("%q is not one of %s", x, strings.Join(f.Enum, ", "))
			}
			out = append(out, x)
		}
		if len(out) == 0 {
			return "", errors.New("needs at least one application")
		}
		return strings.Join(out, ","), nil
	default: // text
		if f.Key == "ikev2.listen_addr_v6" {
			if _, err := netip.ParseAddr(v); err != nil {
				return "", errors.New("is not an IPv6 address")
			}
		}
		if f.Key == "ikev2.listen_ifname" && !reIfaceName.MatchString(v) {
			return "", errors.New("is not an interface name")
		}
		if f.Key == "bpf.xdp_interface" && !reIfaceName.MatchString(v) {
			return "", errors.New("is not an interface name")
		}
		if f.Key == "epdg.nodes" {
			if err := normNodes(v); err != nil {
				return "", err
			}
			return strings.Join(strings.Fields(v), " "), nil
		}
		if f.Key == "ikev2.listen_addrs" {
			var out []string
			seen := map[string]bool{}
			for _, a := range strings.Fields(v) {
				ip, err := netip.ParseAddr(a)
				if err != nil {
					return "", fmt.Errorf("%q is not an IP address", a)
				}
				if seen[ip.String()] {
					return "", fmt.Errorf("%s is listed twice", ip)
				}
				seen[ip.String()] = true
				out = append(out, ip.String())
			}
			return strings.Join(out, " "), nil
		}
		if f.Key == "gtp.tun_addr" {
			if _, err := netip.ParseAddr(v); err != nil {
				return "", errors.New("is not an IP address")
			}
		}
		if f.Key == "epdg.mcc" && !regexp.MustCompile(`^[0-9]{3}$`).MatchString(v) {
			return "", errors.New("is 3 digits")
		}
		if f.Key == "epdg.mnc" && !regexp.MustCompile(`^[0-9]{2,3}$`).MatchString(v) {
			return "", errors.New("is 2 or 3 digits")
		}
		if strings.HasSuffix(f.Key, "_file") || f.Key == "logging.file" {
			if !strings.HasPrefix(v, "/") {
				return "", errors.New("must be an absolute path")
			}
		}
		if strings.ContainsAny(v, " \t") {
			return "", errors.New("must not contain spaces")
		}
		return v, nil
	}
}

func normTerm(v string) (string, error) {
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return "", errors.New("must be an Erlang list, [ ... ]")
	}
	depth := 0
	inStr := false
	for _, r := range v {
		switch {
		case r == '"':
			inStr = !inStr
		case inStr:
		case r == '[' || r == '{' || r == '(':
			depth++
		case r == ']' || r == '}' || r == ')':
			depth--
			if depth < 0 {
				return "", errors.New("has unbalanced brackets")
			}
		}
	}
	if depth != 0 || inStr {
		return "", errors.New("has unbalanced brackets or quotes")
	}
	return v, nil
}

var reNodeID = regexp.MustCompile(`^[a-z0-9]{1,8}$`)

// normNodes checks epdg.nodes the way the ePDG does (internal/config ParseNodes).
func normNodes(v string) error {
	ids, addrs := map[string]bool{}, map[string]bool{}
	for _, f := range strings.Fields(v) {
		id, a, ok := strings.Cut(f, "=")
		if !ok || !reNodeID.MatchString(id) {
			return fmt.Errorf("%q is not id=address", f)
		}
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return fmt.Errorf("%q: %q is not an IP address", f, a)
		}
		if ids[id] || addrs[ip.String()] {
			return fmt.Errorf("%q repeats a node or an address", f)
		}
		ids[id], addrs[ip.String()] = true, true
	}
	return nil
}

// ---- the template baseline

var siteSubst = regexp.MustCompile(`@([A-Z0-9_]+)@`)

// renderTemplate fills a deploy/*.in template the way install.sh does (the same @NAME@ values).
func renderTemplate(tmpl string, site map[string]string) string {
	mnc := site["MNC"]
	n, _ := strconv.Atoi(mnc)
	vals := map[string]string{
		"EPDG_IP": site["EPDG_IP"], "AAA_IP": site["AAA_IP"], "PGW_GTPC_IP": site["PGW_GTPC_IP"],
		"MCC": site["MCC"], "MNC": mnc, "MNC3": fmt.Sprintf("%03d", n), "MNC_LENGTH": strconv.Itoa(len(mnc)),
		"XDP_IF": site["XDP_IF"], "XDP_MODE": orStr(site["XDP_MODE"], "native"),
	}
	for k, v := range nodeVars(site) {
		vals[k] = v
	}
	vals["AAA_APPS"], vals["STA_ANID"] = "swm, s6b, swx", orStr(site["STA_ANID"], "WLAN")
	vals["STA_EAP_AKA_BOOL"] = "true"
	if site["STA_EAP_AKA"] == "off" {
		vals["STA_EAP_AKA_BOOL"] = "false"
	}
	if site["AAA_STA"] != "off" {
		vals["AAA_APPS"] += ", sta"
	}
	return siteSubst.ReplaceAllStringFunc(tmpl, func(m string) string {
		if v, ok := vals[m[1:len(m)-1]]; ok {
			return v
		}
		return m
	})
}

// nodeVars is deploy/lib.sh node_vars: the per-node identity values of deploy/epdg.yaml.in (S2B_SOURCE, SWM_IDENTITY).
func nodeVars(site map[string]string) map[string]string {
	v := map[string]string{"EPDG_NODES": "", "S2B_IP": site["EPDG_IP"], "S2B_FROM_NODE": "false", "GTP_HOLD": "", "SWM_PER_NODE": "false", "SWM_LOCAL": site["EPDG_IP"], "LEGACY_LISTEN": site["EPDG_IP"]}
	s2bNode, swmNode := site["S2B_SOURCE"] == "node", site["SWM_IDENTITY"] == "node"
	if id := site["NODE_ID"]; id != "" {
		a, b := site["NODE_LOOPBACK"], site["PEER_LOOPBACK"]
		if id == "b" {
			a, b = b, a
		}
		v["EPDG_NODES"] = "a=" + a + " b=" + b
		if s2bNode {
			v["S2B_FROM_NODE"], v["GTP_HOLD"] = "true", site["EPDG_IP"]
		}
		if swmNode {
			v["SWM_PER_NODE"] = "true"
		}
	} else if s2bNode && site["NODE_LOOPBACK"] != "" {
		v["S2B_IP"] = site["NODE_LOOPBACK"]
	}
	if site["EPDG_MODE"] == "dual-active" && site["NODE_ID"] != "" {
		// deploy/lib.sh mode_vars: EPDG_IP is bucket 0, not local on the node without it
		v["GTP_HOLD"], v["SWM_LOCAL"], v["LEGACY_LISTEN"] = "", site["NODE_LOOPBACK"], `""`
	}
	return v
}

func stripYAMLComment(l string) string {
	if i := strings.IndexByte(l, '#'); i >= 0 {
		return l[:i]
	}
	return l
}

// parseYAMLValues reads the ePDG's flat two-level file the way internal/config does.
func parseYAMLValues(text string) map[string]string {
	out := map[string]string{}
	sect := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		l := stripYAMLComment(sc.Text())
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if !strings.HasPrefix(l, " ") && strings.HasSuffix(t, ":") {
			sect = strings.TrimSuffix(t, ":")
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok || sect == "" {
			continue
		}
		out[sect+"."+strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out
}

func (f SField) aaaRead(text string) (string, bool) {
	if len(f.aaa) == 0 {
		return "", false
	}
	t := f.aaa[0]
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "%%") || !strings.Contains(l, t.line) {
			continue
		}
		if m := t.re.FindStringSubmatch(l); m != nil {
			v := strings.TrimSpace(m[1])
			if f.Kind == kList {
				v = strings.Join(strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }), ",")
			}
			return v, true
		}
	}
	return "", false
}

// baseline is the kit's own value of every key it sets: the template filled from the site file.
func (st *Stack) baseline(kit string, site map[string]string) (map[string]string, string, error) {
	b, err := os.ReadFile(filepath.Join(kit, "deploy", st.Template))
	if err != nil {
		return nil, "", err
	}
	text := renderTemplate(string(b), site)
	out := map[string]string{}
	if st.Kind == "epdg" {
		for k, v := range parseYAMLValues(text) {
			out[k] = v
		}
	} else {
		for _, f := range st.Fields {
			if v, ok := f.aaaRead(text); ok {
				out[f.Key] = v
			}
		}
	}
	return out, text, nil
}

// ---- the overrides file

const overridesHeadEPDG = "# Written by the ePDG kit's management API (EasyManager): the settings changed from the kit's own.\n# install.sh merges them into epdg.yaml on every render. Edit them in EasyManager (ePDG, Configuration).\n"
const overridesHeadAAA = "%% Written by the ePDG kit's management API (EasyManager): the AAA settings changed from the kit's own.\n%% install.sh merges them into aaa.config on every render, as `section.key = value` lines.\n"

// ParseOverrides reads an overrides file into key -> canonical value. Unknown keys and bad values are errors.
func (st *Stack) ParseOverrides(text string) (map[string]string, error) {
	out := map[string]string{}
	var errs []string
	set := func(line int, key, v string) {
		f, ok := st.field(key)
		if !ok {
			errs = append(errs, fmt.Sprintf("line %d: unknown setting %s", line, key))
			return
		}
		n, err := f.normalize(v)
		if err != nil {
			errs = append(errs, fmt.Sprintf("line %d: %s %s", line, key, err))
			return
		}
		out[key] = n
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	sect := ""
	for n := 1; sc.Scan(); n++ {
		raw := sc.Text()
		if st.Kind == "epdg" {
			l := stripYAMLComment(raw)
			t := strings.TrimSpace(l)
			if t == "" {
				continue
			}
			if !strings.HasPrefix(l, " ") && strings.HasSuffix(t, ":") {
				sect = strings.TrimSuffix(t, ":")
				continue
			}
			k, v, ok := strings.Cut(t, ":")
			if !ok || sect == "" {
				errs = append(errs, fmt.Sprintf("line %d: expected 'key: value' under a section", n))
				continue
			}
			set(n, sect+"."+strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`))
			continue
		}
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "%") || strings.HasPrefix(t, "#") {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			errs = append(errs, fmt.Sprintf("line %d: expected 'section.key = value'", n))
			continue
		}
		set(n, strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`))
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	return out, nil
}

// FormatOverrides writes the overrides file, in the catalogue's order. Empty: no file content.
func (st *Stack) FormatOverrides(o map[string]string) string {
	if len(o) == 0 {
		return ""
	}
	var b strings.Builder
	if st.Kind == "epdg" {
		b.WriteString(overridesHeadEPDG)
		cur := ""
		for _, f := range st.Fields {
			v, ok := o[f.Key]
			if !ok {
				continue
			}
			sect, name, _ := strings.Cut(f.Key, ".")
			if sect != cur {
				fmt.Fprintf(&b, "%s:\n", sect)
				cur = sect
			}
			fmt.Fprintf(&b, "  %s: %s\n", name, v)
		}
		return b.String()
	}
	b.WriteString(overridesHeadAAA)
	for _, f := range st.Fields {
		if v, ok := o[f.Key]; ok {
			if f.Kind == kText || f.Kind == kIP {
				v = `"` + v + `"`
			}
			fmt.Fprintf(&b, "%s = %s\n", f.Key, v)
		}
	}
	return b.String()
}

// ---- the merge (what install.sh runs on every render)

// Merge applies overrides to a rendered file. Keys the file does not have are added (ePDG) or refused (AAA).
func (st *Stack) Merge(rendered string, o map[string]string) (string, error) {
	if len(o) == 0 {
		return rendered, nil
	}
	if st.Kind == "epdg" {
		return mergeYAML(st, rendered, o), nil
	}
	return mergeAAA(st, rendered, o)
}

func mergeYAML(st *Stack, text string, o map[string]string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	done := map[string]bool{}
	lastOf := map[string]int{} // section -> index of its last key line
	sect := ""
	for i, l := range lines {
		code := stripYAMLComment(l)
		t := strings.TrimSpace(code)
		if t == "" {
			continue
		}
		if !strings.HasPrefix(code, " ") && strings.HasSuffix(t, ":") {
			sect = strings.TrimSuffix(t, ":")
			lastOf[sect] = i
			continue
		}
		k, _, ok := strings.Cut(t, ":")
		if !ok || sect == "" {
			continue
		}
		lastOf[sect] = i
		key := sect + "." + strings.TrimSpace(k)
		if v, ok := o[key]; ok {
			indent := code[:len(code)-len(strings.TrimLeft(code, " "))]
			lines[i] = indent + strings.TrimSpace(k) + ": " + yamlVal(v)
			done[key] = true
		}
	}
	// keys the template lacks: after the section's last line, or a new section at the end
	var add []string
	for _, f := range st.Fields {
		if _, ok := o[f.Key]; ok && !done[f.Key] {
			add = append(add, f.Key)
		}
	}
	type ins struct {
		at   int
		text []string
	}
	var inserts []ins
	newSects := map[string][]string{}
	var order []string
	for _, key := range add {
		s, n, _ := strings.Cut(key, ".")
		l := "  " + n + ": " + yamlVal(o[key])
		if at, ok := lastOf[s]; ok {
			inserts = append(inserts, ins{at, []string{l}})
		} else {
			if _, seen := newSects[s]; !seen {
				order = append(order, s)
			}
			newSects[s] = append(newSects[s], l)
		}
	}
	sort.SliceStable(inserts, func(a, b int) bool { return inserts[a].at > inserts[b].at })
	for _, in := range inserts {
		lines = append(lines[:in.at+1], append(in.text, lines[in.at+1:]...)...)
	}
	for _, s := range order {
		lines = append(lines, "", s+":")
		lines = append(lines, newSects[s]...)
	}
	return strings.Join(lines, "\n") + "\n"
}

func yamlVal(v string) string { return v }

func mergeAAA(st *Stack, text string, o map[string]string) (string, error) {
	lines := strings.Split(text, "\n")
	for _, f := range st.Fields {
		v, ok := o[f.Key]
		if !ok {
			continue
		}
		for _, t := range f.aaa {
			hit := false
			for i, l := range lines {
				if strings.HasPrefix(strings.TrimSpace(l), "%%") || !strings.Contains(l, t.line) {
					continue
				}
				if m := t.re.FindStringSubmatchIndex(l); m != nil {
					out := v
					if f.Kind == kList {
						out = strings.ReplaceAll(v, ",", ", ")
					}
					lines[i] = l[:m[2]] + out + l[m[3]:]
					hit = true
					break
				}
			}
			if !hit && f.erl != "" {
				// A key the template does not write: added to the environment, after the AKA' network name.
				ins := v
				if f.Kind == kText {
					ins = `"` + v + `"`
				}
				for i, l := range lines {
					if !strings.HasPrefix(strings.TrimSpace(l), "%%") && strings.Contains(l, "{eap_aka_prime_network_name,") {
						lines[i] = l + ",\n   {" + f.erl + ", " + ins + "}"
						hit = true
						break
					}
				}
			}
			if !hit {
				return "", fmt.Errorf("the AAA template has no place for %s (this kit version's aaa.config.in changed): remove that override", f.Key)
			}
		}
	}
	return strings.Join(lines, "\n"), nil
}

// MergeFiles is `easycore-epdg-api merge-overrides KIND RENDERED OVERRIDES`: the rendered file is rewritten in place.
func MergeFiles(kind, rendered, overrides string) error {
	st := Stacks[kind]
	if st == nil {
		return fmt.Errorf("kind is epdg or aaa")
	}
	ob, err := os.ReadFile(overrides)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	o, err := st.ParseOverrides(string(ob))
	if err != nil {
		return fmt.Errorf("%s: %w", overrides, err)
	}
	rb, err := os.ReadFile(rendered)
	if err != nil {
		return err
	}
	out, err := st.Merge(string(rb), o)
	if err != nil {
		return err
	}
	if p := st.validateAll(effective(mustBaseline(st, string(rb)), o)); len(p) > 0 {
		return fmt.Errorf("the merged %s is invalid: %s", kind, strings.Join(p, "; "))
	}
	return os.WriteFile(rendered, []byte(out), 0o644)
}

func mustBaseline(st *Stack, text string) map[string]string {
	if st.Kind == "epdg" {
		return parseYAMLValues(text)
	}
	out := map[string]string{}
	for _, f := range st.Fields {
		if v, ok := f.aaaRead(text); ok {
			out[f.Key] = v
		}
	}
	return out
}

func effective(base, o map[string]string) map[string]string {
	e := map[string]string{}
	for k, v := range base {
		e[k] = v
	}
	for k, v := range o {
		e[k] = v
	}
	return e
}

// validateAll checks a whole effective model: each value, and what the ePDG's own validation requires together.
func (st *Stack) validateAll(eff map[string]string) []string {
	var errs []string
	for _, f := range st.Fields {
		v, has := eff[f.Key]
		if !has || v == "" {
			if f.Required && st.Kind == "epdg" {
				errs = append(errs, f.Key+" is required")
			}
			continue
		}
		if _, err := f.normalize(v); err != nil {
			errs = append(errs, f.Key+" "+err.Error())
		}
	}
	if st.Kind == "epdg" {
		if eff["swm.watchdog_timeout_seconds"] != "" && eff["swm.watchdog_interval_seconds"] != "" {
			t, _ := strconv.Atoi(eff["swm.watchdog_timeout_seconds"])
			i, _ := strconv.Atoi(eff["swm.watchdog_interval_seconds"])
			if t >= i && i > 0 {
				errs = append(errs, "swm.watchdog_timeout_seconds should be shorter than swm.watchdog_interval_seconds")
			}
		}
		if eff["ikev2.dpd_enabled"] == "true" {
			d, _ := strconv.Atoi(eff["ikev2.dpd_delay"])
			t, _ := strconv.Atoi(eff["ikev2.dpd_timeout"])
			if d > 0 && t > 0 && t < d {
				errs = append(errs, "ikev2.dpd_timeout must not be shorter than ikev2.dpd_delay")
			}
		}
		if eff["api.enabled"] == "false" {
			errs = append(errs, "api.enabled: the admin API is what EasyManager's Subscribers, Sessions and Data Plane pages read; turning it off is refused here (set it by hand if you really mean it)")
		}
	}
	return errs
}
