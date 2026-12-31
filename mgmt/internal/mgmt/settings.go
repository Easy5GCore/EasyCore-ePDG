package mgmt

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Field describes one key of the kit's site file (deploy/site.env.example).
type Field struct {
	Key      string `json:"key"`
	Group    string `json:"group" doc:"service, plmn, data plane, network, pair"`
	Kind     string `json:"kind" doc:"ipv4, ipv4list, cidrlist, iface, int, enum, text, wgkey, plmn, ospfkey"`
	Label    string `json:"label"`
	Help     string `json:"help"`
	Required bool   `json:"required"`
	PerNode  bool   `json:"per_node"`
	// Network keys change the host's network: applying them arms the 120 s confirm.
	Network bool     `json:"network"`
	Secret  bool     `json:"secret"`
	Enum    []string `json:"enum,omitempty"`
	Default string   `json:"default,omitempty"`
}

// Fields is the whole site-file model, in the file's order. site.env.example is the reference.
var Fields = []Field{
	{Key: "EPDG_IP", Group: "service", Kind: "ipv4", Label: "ePDG Service Address", Help: "IKE (SWu), S2b GTP-C and GTP-U, and the SWm client. On a pair, the floating address.", Required: true, Network: true},
	{Key: "AAA_IP", Group: "service", Kind: "ipv4", Label: "AAA Service Address", Help: "Diameter on TCP 3868: SWm from the ePDG, SWx with the HSS, S6b from the PGW.", Required: true, Network: true},
	{Key: "PGW_GTPC_IP", Group: "service", Kind: "ipv4", Label: "Core SMF/PGW-C GTP-C Address", Help: "The S2b peer.", Required: true},
	{Key: "MCC", Group: "plmn", Kind: "plmn", Label: "MCC", Help: "Home PLMN, 3 digits.", Required: true},
	{Key: "MNC", Group: "plmn", Kind: "plmn", Label: "MNC", Help: "Home PLMN, 2 or 3 digits.", Required: true},
	{Key: "XDP_IF", Group: "data plane", Kind: "iface", Label: "XDP Interface", Help: "The interface that carries IKE, ESP and GTP-U; the XDP data plane attaches here.", Required: true, PerNode: true},
	{Key: "XDP_MODE", Group: "data plane", Kind: "enum", Enum: []string{"native", "generic"}, Label: "XDP Mode", Help: "Driver XDP (native) or generic.", Default: "native"},
	{Key: "NODE_NAME", Group: "network", Kind: "text", Label: "Host Name", Help: "Also the FRR host name.", PerNode: true, Network: true},
	{Key: "TRANSIT_IF", Group: "network", Kind: "iface", Label: "Transit Interface", Help: "The second NIC; the management NIC stays with your netplan.", PerNode: true, Network: true},
	{Key: "TRANSIT_IP", Group: "network", Kind: "ipv4", Label: "Transit Address", PerNode: true, Network: true},
	{Key: "TRANSIT_PREFIX", Group: "network", Kind: "int", Label: "Transit Prefix Length", Default: "24", Network: true},
	{Key: "TRANSIT_GW", Group: "network", Kind: "ipv4", Label: "Transit Gateway", Network: true},
	{Key: "TRANSIT_MTU", Group: "network", Kind: "int", Label: "Transit MTU", Help: "Only when the network is bigger than native XDP allows (virtio-net: 3000 or less).", Network: true},
	{Key: "OSPF_AREA", Group: "network", Kind: "text", Label: "OSPF Area", Default: "0.0.0.0", Network: true},
	{Key: "OSPF_IMPORT_NETS", Group: "network", Kind: "cidrlist", Label: "OSPF Import Networks", Help: "Networks whose /32s OSPF may install here. Space separated.", Network: true},
	{Key: "OSPF_DENY_NETS", Group: "network", Kind: "cidrlist", Label: "OSPF Deny Networks", Help: "Networks OSPF must never install (UE pools).", Network: true},
	{Key: "OSPF_AUTH_KEY", Group: "network", Kind: "ospfkey", Label: "OSPF Authentication Key", Help: "A message-digest (MD5) key for the transit link, 1 to 16 characters; the same on every router of the link. Empty: no authentication.", Network: true, Secret: true},
	{Key: "OSPF_HELLO", Group: "network", Kind: "int", Label: "OSPF Hello Interval", Help: "Seconds, 1 to 65535. Empty: the default (10).", Network: true},
	{Key: "OSPF_DEAD", Group: "network", Kind: "int", Label: "OSPF Dead Interval", Help: "Seconds, 1 to 65535, longer than the hello interval. Empty: the default (40).", Network: true},
	{Key: "OSPF_COST", Group: "network", Kind: "int", Label: "OSPF Interface Cost", Help: "1 to 65535. Empty: the default.", Network: true},
	{Key: "OSPF_BFD", Group: "network", Kind: "enum", Enum: []string{"yes", "no"}, Label: "OSPF BFD", Help: "BFD on the transit link: the router sees a dead node in about interval x multiplier instead of the OSPF dead interval, so a pair node takes over in seconds. The router must run BFD for OSPF on that link too; without it the session stays down and OSPF works as before.", Default: "no", Network: true},
	{Key: "OSPF_BFD_INTERVAL", Group: "network", Kind: "int", Label: "BFD Interval", Help: "Milliseconds, 10 to 60000: the transmit and receive interval. The slower side of the link wins. Empty: 1000 (a 3 s detection with the default multiplier; lower it only on hosts that never stall).", Network: true},
	{Key: "OSPF_BFD_MULTIPLIER", Group: "network", Kind: "int", Label: "BFD Multiplier", Help: "Missed packets before the session goes down, 2 to 255. Empty: 3.", Network: true},
	{Key: "SERVICE_IPS_EXTRA", Group: "network", Kind: "ipv4list", Label: "Extra Service Addresses", Help: "More service /32s on svc0; they float with the pair.", Network: true},
	{Key: "NODE_LOOPBACK", Group: "network", Kind: "ipv4", Label: "Node Loopback", Help: "This node's own /32, announced into OSPF. Required on a pair node.", PerNode: true, Network: true},
	{Key: "WIFI_ROUTES", Group: "network", Kind: "cidrlist", Label: "Wi-Fi Routes", Help: "The phones' Wi-Fi networks, reached through the transit gateway.", Network: true},
	{Key: "S2B_SOURCE", Group: "service", Kind: "enum", Enum: []string{"service", "node"}, Label: "S2b Source Address", Help: "service: S2b GTP-C and GTP-U on the ePDG service address. node: on this node's loopback, so each node of a pair is its own GTP peer of the core's SMF; the core must accept the node addresses first (EasyOpen5GS plan ims.epdg_nodes). The same on both nodes, set once both run this release.", Default: "service"},
	{Key: "SWM_IDENTITY", Group: "service", Kind: "enum", Enum: []string{"shared", "node"}, Label: "SWm Identity", Help: "shared: one SWm Origin-Host for the pair. node: epdg-a and epdg-b, each node its own Diameter peer of the AAA (a pair only). The same on both nodes, set once both run this release.", Default: "shared"},
	{Key: "AAA_STA", Group: "service", Kind: "enum", Enum: []string{"on", "off"}, Label: "STa For A TWAG", Help: "on: the AAA also serves the STa application (TS 29.273, trusted WLAN) on its Diameter address, so a TWAG can connect and authenticate Hotspot 2.0 phones; any TWAG that connects is accepted, each node with its own Origin-Host. The ePDG, the HSS and the SMF are not affected. off: SWm, SWx and S6b only. The same on both nodes.", Default: "on"},
	{Key: "STA_ANID", Group: "service", Kind: "text", Label: "STa Access Network Identity", Help: "The network name in EAP-AKA' on STa. WLAN for a trusted WLAN (TS 24.302 6.4.2.4.5): the phone computes with the same one, a different name makes every STa authentication fail its MAC check. SWm (EAP-AKA) does not use it.", Default: "WLAN"},
	{Key: "STA_EAP_AKA", Group: "service", Kind: "enum", Enum: []string{"on", "off"}, Label: "STa EAP-AKA", Help: "on: STa also runs EAP-AKA (type 23) next to EAP-AKA' (type 50), chosen by the first digit of the phone's NAI (0 = EAP-AKA, 6 = EAP-AKA'; anything else is EAP-AKA'). iPhones document EAP types 18 and 23 for Hotspot 2.0, not 50. EAP-AKA needs no network name. off: EAP-AKA' only. The same on both nodes.", Default: "on"},
	{Key: "EPDG_MODE", Group: "service", Kind: "enum", Enum: []string{"active-standby", "dual-active"}, Label: "ePDG Mode", Help: "active-standby: one node serves the ePDG, the other waits. dual-active: the ePDG serves on both nodes, each holding some of the SWu address buckets (SWU_BUCKETS); the AAA stays active-standby. Needs a pair with S2B_SOURCE and SWM_IDENTITY set to node, SWU_BUCKETS, and a controller with dual-active support. Switch modes with POST /api/v1/ha/mode, not by editing this alone: the kit's written sequence moves one node at a time.", Default: "active-standby", Network: true},
	{Key: "SWU_BUCKETS", Group: "service", Kind: "ipv4list", Label: "SWu Address Buckets", Help: "2 to 16 IPv4 addresses (an even number), space separated; the first is the ePDG Service Address (bucket 0). The ePDG's IKE listens on every one in both modes; in dual-active each is held by one node at a time and announced into OSPF by it. Not the AAA address. Keep them inside the OSPF import networks. Empty: no buckets.", Network: true},
	{Key: "SWU_PREFERRED", Group: "service", Kind: "text", Label: "Preferred Node Per Bucket", Help: "One of a or b for each bucket, space separated, in the order of SWu Address Buckets: the node that takes that bucket by default. Empty: a b a b ... (even buckets to node a).", Default: ""},
	{Key: "SWU_WEIGHT_A", Group: "service", Kind: "int", Label: "Weight Of Node A", Help: "0 to 100, not both weights 0. The preferred split of the SWu address buckets: node A prefers round(buckets x A / (A + B)) of them, at least one for each node with a weight; 0 means that node prefers none. A call runs on the node that holds the phone's tunnel, and the tunnel lands on the node that holds the SWu address the phone connected to: the weights act when a phone attaches, never on a call in progress. Applied live (no restart).", Default: "50"},
	{Key: "SWU_WEIGHT_B", Group: "service", Kind: "int", Label: "Weight Of Node B", Help: "0 to 100, not both weights 0. See Weight Of Node A. Applied live (no restart).", Default: "50"},
	{Key: "BUCKET_AUTO_HANDBACK", Group: "service", Kind: "enum", Enum: []string{"on", "off"}, Label: "Automatic Hand Back", Help: "on: a preferred node takes its buckets back after a failover, once the hold-down has passed and no call is up on them. off: buckets stay where they are until an operator uses Hand Back. Applied live.", Default: "on"},
	{Key: "BUCKET_HOLD_DOWN", Group: "service", Kind: "text", Label: "Hold-Down Before Hand Back", Help: "1m to 24h (10m, 2h): how long a preferred node waits before it takes a bucket back. Applied live.", Default: "10m"},
	{Key: "BUCKET_MAX_MOVES", Group: "service", Kind: "int", Label: "Max Bucket Moves Per 10 Minutes", Help: "1 to 100: moves across the pair in 10 minutes (hand-backs and operator moves; a forced move is not counted). A bucket that moves too often is pinned. Applied live.", Default: "6"},
	{Key: "CALL_QUIET_SEC", Group: "service", Kind: "int", Label: "Call-Free Window (Seconds)", Help: "1 to 3600: a tunnel counts as call-free when no media above the RTP rate passed in this window. Applied live.", Default: "30"},
	{Key: "CALL_RTP_BPS", Group: "service", Kind: "int", Label: "Call Media Threshold (Bytes Per Second)", Help: "1 to 10000000: media at or above this rate is a call. Applied live.", Default: "8000"},
	{Key: "NODE_ID", Group: "pair", Kind: "enum", Enum: []string{"a", "b"}, Label: "Node Letter", Help: "Set on a pair node only.", PerNode: true},
	{Key: "MGMT_IP", Group: "pair", Kind: "ipv4", Label: "Management Address", PerNode: true},
	{Key: "LINK_IP", Group: "pair", Kind: "ipv4", Label: "Pair Link Address (ha0)", PerNode: true},
	{Key: "UPSTREAM_RID", Group: "pair", Kind: "ipv4", Label: "Upstream Router ID", Help: "The OSPF router id of the upstream router.", PerNode: true},
	{Key: "WG_PORT", Group: "pair", Kind: "int", Label: "WireGuard Port", Default: "51820", PerNode: true},
	{Key: "PEER_NODE_NAME", Group: "pair", Kind: "text", Label: "Peer Host Name", PerNode: true},
	{Key: "PEER_MGMT_IP", Group: "pair", Kind: "ipv4", Label: "Peer Management Address", PerNode: true},
	{Key: "PEER_TRANSIT_IP", Group: "pair", Kind: "ipv4", Label: "Peer Transit Address", PerNode: true},
	{Key: "PEER_LOOPBACK", Group: "pair", Kind: "ipv4", Label: "Peer Loopback", PerNode: true},
	{Key: "PEER_LINK_IP", Group: "pair", Kind: "ipv4", Label: "Peer Link Address", PerNode: true},
	{Key: "PEER_WG_PUBLIC_KEY", Group: "pair", Kind: "wgkey", Label: "Peer WireGuard Public Key", Help: "A public key: the line `pair.sh keys` prints on the peer.", PerNode: true},
}

var fieldByKey = func() map[string]Field {
	m := map[string]Field{}
	for _, f := range Fields {
		m[f.Key] = f
	}
	return m
}()

// parseSite reads KEY=VALUE lines the way deploy/lib.sh read_site does:
// comments, a trailing # comment, one pair of double quotes, unknown keys refused.
func parseSite(data string) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		k, v, ok := strings.Cut(line, "=")
		k = strings.Join(strings.Fields(k), "")
		if k == "" || strings.HasPrefix(k, "#") {
			continue
		}
		if !ok {
			v = ""
		}
		if i := strings.Index(v, "#"); i >= 0 {
			v = v[:i]
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		if _, known := fieldByKey[k]; !known {
			return nil, fmt.Errorf("line %d: unknown setting %s", n, k)
		}
		out[k] = v
	}
	return out, nil
}

func (s *Server) readSite() (map[string]string, error) {
	b, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		return map[string]string{}, err
	}
	return parseSite(string(b))
}

var (
	reIface = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
	reWG    = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	reName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
	// reOSPFKey is what deploy/network.sh accepts as the key of "ip ospf message-digest-key": FRR takes at most 16 characters.
	reOSPFKey = regexp.MustCompile(`^[A-Za-z0-9._+/=@%^~:,-]{1,16}$`)
)

var reHold = regexp.MustCompile(`^([0-9]{1,4})([mh])$`)

func holdMinutes(m []string) int {
	n, _ := strconv.Atoi(m[1])
	if m[2] == "h" {
		n *= 60
	}
	return n
}

// liveKeys are the keys a dual-active node takes without a restart or a re-render of anything but the controller's file:
// the controller re-reads them with `easycore-ha buckets reload`.
var liveKeys = map[string]bool{"SWU_WEIGHT_A": true, "SWU_WEIGHT_B": true, "BUCKET_AUTO_HANDBACK": true, "BUCKET_HOLD_DOWN": true,
	"BUCKET_MAX_MOVES": true, "CALL_QUIET_SEC": true, "CALL_RTP_BPS": true, "SWU_PREFERRED": true}

func cidrOK(c string) bool { _, err := netip.ParsePrefix(c); return err == nil }
func ipOK(c string) bool   { a, err := netip.ParseAddr(c); return err == nil && a.Is4() }

// validateValue checks one value against its field.
func validateValue(f Field, v string) error {
	if v == "" {
		return nil
	}
	if strings.ContainsAny(v, "\n\r\"#$`\\") {
		return errors.New("must not contain a newline, quote, # or shell characters")
	}
	switch f.Kind {
	case "ipv4":
		if !ipOK(v) {
			return errors.New("is not an IPv4 address")
		}
	case "ipv4list":
		for _, x := range strings.Fields(v) {
			if !ipOK(x) {
				return fmt.Errorf("%q is not an IPv4 address", x)
			}
		}
	case "cidrlist":
		for _, x := range strings.Fields(v) {
			if !cidrOK(x) {
				return fmt.Errorf("%q is not a CIDR", x)
			}
		}
	case "iface":
		if !reIface.MatchString(v) {
			return errors.New("is not an interface name")
		}
	case "int":
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err != nil || fmt.Sprint(n) != v || n < 0 || (n > 65535 && f.Key != "CALL_RTP_BPS") {
			return errors.New("is not a number")
		}
		if f.Key == "TRANSIT_PREFIX" && n > 32 {
			return errors.New("must be 0 to 32")
		}
		switch f.Key {
		case "OSPF_HELLO", "OSPF_DEAD", "OSPF_COST":
			if n < 1 {
				return errors.New("must be 1 to 65535")
			}
		case "SWU_WEIGHT_A", "SWU_WEIGHT_B":
			if n > 100 {
				return errors.New("must be 0 to 100")
			}
		case "BUCKET_MAX_MOVES":
			if n < 1 || n > 100 {
				return errors.New("must be 1 to 100")
			}
		case "CALL_QUIET_SEC":
			if n < 1 || n > 3600 {
				return errors.New("must be 1 to 3600 seconds")
			}
		case "CALL_RTP_BPS":
			if n < 1 || n > 10000000 {
				return errors.New("must be 1 to 10000000 bytes per second")
			}
		case "OSPF_BFD_INTERVAL":
			if n < 10 || n > 60000 {
				return errors.New("must be 10 to 60000 ms")
			}
		case "OSPF_BFD_MULTIPLIER":
			if n < 2 || n > 255 {
				return errors.New("must be 2 to 255")
			}
		}
	case "ospfkey":
		if !reOSPFKey.MatchString(v) {
			return errors.New("must be 1 to 16 characters (letters, digits and . _ + / = @ % ^ ~ : , -)")
		}
	case "enum":
		for _, e := range f.Enum {
			if v == e {
				return nil
			}
		}
		return fmt.Errorf("must be one of %s", strings.Join(f.Enum, ", "))
	case "wgkey":
		if !reWG.MatchString(v) {
			return errors.New("is not a WireGuard public key (44 characters of base64)")
		}
	case "plmn":
		re := map[string]string{"MCC": `^[0-9]{3}$`, "MNC": `^[0-9]{2,3}$`}[f.Key]
		if !regexp.MustCompile(re).MatchString(v) {
			return errors.New("has the wrong number of digits")
		}
	case "text":
		if f.Key == "BUCKET_HOLD_DOWN" {
			if m := reHold.FindStringSubmatch(v); m == nil || holdMinutes(m) < 1 || holdMinutes(m) > 1440 {
				return errors.New("must be 1m to 24h (10m, 2h)")
			}
		} else if f.Key == "SWU_PREFERRED" {
			for _, x := range strings.Fields(v) {
				if x != "a" && x != "b" {
					return fmt.Errorf("%q is not a or b", x)
				}
			}
		} else if f.Key == "OSPF_AREA" {
			if !ipOK(v) {
				return errors.New("is not an area in dotted form (0.0.0.0)")
			}
		} else if !reName.MatchString(v) {
			return errors.New("is not a host name")
		}
	}
	return nil
}

// validateSite checks a whole site model.
func validateSite(vals map[string]string) []string {
	var errs []string
	for _, f := range Fields {
		v := vals[f.Key]
		if f.Required && v == "" {
			errs = append(errs, f.Key+" is required")
			continue
		}
		if err := validateValue(f, v); err != nil {
			errs = append(errs, f.Key+" "+err.Error())
		}
	}
	if vals["EPDG_IP"] != "" && vals["EPDG_IP"] == vals["AAA_IP"] {
		errs = append(errs, "EPDG_IP and AAA_IP must be two addresses")
	}
	if vals["OSPF_HELLO"] != "" || vals["OSPF_DEAD"] != "" {
		hello, dead := 10, 40
		if v, err := strconv.Atoi(vals["OSPF_HELLO"]); err == nil {
			hello = v
		}
		if v, err := strconv.Atoi(vals["OSPF_DEAD"]); err == nil {
			dead = v
		}
		if dead <= hello {
			errs = append(errs, fmt.Sprintf("OSPF_DEAD (%d) must be longer than OSPF_HELLO (%d); the defaults are 40 and 10", dead, hello))
		}
	}
	if vals["SWM_IDENTITY"] == "node" && vals["NODE_ID"] == "" {
		errs = append(errs, "SWM_IDENTITY node is for a pair node (NODE_ID set)")
	}
	if vals["S2B_SOURCE"] == "node" && vals["NODE_LOOPBACK"] == "" {
		errs = append(errs, "S2B_SOURCE node needs NODE_LOOPBACK, the node's own address")
	}
	errs = append(errs, validateBuckets(vals)...)
	wa, wb := orStr(vals["SWU_WEIGHT_A"], "50"), orStr(vals["SWU_WEIGHT_B"], "50")
	if a, e1 := strconv.Atoi(wa); e1 == nil {
		if b, e2 := strconv.Atoi(wb); e2 == nil && a == 0 && b == 0 {
			errs = append(errs, "SWU_WEIGHT_A and SWU_WEIGHT_B must not both be 0: no node would take a bucket")
		}
	}
	if vals["NODE_ID"] != "" {
		for _, k := range []string{"MGMT_IP", "TRANSIT_IP", "NODE_LOOPBACK", "LINK_IP", "UPSTREAM_RID", "PEER_NODE_NAME", "PEER_MGMT_IP", "PEER_TRANSIT_IP", "PEER_LOOPBACK", "PEER_LINK_IP"} {
			if vals[k] == "" {
				errs = append(errs, k+" is required on a pair node (NODE_ID is set)")
			}
		}
		if vals["LINK_IP"] != "" && vals["LINK_IP"] == vals["PEER_LINK_IP"] {
			errs = append(errs, "LINK_IP and PEER_LINK_IP must differ")
		}
	}
	return errs
}

// validateBuckets is deploy/lib.sh mode_vars: EPDG_MODE, SWU_BUCKETS and SWU_PREFERRED.
func validateBuckets(vals map[string]string) []string {
	var errs []string
	b := strings.Fields(vals["SWU_BUCKETS"])
	mode := vals["EPDG_MODE"]
	if len(b) > 0 {
		seen := map[string]bool{}
		for _, a := range b {
			if seen[a] {
				errs = append(errs, "SWU_BUCKETS lists "+a+" twice")
			}
			seen[a] = true
			if a == vals["AAA_IP"] {
				errs = append(errs, "SWU_BUCKETS must not list AAA_IP ("+a+")")
			}
			for _, x := range strings.Fields(vals["SERVICE_IPS_EXTRA"]) {
				if x == a {
					errs = append(errs, "SWU_BUCKETS lists "+a+", which is also in SERVICE_IPS_EXTRA")
				}
			}
		}
		if len(b) < 2 || len(b) > 16 || len(b)%2 != 0 {
			errs = append(errs, fmt.Sprintf("SWU_BUCKETS must list 2 to 16 addresses, an even number (got %d)", len(b)))
		}
		if vals["EPDG_IP"] != "" && b[0] != vals["EPDG_IP"] {
			errs = append(errs, "the first address of SWU_BUCKETS must be EPDG_IP ("+vals["EPDG_IP"]+"), bucket 0")
		}
		if p := strings.Fields(vals["SWU_PREFERRED"]); len(p) > 0 && len(p) != len(b) {
			errs = append(errs, fmt.Sprintf("SWU_PREFERRED must give one of a or b for each of the %d buckets (got %d)", len(b), len(p)))
		}
	} else if vals["SWU_PREFERRED"] != "" {
		errs = append(errs, "SWU_PREFERRED needs SWU_BUCKETS")
	}
	if mode == "dual-active" {
		if len(b) == 0 {
			errs = append(errs, "EPDG_MODE dual-active needs SWU_BUCKETS (the SWu addresses the two nodes share, the first is EPDG_IP)")
		}
		if vals["NODE_ID"] == "" {
			errs = append(errs, "EPDG_MODE dual-active is for a pair node (NODE_ID set)")
		}
		if vals["S2B_SOURCE"] != "node" {
			errs = append(errs, "EPDG_MODE dual-active needs S2B_SOURCE node: both nodes serve, each is its own GTP peer of the core")
		}
		if vals["SWM_IDENTITY"] != "node" {
			errs = append(errs, "EPDG_MODE dual-active needs SWM_IDENTITY node: both nodes serve, each is its own Diameter peer of the AAA")
		}
	}
	return errs
}

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func (s *Server) baseFile() string    { return filepath.Join(s.cfg.State, "site.env.base") }
func (s *Server) appliedFile() string { return filepath.Join(s.cfg.State, "site.env.applied") }

func redact(vals map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range vals {
		if fieldByKey[k].Secret && v != "" {
			v = "********"
		}
		out[k] = v
	}
	return out
}

// handEdits lists the keys whose value in the site file differs from the
// last version this API wrote (the base): somebody edited them by hand.
func (s *Server) handEdits(cur map[string]string) []string {
	b, err := os.ReadFile(s.baseFile())
	if err != nil {
		return nil
	}
	base, err := parseSite(string(b))
	if err != nil {
		return nil
	}
	var out []string
	for _, f := range Fields {
		if base[f.Key] != cur[f.Key] {
			out = append(out, f.Key)
		}
	}
	return out
}

func (s *Server) renderedConflicts() []string {
	var out []string
	for _, root := range []string{s.cfg.Prefix, "/etc/epdg", "/etc/default", "/etc/systemd/system", "/etc/sysctl.d", "/etc/frr", "/etc/systemd/network"} {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() && strings.Contains(p, "/.base") {
				return filepath.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(p, ".new") {
				out = append(out, p)
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request, _ *Owner) {
	raw, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		s.problem(w, 404, "settings.none", "no site file "+s.cfg.Site+": the kit is not installed on this node")
		return
	}
	cur, err := parseSite(string(raw))
	if err != nil {
		s.problem(w, 422, "settings.parse", err.Error())
		return
	}
	s.netMu.Lock()
	pend := s.pend
	s.netMu.Unlock()
	s.json(w, 200, map[string]any{
		"fields": Fields, "values": redact(cur), "hash": sha(raw), "hand_edited": s.handEdits(cur),
		"validation": validateSite(cur), "pending_confirm": pend.view(s.cfg.Now()), "kept_new_files": s.renderedConflicts(),
		"applied_differs": s.appliedHash() != sha(raw),
	})
}

func (s *Server) appliedHash() string {
	b, err := os.ReadFile(s.appliedFile())
	if err != nil {
		return ""
	}
	return sha(b)
}

type putSettingsIn struct {
	Values map[string]string `json:"values"`
	// Hash is the hash GET /settings returned: the write is refused when the file changed since.
	Hash string `json:"hash"`
	// AcceptHandEdits lets the write change a key somebody edited by hand.
	AcceptHandEdits bool `json:"accept_hand_edits"`
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in putSettingsIn
	if !s.decode(w, r, &in) {
		return
	}
	var resp map[string]any
	var status int
	var code, detail string
	_ = s.jobs.RunSync(func() error {
		resp, status, code, detail = s.writeSettings(in)
		return nil
	})
	if status != 200 {
		s.problem(w, status, code, detail)
		return
	}
	s.audit.Write(AuditEntry{Action: "settings.write", Result: "ok", Remote: clientIP(r), Detail: map[string]any{"keys": resp["changed"]}})
	s.json(w, 200, resp)
}

func (s *Server) writeSettings(in putSettingsIn) (map[string]any, int, string, string) {
	raw, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		return nil, 404, "settings.none", "no site file " + s.cfg.Site
	}
	if in.Hash != "" && in.Hash != sha(raw) {
		return nil, 409, "settings.changed", "the site file changed since you read it: read it again"
	}
	cur, err := parseSite(string(raw))
	if err != nil {
		return nil, 422, "settings.parse", err.Error()
	}
	next := map[string]string{}
	for k, v := range cur {
		next[k] = v
	}
	changed := []string{}
	for k, v := range in.Values {
		f, ok := fieldByKey[k]
		if !ok {
			return nil, 422, "settings.key", "unknown setting " + k
		}
		if f.Secret && v == "********" {
			continue
		}
		v = strings.TrimSpace(v)
		if err := validateValue(f, v); err != nil {
			return nil, 422, "settings.invalid", k + " " + err.Error()
		}
		if next[k] != v {
			next[k] = v
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	if errs := validateSite(next); len(errs) > 0 {
		return nil, 422, "settings.invalid", strings.Join(errs, "; ")
	}
	// the hand-edit rule: a key somebody edited by hand since the last write is never changed silently
	if !in.AcceptHandEdits {
		hand := map[string]bool{}
		for _, k := range s.handEdits(cur) {
			hand[k] = true
		}
		var clash []string
		for _, k := range changed {
			if hand[k] {
				clash = append(clash, k)
			}
		}
		if len(clash) > 0 {
			return nil, 409, "settings.hand_edited", "edited by hand since the last write, so not changed: " + strings.Join(clash, ", ") + " (send accept_hand_edits to take your value)"
		}
	}
	if len(changed) == 0 {
		return map[string]any{"changed": changed, "hash": sha(raw)}, 200, "", ""
	}
	out := renderSite(string(raw), next, changed)
	mode := os.FileMode(0o644)
	if next["OSPF_AUTH_KEY"] != "" {
		mode = 0o600 // the OSPF key is a secret; only root's scripts read the site file
	}
	if err := writeFile(s.cfg.Site, []byte(out), mode); err != nil {
		return nil, 500, "internal", err.Error()
	}
	if _, err := os.Stat(s.baseFile()); err != nil {
		_ = writeFile(s.baseFile(), raw, 0o600) // the first write: the file as it was is the base of the hand edits
	}
	// from here the API's version is the base, except for keys still edited by hand
	base := out
	_ = writeFile(s.baseFile(), []byte(base), 0o600)
	return map[string]any{"changed": changed, "hash": sha([]byte(out)), "network": s.touchesNetwork(changed)}, 200, "", ""
}

func (s *Server) touchesNetwork(keys []string) bool {
	for _, k := range keys {
		if fieldByKey[k].Network {
			return true
		}
	}
	return false
}

// renderSite changes the given keys in place (comments and order stay) and appends keys the file lacks.
func renderSite(raw string, vals map[string]string, keys []string) string {
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	done := map[string]bool{}
	for i, line := range lines {
		k, _, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || strings.HasPrefix(k, "#") || !want[k] {
			continue
		}
		if vals[k] == "" {
			lines[i] = "# " + k + "=" // unset: the key stays visible as a comment
		} else {
			lines[i] = k + "=" + quoteIfNeeded(vals[k])
		}
		done[k] = true
	}
	for _, k := range keys {
		if !done[k] && vals[k] != "" {
			lines = append(lines, k+"="+quoteIfNeeded(vals[k]))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func quoteIfNeeded(v string) string {
	if strings.ContainsAny(v, " \t") {
		return `"` + v + `"`
	}
	return v
}

// ---- apply: the kit's own install.sh, network.sh and pair.sh render, as a job

type applyIn struct {
	DryRun bool `json:"dry_run"`
	// ConfirmNetwork (default true) arms the 120 s confirm when network keys changed.
	ConfirmNetwork *bool `json:"confirm_network"`
	// Restart lists what a stack-settings change restarts on the active node of a pair ("epdg", "aaa"). On a
	// standalone host install.sh restarts the stack itself when a rendered file changed.
	Restart []string `json:"restart"`
	// Network re-runs network.sh although no network key changed: it applies what a kit update renders
	// differently (an FRR timer, a networkd option). network.sh writes only what differs and restarts FRR
	// only when frr.conf changed. The settings are the same, so there is nothing to confirm or revert.
	Network bool `json:"network"`
	// Force: on a dual-active pair node a network change that restarts FRR drains the node first (its buckets move to
	// the peer, call-free); Force drains although calls are up on them.
	Force bool `json:"force"`
}

func (s *Server) applySettings(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in applyIn
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	raw, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		s.problem(w, 404, "settings.none", "no site file "+s.cfg.Site)
		return
	}
	cur, err := parseSite(string(raw))
	if err != nil {
		s.problem(w, 422, "settings.parse", err.Error())
		return
	}
	if errs := validateSite(cur); len(errs) > 0 {
		s.problem(w, 422, "settings.invalid", strings.Join(errs, "; "))
		return
	}
	appliedRaw, netChanged := s.applyPlan(cur)
	confirm := in.ConfirmNetwork == nil || *in.ConfirmNetwork
	ha := cur["NODE_ID"] != ""
	if ha && cur["EPDG_MODE"] == "dual-active" && len(appliedRaw) > 0 && onlyLiveKeys(appliedRaw, cur) {
		// only the load-balancing keys changed: the controller's file is rendered again and the controller reloads it,
		// nothing is restarted and no network file is touched
		title := "Apply the load-balancing settings (live)"
		j, err := s.jobs.Submit("settings.apply", title, func(ctx context.Context, jc *JobCtx) error {
			return s.doApplyLive(ctx, jc, raw, in.DryRun)
		})
		if err != nil {
			s.problem(w, 429, "busy", err.Error())
			return
		}
		s.audit.Write(AuditEntry{Action: "settings.apply", Target: j.ID, Result: "queued", Remote: clientIP(r), Detail: map[string]any{"dry_run": in.DryRun, "live": true}})
		s.json(w, 202, map[string]any{"job_id": j.ID, "network_changed": false, "network_rerender": false, "confirm_armed": false, "live": true})
		return
	}
	title := "Apply the site settings"
	if in.DryRun {
		title = "Show what applying the site settings would change"
	}
	j, err := s.jobs.Submit("settings.apply", title, func(ctx context.Context, jc *JobCtx) error {
		return s.doApply(ctx, jc, raw, appliedRaw, ha, netChanged, in.Network, in.DryRun, confirm, true, in.Force, in.Restart)
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "settings.apply", Target: j.ID, Result: "queued", Remote: clientIP(r), Detail: map[string]any{"dry_run": in.DryRun, "network_changed": netChanged, "network": in.Network}})
	s.json(w, 202, map[string]any{"job_id": j.ID, "network_changed": netChanged, "network_rerender": in.Network || netChanged, "confirm_armed": netChanged && confirm && !in.DryRun})
}

// onlyLiveKeys: the keys that differ between the applied site file and cur are all live keys, and there is at least one.
func onlyLiveKeys(appliedRaw []byte, cur map[string]string) bool {
	applied, err := parseSite(string(appliedRaw))
	if err != nil {
		return false
	}
	n := 0
	for _, f := range Fields {
		if applied[f.Key] != cur[f.Key] {
			if !liveKeys[f.Key] {
				return false
			}
			n++
		}
	}
	return n > 0
}

// doApplyLive renders the controller's file again and has the controller re-read the balancing keys.
func (s *Server) doApplyLive(ctx context.Context, jc *JobCtx, siteRaw []byte, dry bool) error {
	if dry {
		return s.step(ctx, jc, "pair.sh render --dry-run: the controller's file", s.kitCmd("pair.sh", false, "--dry-run", "render"))
	}
	if err := s.step(ctx, jc, "pair.sh render: the controller's file", s.kitCmd("pair.sh", false, "render")); err != nil {
		return err
	}
	jc.Logf("== easycore-ha buckets reload (no restart)")
	m, res, err := s.ctl(ctx, 30*time.Second, nil, "buckets", "reload", "-json")
	if m == nil {
		return fmt.Errorf("easycore-ha buckets reload failed: %v: %s", err, tail(res.Output, 3))
	}
	if acc, _ := m["accepted"].(bool); !acc {
		reason, _ := m["reason"].(string)
		return fmt.Errorf("the controller did not take the new settings: %s", reason)
	}
	if b, e := json.Marshal(m); e == nil {
		jc.Logf("%s", b)
	}
	s.markApplied()
	_ = writeFile(s.appliedFile(), siteRaw, 0o600)
	jc.SetResult("live", true)
	return nil
}

// applyPlan is the last applied site file and whether a network key differs from it.
func (s *Server) applyPlan(cur map[string]string) ([]byte, bool) {
	appliedRaw, _ := os.ReadFile(s.appliedFile())
	applied, _ := parseSite(string(appliedRaw))
	netChanged := len(appliedRaw) == 0
	for _, f := range Fields {
		if f.Network && applied[f.Key] != cur[f.Key] {
			netChanged = true
		}
	}
	return appliedRaw, netChanged
}

func (s *Server) kitCmd(script string, ha bool, extra ...string) Cmd {
	args := []string{"--site", s.cfg.Site}
	if ha {
		args = append(args, "--ha")
	}
	args = append(args, extra...)
	return Cmd{Name: s.cfg.deploy(script), Args: args, Managed: true}
}

// networkDrained runs network.sh; on a dual-active pair node whose network files change (FRR restarts, the OSPF
// adjacency drops for a few seconds and the peer would take this node's buckets as unrouted) it drains the node first,
// and hands its buckets back after.
func (s *Server) networkDrained(ctx context.Context, jc *JobCtx, ha, dry, force bool, net func() error) error {
	if !ha || dry || s.dualNode() == "" {
		return net()
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	r, err := s.run.Run(cctx, s.kitCmd("network.sh", ha, "--dry-run"))
	if err != nil {
		return fmt.Errorf("network.sh --dry-run failed (exit %d): %s", r.ExitCode, tail(r.Output, 6))
	}
	var changed []string
	for _, l := range strings.Split(r.Output, "\n") {
		if f, ok := strings.CutPrefix(l, "differs: "); ok {
			changed = append(changed, f)
		} else if f, ok := strings.CutPrefix(l, "new: "); ok {
			changed = append(changed, f)
		}
	}
	if len(changed) == 0 {
		return net()
	}
	jc.Logf("network.sh changes %s: FRR restarts and the OSPF adjacency drops for a few seconds, so this node is drained first", strings.Join(changed, ", "))
	return s.drained(ctx, jc, "the network change", force, true, net)
}

func (s *Server) step(ctx context.Context, jc *JobCtx, title string, c Cmd) error {
	jc.Logf("== %s", title)
	c.Out = jc
	r, err := s.run.Run(ctx, c)
	if err != nil {
		return fmt.Errorf("%s failed (exit %d): %s", title, r.ExitCode, tail(r.Output, 6))
	}
	return nil
}

func (s *Server) doApply(ctx context.Context, jc *JobCtx, siteRaw, prevApplied []byte, ha, netChanged, rerender, dry, confirm, drain, force bool, restart []string) error {
	// drain: a network change that restarts FRR on a dual-active node drains it first (POST /settings/apply; not the
	// mode switch or the pair leave, whose own sequence moves the buckets)
	var dryArg []string
	if dry {
		dryArg = []string{"--dry-run"}
	}
	armed := false
	if netChanged && !dry && confirm {
		s.armPending(prevApplied, ha)
		armed = true
	}
	if netChanged || rerender || dry {
		net := func() error {
			return s.step(ctx, jc, "network.sh: the host network", s.kitCmd("network.sh", ha, dryArg...))
		}
		if err := s.networkDrained(ctx, jc, ha && drain, dry, force, net); err != nil {
			return err
		}
	}
	if err := s.step(ctx, jc, "install.sh: the stack", s.kitCmd("install.sh", ha, dryArg...)); err != nil {
		return err
	}
	if ha {
		if err := s.step(ctx, jc, "pair.sh render: ha0 and the controller's files", s.kitCmd("pair.sh", false, append(dryArg, "render")...)); err != nil {
			return err
		}
	}
	if !dry {
		if err := s.restartActive(ctx, jc, ha, restart); err != nil {
			return err
		}
		s.markApplied()
		_ = writeFile(s.appliedFile(), siteRaw, 0o600)
		// the files the kit kept because somebody edited them by hand
		jc.SetResult("kept_new_files", s.renderedConflicts())
		jc.SetResult("confirm_armed", armed)
		if armed {
			jc.Logf("The network changed: confirm within %s (POST /api/v1/settings/confirm) or the previous settings come back.", s.cfg.ConfirmWindow)
		}
	}
	return nil
}

// restartActive restarts the AAA and/or the ePDG on the active node of a pair (the standby runs nothing: it only
// holds the new files for a switchover).
func (s *Server) restartActive(ctx context.Context, jc *JobCtx, ha bool, what []string) error {
	if len(what) == 0 || !ha {
		return nil
	}
	if contains(what, "epdg") && s.siteVal("EPDG_MODE") == "dual-active" {
		// dual-active: the ePDG serves on both nodes, and its epdg.yaml is per node (not synced), so the apply on each node
		// restarts that node's daemon: the controller's drained restart (its buckets move to the peer, it restarts, they come back)
		node := s.siteVal("NODE_ID")
		if !okNode(node) {
			return errors.New("dual-active needs NODE_ID")
		}
		if err := s.serveRestart(ctx, jc, node, false); err != nil {
			return err
		}
		rest := []string{}
		for _, w := range what {
			if w != "epdg" {
				rest = append(rest, w)
			}
		}
		what = rest
		if len(what) == 0 {
			return nil
		}
	}
	st, ok := s.haStatus(ctx)
	if !ok || st["role"] != "active" {
		jc.Logf("This node is not the active one: the new files wait for a switchover.")
		return nil
	}
	for _, w := range []struct{ name, unit string }{{"aaa", "epdg-aaa.service"}, {"epdg", "epdg-main.service"}} {
		if contains(what, w.name) {
			if err := s.step(ctx, jc, "restart "+w.unit, Cmd{Name: "systemctl", Args: []string{"restart", w.unit}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---- the network confirm / auto-revert

type pendingNet struct {
	Deadline time.Time `json:"deadline"`
	Prev     string    `json:"prev"` // the previously applied site file ("" when there was none)
	HA       bool      `json:"ha"`
	timer    *time.Timer
}

func (p *pendingNet) view(now time.Time) any {
	if p == nil {
		return nil
	}
	return map[string]any{"deadline": p.Deadline, "seconds_left": int(p.Deadline.Sub(now).Seconds())}
}

func (s *Server) pendingFile() string { return filepath.Join(s.cfg.State, "pending-network.json") }

var armMu sync.Mutex

func (s *Server) armPending(prev []byte, ha bool) {
	armMu.Lock()
	defer armMu.Unlock()
	s.netMu.Lock()
	defer s.netMu.Unlock()
	if s.pend != nil && s.pend.timer != nil {
		s.pend.timer.Stop()
	}
	p := &pendingNet{Deadline: s.cfg.Now().Add(s.cfg.ConfirmWindow), Prev: string(prev), HA: ha}
	b, _ := json.Marshal(p)
	_ = writeFile(s.pendingFile(), b, 0o600)
	p.timer = time.AfterFunc(s.cfg.ConfirmWindow, func() { s.revert("the confirm window ended") })
	s.pend = p
}

// resumePending re-arms (or applies) a revert the daemon was restarted during.
func (s *Server) resumePending() {
	b, err := os.ReadFile(s.pendingFile())
	if err != nil {
		return
	}
	var p pendingNet
	if json.Unmarshal(b, &p) != nil {
		return
	}
	wait := p.Deadline.Sub(s.cfg.Now())
	if wait < 0 {
		wait = 0
	}
	s.netMu.Lock()
	s.pend = &p
	p.timer = time.AfterFunc(wait, func() { s.revert("the confirm window ended while the API was down") })
	s.netMu.Unlock()
}

func (s *Server) confirmNetwork(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.netMu.Lock()
	p := s.pend
	if p != nil && p.timer != nil {
		p.timer.Stop()
	}
	s.pend = nil
	s.netMu.Unlock()
	if p == nil {
		s.problem(w, 404, "settings.nothing_pending", "no network change waits for a confirm")
		return
	}
	_ = os.Remove(s.pendingFile())
	s.audit.Write(AuditEntry{Action: "settings.confirm", Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]any{"confirmed": true})
}

func (s *Server) revertNetwork(w http.ResponseWriter, r *http.Request, _ *Owner) {
	if !s.revert("reverted by the owner") {
		s.problem(w, 404, "settings.nothing_pending", "no network change waits for a confirm")
		return
	}
	s.json(w, 202, map[string]any{"reverting": true})
}

// revert puts the previously applied site file back and applies it, as a job.
func (s *Server) revert(why string) bool {
	s.netMu.Lock()
	p := s.pend
	s.pend = nil
	s.netMu.Unlock()
	if p == nil {
		return false
	}
	_ = os.Remove(s.pendingFile())
	s.audit.Write(AuditEntry{Action: "settings.revert", Result: "started", Detail: map[string]any{"why": why}})
	if p.Prev == "" {
		return true // nothing was applied before: nothing to go back to
	}
	_, _ = s.jobs.Submit("settings.revert", "Put the previous network settings back ("+why+")", func(ctx context.Context, jc *JobCtx) error {
		mode := os.FileMode(0o644)
		if strings.Contains(p.Prev, "\nOSPF_AUTH_KEY=") {
			mode = 0o600
		}
		if err := writeFile(s.cfg.Site, []byte(p.Prev), mode); err != nil {
			return err
		}
		_ = writeFile(s.baseFile(), []byte(p.Prev), 0o600)
		if err := s.step(ctx, jc, "network.sh", s.kitCmd("network.sh", p.HA)); err != nil {
			return err
		}
		if err := s.step(ctx, jc, "install.sh", s.kitCmd("install.sh", p.HA)); err != nil {
			return err
		}
		if p.HA {
			// ha0 and the controller's files come from the site file too: put them back with the rest
			return s.step(ctx, jc, "pair.sh render: ha0 and the controller's files", s.kitCmd("pair.sh", false, "render"))
		}
		return nil
	})
	return true
}
