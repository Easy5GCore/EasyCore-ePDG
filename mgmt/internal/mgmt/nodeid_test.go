package mgmt

import (
	"strings"
	"testing"
)

// nodeVars renders what deploy/lib.sh node_vars renders (deploy/tests/node_identity.sh checks the shell side).
func TestNodeVarsMatchesTheKit(t *testing.T) {
	pair := map[string]string{"EPDG_IP": "203.0.113.10", "NODE_ID": "b", "NODE_LOOPBACK": "203.0.113.13", "PEER_LOOPBACK": "203.0.113.12"}
	v := nodeVars(pair)
	if v["EPDG_NODES"] != "a=203.0.113.12 b=203.0.113.13" || v["S2B_IP"] != "203.0.113.10" || v["S2B_FROM_NODE"] != "false" ||
		v["GTP_HOLD"] != "" || v["SWM_PER_NODE"] != "false" {
		t.Fatalf("pair defaults: %v", v)
	}
	pair["S2B_SOURCE"], pair["SWM_IDENTITY"] = "node", "node"
	v = nodeVars(pair)
	if v["S2B_FROM_NODE"] != "true" || v["GTP_HOLD"] != "203.0.113.10" || v["SWM_PER_NODE"] != "true" || v["S2B_IP"] != "203.0.113.10" {
		t.Fatalf("pair node: %v", v)
	}
	pair["EPDG_MODE"] = "dual-active"
	v = nodeVars(pair)
	if v["SWM_LOCAL"] != "203.0.113.13" || v["GTP_HOLD"] != "" || v["LEGACY_LISTEN"] != `""` || v["S2B_FROM_NODE"] != "true" {
		t.Fatalf("dual-active: %v", v)
	}
	delete(pair, "EPDG_MODE")
	if v = nodeVars(pair); v["SWM_LOCAL"] != "203.0.113.10" || v["LEGACY_LISTEN"] != "203.0.113.10" {
		t.Fatalf("active-standby swm local: %v", v)
	}
	single := map[string]string{"EPDG_IP": "203.0.113.10", "NODE_LOOPBACK": "203.0.113.12", "S2B_SOURCE": "node"}
	if v = nodeVars(single); v["S2B_IP"] != "203.0.113.12" || v["EPDG_NODES"] != "" || v["S2B_FROM_NODE"] != "false" {
		t.Fatalf("single node: %v", v)
	}
}

func TestNodeKeysNormalize(t *testing.T) {
	st := Stacks["epdg"]
	f, _ := st.field("epdg.nodes")
	if got, err := f.normalize(" a=192.0.2.11   b=192.0.2.12 "); err != nil || got != "a=192.0.2.11 b=192.0.2.12" {
		t.Fatalf("nodes: %q %v", got, err)
	}
	for _, bad := range []string{"a=192.0.2.11 a=192.0.2.12", "a=x", "A=192.0.2.11", "a 192.0.2.11"} {
		if _, err := f.normalize(bad); err == nil {
			t.Errorf("nodes %q accepted", bad)
		}
	}
	f, _ = st.field("ikev2.listen_addrs")
	if got, err := f.normalize("192.0.2.10 192.0.2.20"); err != nil || got != "192.0.2.10 192.0.2.20" {
		t.Fatalf("listen_addrs: %q %v", got, err)
	}
	for _, bad := range []string{"192.0.2.10 192.0.2.10", "192.0.2.10 nope"} {
		if _, err := f.normalize(bad); err == nil {
			t.Errorf("listen_addrs %q accepted", bad)
		}
	}
	if f, _ = st.field("gtp.hold_address"); f.Kind != kIP || !f.Optional {
		t.Fatalf("hold_address: %+v", f)
	}
}

func TestValidateSiteIdentityKeys(t *testing.T) {
	base := map[string]string{"EPDG_IP": "203.0.113.10", "AAA_IP": "203.0.113.11", "PGW_GTPC_IP": "198.51.100.37", "MCC": "001", "MNC": "01", "XDP_IF": "eth0"}
	has := func(errs []string, s string) bool { return strings.Contains(strings.Join(errs, "; "), s) }
	v := map[string]string{}
	for k, x := range base {
		v[k] = x
	}
	v["SWM_IDENTITY"], v["S2B_SOURCE"] = "node", "node"
	errs := validateSite(v)
	if !has(errs, "SWM_IDENTITY node is for a pair node") || !has(errs, "S2B_SOURCE node needs NODE_LOOPBACK") {
		t.Fatalf("errors: %v", errs)
	}
	v["SWM_IDENTITY"], v["NODE_LOOPBACK"] = "shared", "203.0.113.12"
	if errs = validateSite(v); len(errs) != 0 {
		t.Fatalf("single node with S2B_SOURCE node: %v", errs)
	}
	v["S2B_SOURCE"] = "loopback"
	if errs = validateSite(v); !has(errs, "S2B_SOURCE") {
		t.Fatalf("bad value accepted: %v", errs)
	}
}
