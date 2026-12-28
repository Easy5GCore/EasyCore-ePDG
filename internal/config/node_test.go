package config

import (
	"net"
	"strings"
	"testing"
)

func ips(s ...string) []net.IP {
	var out []net.IP
	for _, a := range s {
		out = append(out, net.ParseIP(a))
	}
	return out
}

func pairConfig(t *testing.T) *Config {
	t.Helper()
	cfg, err := Load("../../config/epdg.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.SWM.OriginHost = "epdg.epc.mnc001.mcc001.3gppnetwork.org"
	cfg.GTP.LocalGTPC, cfg.GTP.LocalGTPU = "192.0.2.10", "192.0.2.10"
	cfg.EPDG.Nodes = "a=192.0.2.11 b=192.0.2.12"
	return cfg
}

func TestNewKeysDefaultOffAndParse(t *testing.T) {
	d := Default()
	if d.EPDG.Nodes != "" || d.SWM.OriginHostPerNode || d.GTP.S2BFromNode || d.GTP.HoldAddress != "" || d.IKEv2.ListenAddrs != nil {
		t.Fatalf("a new per-node key is on by default: %+v %+v %+v", d.EPDG, d.SWM, d.GTP)
	}
	cfg := Default()
	for _, kv := range [][3]string{
		{"epdg", "nodes", "a=192.0.2.11 b=192.0.2.12"}, {"swm", "origin_host_per_node", "true"},
		{"gtp", "s2b_from_node", "true"}, {"gtp", "hold_address", "192.0.2.10"},
		{"ikev2", "listen_addrs", "192.0.2.10  192.0.2.20"},
	} {
		if err := setValue(cfg, kv[0], kv[1], kv[2]); err != nil {
			t.Fatalf("%s.%s: %v", kv[0], kv[1], err)
		}
	}
	if cfg.EPDG.Nodes == "" || !cfg.SWM.OriginHostPerNode || !cfg.GTP.S2BFromNode || cfg.GTP.HoldAddress != "192.0.2.10" ||
		strings.Join(cfg.IKEv2.ListenAddrs, ",") != "192.0.2.10,192.0.2.20" {
		t.Fatalf("not applied: %+v %+v", cfg.GTP, cfg.IKEv2.ListenAddrs)
	}
}

func TestValidateNewKeys(t *testing.T) {
	for _, bad := range []func(*Config){
		func(c *Config) { c.EPDG.Nodes = "a=192.0.2.11 a=192.0.2.12" },
		func(c *Config) { c.EPDG.Nodes = "a=192.0.2.11 b=192.0.2.11" },
		func(c *Config) { c.EPDG.Nodes = "A=192.0.2.11" },
		func(c *Config) { c.EPDG.Nodes = "a:192.0.2.11" },
		func(c *Config) { c.EPDG.Nodes = "a=nope" },
		func(c *Config) { c.GTP.HoldAddress = "nope" },
		func(c *Config) { c.IKEv2.ListenAddrs = []string{"192.0.2.10", "nope"} },
		func(c *Config) { c.IKEv2.ListenAddrs = []string{"192.0.2.10", "192.0.2.10"} },
	} {
		cfg := pairConfig(t)
		bad(cfg)
		if cfg.Validate() == nil {
			t.Errorf("accepted %q %q %v", cfg.EPDG.Nodes, cfg.GTP.HoldAddress, cfg.IKEv2.ListenAddrs)
		}
	}
	if err := pairConfig(t).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPerNodeOriginHost(t *testing.T) {
	if got := PerNodeOriginHost("epdg.epc.mnc001.mcc001.3gppnetwork.org", "b"); got != "epdg-b.epc.mnc001.mcc001.3gppnetwork.org" {
		t.Fatal(got)
	}
	if got := PerNodeOriginHost("epdg", "a"); got != "epdg-a" {
		t.Fatal(got)
	}
}

func TestResolveNode(t *testing.T) {
	// the node table alone changes nothing
	cfg := pairConfig(t)
	id := cfg.ResolveNode(ips("127.0.0.1", "192.0.2.12"))
	if id.Node != "b" || id.NodeAddress != "192.0.2.12" || cfg.SWM.OriginHost != "epdg.epc.mnc001.mcc001.3gppnetwork.org" ||
		cfg.GTP.LocalGTPC != "192.0.2.10" || id.Note != "" {
		t.Fatalf("table only: %+v, origin %s, gtpc %s", id, cfg.SWM.OriginHost, cfg.GTP.LocalGTPC)
	}

	// both switches on node b
	cfg = pairConfig(t)
	cfg.SWM.OriginHostPerNode, cfg.GTP.S2BFromNode, cfg.GTP.HoldAddress = true, true, "192.0.2.10"
	id = cfg.ResolveNode(ips("192.0.2.12", "192.0.2.10"))
	if cfg.SWM.OriginHost != "epdg-b.epc.mnc001.mcc001.3gppnetwork.org" || cfg.GTP.LocalGTPC != "192.0.2.12" ||
		cfg.GTP.LocalGTPU != "192.0.2.12" || id.HoldGTPC != "192.0.2.10" || id.HoldGTPU != "192.0.2.10" ||
		id.OriginHost != cfg.SWM.OriginHost || id.LocalGTPC != "192.0.2.12" {
		t.Fatalf("node b: %+v", id)
	}

	// no node address on the host (network not applied yet): the configured values, and no hold socket on the
	// address S2b itself then uses
	cfg = pairConfig(t)
	cfg.SWM.OriginHostPerNode, cfg.GTP.S2BFromNode, cfg.GTP.HoldAddress = true, true, "192.0.2.10"
	id = cfg.ResolveNode(ips("192.0.2.10"))
	if id.Node != "" || id.Note == "" || cfg.GTP.LocalGTPC != "192.0.2.10" || cfg.SWM.OriginHost != "epdg.epc.mnc001.mcc001.3gppnetwork.org" ||
		id.HoldGTPC != "" || id.HoldGTPU != "" {
		t.Fatalf("no match: %+v", id)
	}

	// both addresses on one host: ambiguous, nothing applied
	cfg = pairConfig(t)
	cfg.GTP.S2BFromNode = true
	if id = cfg.ResolveNode(ips("192.0.2.11", "192.0.2.12")); id.Node != "" || cfg.GTP.LocalGTPC != "192.0.2.10" || id.Note == "" {
		t.Fatalf("ambiguous: %+v", id)
	}

	// switches without a table: a note, nothing applied
	cfg = pairConfig(t)
	cfg.EPDG.Nodes, cfg.GTP.S2BFromNode = "", true
	if id = cfg.ResolveNode(ips("192.0.2.11")); id.Note == "" || cfg.GTP.LocalGTPC != "192.0.2.10" {
		t.Fatalf("no table: %+v", id)
	}
}

// An ePDG of the previous release reads a file with the new keys: they are in existing sections, so it ignores
// them (an unknown key is skipped, only an unknown section is an error).
func TestNewKeysAreInKnownSections(t *testing.T) {
	cfg := Default()
	for _, sect := range []string{"epdg", "swm", "gtp", "ikev2"} {
		if err := setValue(cfg, sect, "some_future_key", "x"); err != nil {
			t.Fatalf("%s: unknown key refused: %v", sect, err)
		}
	}
}
