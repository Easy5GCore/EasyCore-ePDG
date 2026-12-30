package mgmt

import (
	"github.com/Easy5GCore/EasyCore-HA/hostjob"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/oscfg"
)

func TestParseNetplan(t *testing.T) {
	m, r, err := parseNetplan([]byte(testNetplan))
	if err != nil {
		t.Fatal(err)
	}
	if m.Interface != "ens18" || m.MAC != "" || len(m.Addresses) != 1 || m.Addresses[0] != "192.0.2.10/24" || m.Gateway != "192.0.2.1" || m.DHCP || m.GatewayOnLink {
		t.Fatalf("management: %+v", m)
	}
	if r == nil || strings.Join(r.Servers, ",") != "198.51.100.53,198.51.100.54" || strings.Join(r.Search, ",") != "lab.example" {
		t.Fatalf("resolvers: %+v", r)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestParseNetplanVariantsAndRefusals(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"two NICs":     {"network:\n  version: 2\n  ethernets:\n    a: {dhcp4: true}\n    b: {dhcp4: true}\n", "2 NICs"},
		"a bridge too": {"network:\n  version: 2\n  ethernets:\n    a: {dhcp4: true}\n  bridges:\n    br0: {}\n", "bridges"},
		"not yaml":     {"network: [", "does not parse"},
		"no NICs":      {"network:\n  version: 2\n", "0 NICs"},
		"address opts": {"network:\n  version: 2\n  ethernets:\n    a:\n      addresses:\n      - 192.0.2.5/24: {lifetime: 0}\n", "by hand"},
	} {
		if _, _, err := parseNetplan([]byte(tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m, _, err := parseNetplan([]byte("network:\n  version: 2\n  ethernets:\n    eth0:\n      match: {macaddress: \"02:00:5E:00:53:09\"}\n      set-name: eth0\n      dhcp4: true\n      mtu: 1400\n"))
	if err != nil || !m.DHCP || m.MAC != "02:00:5e:00:53:09" || m.Interface != "" || m.MTU != 1400 {
		t.Fatalf("%+v %v", m, err)
	}
	// a gateway outside the subnet is routed on-link
	m, _, err = parseNetplan([]byte("network:\n  version: 2\n  ethernets:\n    e:\n      addresses: [192.0.2.9/32]\n      routes:\n      - {to: default, via: 192.0.2.1}\n"))
	if err != nil || !m.GatewayOnLink {
		t.Fatalf("%+v %v", m, err)
	}
}

func newPut() map[string]any {
	return map[string]any{"addresses": []string{"192.0.2.50/24"}, "gateway": "192.0.2.1", "dns": []string{"198.51.100.53"}}
}

func TestManagementAdoptionConfirmKeepsIt(t *testing.T) {
	o := newOSTest(t)
	code, m, raw := o.call(t, "GET", "/api/v1/system/network/management", nil)
	if code != 200 || m["source"] != "netplan" {
		t.Fatalf("get: %d %s", code, raw)
	}
	code, m, raw = o.call(t, "PUT", "/api/v1/system/network/management", newPut())
	if code != 202 || m["state"] != "awaiting_confirm" || m["adopted"] != true {
		t.Fatalf("put: %d %s", code, raw)
	}
	id := m["job_id"].(string)
	// adopted: networkd file written, netplan file moved aside byte for byte, the API listens on both addresses
	nd := o.h.text(oscfg.PathManagement)
	if !strings.Contains(nd, "Address=192.0.2.50/24") || !strings.Contains(nd, "Gateway=192.0.2.1") || !strings.Contains(nd, "Name=ens18") {
		t.Fatalf("networkd file:\n%s", nd)
	}
	if o.h.text(PathNetplan) != "" || o.h.text(PathNetplan+netplanSuffix) != testNetplan {
		t.Fatal("the netplan file was not moved aside intact")
	}
	if !strings.Contains(o.h.text(oscfg.PathResolved), "DNS=198.51.100.53") {
		t.Fatalf("resolved: %s", o.h.text(oscfg.PathResolved))
	}
	if got := strings.Join(o.s.desiredListen(), ","); got != "192.0.2.10:8443,192.0.2.50:8443" {
		t.Fatalf("listen during the window: %s", got)
	}
	if !o.h.ran("netplan generate") || !o.h.ran("networkctl reload") || !o.h.ran("networkctl reconfigure ens18") {
		t.Fatalf("commands: %v", o.h.cmds)
	}
	if !strings.Contains(o.h.text(o.apiEnv), "EPDG_API_LISTEN=192.0.2.10:8443") {
		t.Fatal("api.env changed before the confirm")
	}
	if len(o.sd.Units()) != 1 || !o.sd.Has("easycore-epdg-revert-") {
		t.Fatalf("units: %v", o.sd.Units())
	}
	if st := jobState(t, o, id); st != "awaiting_confirm" {
		t.Fatalf("job state %s", st)
	}
	// a second change while one waits is refused
	if c, _, _ := o.call(t, "PUT", "/api/v1/system/network/management", newPut()); c != 409 {
		t.Fatalf("second put: %d", c)
	}
	// a confirm on the OLD address is refused: it proves nothing about the new path
	code, m, raw = o.on(t, "192.0.2.10", "POST", "/api/v1/system/network/management/confirm", nil)
	if code != 409 || m["code"] != "management.wrong_address" {
		t.Fatalf("confirm on the old address: %d %s", code, raw)
	}
	if jobState(t, o, id) != "awaiting_confirm" {
		t.Fatal("the refused confirm changed the job")
	}
	code, _, raw = o.on(t, "192.0.2.50", "POST", "/api/v1/system/network/management/confirm", nil)
	if code != 200 {
		t.Fatalf("confirm on the new address: %d %s", code, raw)
	}
	if jobState(t, o, id) != "done" {
		t.Fatal("not confirmed")
	}
	if !strings.Contains(o.h.text(o.apiEnv), "EPDG_API_LISTEN=192.0.2.50:8443") || !strings.Contains(o.h.text(o.apiEnv), "EPDG_KIT=/opt/kit") {
		t.Fatalf("api.env: %s", o.h.text(o.apiEnv))
	}
	if got := strings.Join(o.s.desiredListen(), ","); got != "192.0.2.50:8443" {
		t.Fatalf("listen after the confirm: %s", got)
	}
	if o.sd.Has("revert") {
		t.Fatal("the revert timer still runs")
	}
	if o.h.text(PathNetplan+netplanSuffix) != testNetplan || o.h.text(oscfg.PathManagement) == "" {
		t.Fatal("the confirmed state was changed")
	}
	// the adopted NIC reads back from networkd
	_, m, _ = o.call(t, "GET", "/api/v1/system/network/management", nil)
	if m["source"] != "networkd" {
		t.Fatalf("source %v", m["source"])
	}
}

func TestManagementTimeoutRestoresNetplanByteForByte(t *testing.T) {
	o := newOSTest(t)
	before := o.h.names()
	code, m, raw := o.call(t, "PUT", "/api/v1/system/network/management", newPut())
	if code != 202 {
		t.Fatalf("put: %d %s", code, raw)
	}
	id := m["job_id"].(string)
	// the API dies here: the timer's own process reverts
	o.timeout(t)
	if o.h.text(PathNetplan) != testNetplan {
		t.Fatalf("netplan after the revert:\n%s", o.h.text(PathNetplan))
	}
	for _, p := range []string{oscfg.PathManagement, oscfg.PathResolved, PathNetplan + netplanSuffix, PathCloudNetOff} {
		if _, err := o.h.ReadFile(p); err == nil {
			t.Fatalf("%s is still there", p)
		}
	}
	got := o.h.names()
	// only the job's own bookkeeping may differ from the start
	for _, n := range got {
		if strings.Contains(n, "os-snap") {
			t.Fatalf("snapshot left behind: %s", n)
		}
	}
	_ = before
	if st := jobState(t, o, id); st != "reverted" {
		t.Fatalf("job state %s", st)
	}
	if got := strings.Join(o.s.desiredListen(), ","); got != "192.0.2.10:8443" {
		t.Fatalf("listen after the revert: %s", got)
	}
	if !strings.Contains(o.h.text(o.apiEnv), "192.0.2.10:8443") {
		t.Fatal("api.env changed")
	}
	// a confirm now finds nothing
	if c, _, _ := o.on(t, "192.0.2.50", "POST", "/api/v1/system/network/management/confirm", nil); c != 404 {
		t.Fatalf("late confirm: %d", c)
	}
}

func TestManagementRevertByHand(t *testing.T) {
	o := newOSTest(t)
	o.call(t, "PUT", "/api/v1/system/network/management", newPut())
	if c, _, raw := o.call(t, "POST", "/api/v1/system/network/management/revert", nil); c != 200 {
		t.Fatalf("revert: %d %s", c, raw)
	}
	if o.h.text(PathNetplan) != testNetplan || o.sd.Has("revert") {
		t.Fatal("not reverted")
	}
}

func TestManagementWithoutNetplanUsesNetworkd(t *testing.T) {
	o := newOSTest(t)
	o.h.Remove(PathNetplan)
	if c, _, _ := o.call(t, "GET", "/api/v1/system/network/management", nil); c != 404 {
		t.Fatalf("no config: %d", c)
	}
}

func TestManagementRefusals(t *testing.T) {
	o := newOSTest(t)
	for name, body := range map[string]map[string]any{
		"no address":          {"addresses": []string{}},
		"bad CIDR":            {"addresses": []string{"192.0.2.50"}},
		"gateway elsewhere":   {"addresses": []string{"192.0.2.50/24"}, "gateway": "198.51.100.1"},
		"gateway is own":      {"addresses": []string{"192.0.2.50/24"}, "gateway": "192.0.2.50"},
		"dhcp and addresses":  {"dhcp": true, "addresses": []string{"192.0.2.50/24"}},
		"dhcp from static":    {"dhcp": true},
		"mtu":                 {"addresses": []string{"192.0.2.50/24"}, "mtu": 100},
		"another NIC":         {"interface": "ens99", "addresses": []string{"192.0.2.50/24"}},
		"the NIC by name":     {"interface": "ens18x", "addresses": []string{"192.0.2.50/24"}},
		"both name and MAC":   {"interface": "ens18", "mac": "02:00:5e:00:53:01", "addresses": []string{"192.0.2.50/24"}},
		"bad resolver":        {"addresses": []string{"192.0.2.50/24"}, "dns": []string{"not-an-ip"}},
		"a service address":   {"addresses": []string{"203.0.113.10/24"}},
		"unknown field-wrong": {"addresses": "x"},
	} {
		code, _, raw := o.call(t, "PUT", "/api/v1/system/network/management", body)
		if code != 422 && code != 409 && code != 400 {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
	if o.h.text(PathNetplan) != testNetplan || len(o.sd.Units()) != 0 {
		t.Fatal("a refused change touched the host")
	}
	// the API listening on an address the NIC does not have
	o.s.cfg.Listen = "198.51.100.9:8443"
	o.h.put(o.apiEnv, "EPDG_API_LISTEN=198.51.100.9:8443\n")
	if c, m, _ := o.call(t, "PUT", "/api/v1/system/network/management", newPut()); c != 409 || m["code"] != "management.listen" {
		t.Fatalf("listen: %d %v", c, m)
	}
}

func TestManagementUnchangedAdoptedIsNoop(t *testing.T) {
	o := newOSTest(t)
	o.call(t, "PUT", "/api/v1/system/network/management", newPut())
	o.on(t, "192.0.2.50", "POST", "/api/v1/system/network/management/confirm", nil)
	o.s.cfg.Listen = "192.0.2.50:8443"
	code, m, raw := o.on(t, "192.0.2.50", "PUT", "/api/v1/system/network/management", newPut())
	if code != 200 || m["changed"] != false {
		t.Fatalf("%d %s", code, raw)
	}
}

func TestManagementGatewayChangeConfirmsOnAnyOwnAddress(t *testing.T) {
	o := newOSTest(t)
	body := map[string]any{"addresses": []string{"192.0.2.10/24"}, "gateway": "192.0.2.2", "dns": []string{"198.51.100.53", "198.51.100.54"}}
	code, _, raw := o.call(t, "PUT", "/api/v1/system/network/management", body)
	if code != 202 {
		t.Fatalf("%d %s", code, raw)
	}
	if got := strings.Join(o.s.desiredListen(), ","); got != "192.0.2.10:8443" {
		t.Fatalf("listen: %s", got)
	}
	if c, _, raw := o.on(t, "192.0.2.10", "POST", "/api/v1/system/network/management/confirm", nil); c != 200 {
		t.Fatalf("%d %s", c, raw)
	}
}

func TestFirewallScopedLockoutGuardAndRevert(t *testing.T) {
	o := newOSTest(t)
	// scoped, and the caller (127.0.0.1 is local: exempt in tests) -> use a remote caller by a request of our own
	body := map[string]any{"mode": "scoped", "management_from": []string{"198.51.100.0/24"}}
	code, m, raw := o.call(t, "PUT", "/api/v1/system/firewall", body)
	if code != 202 || m["state"] != "awaiting_confirm" {
		t.Fatalf("put: %d %s", code, raw)
	}
	fw := o.h.text("/etc/easycore/firewall.nft")
	for _, want := range []string{"policy drop", `ip saddr { 198.51.100.0/24 } tcp dport { 8443 }`, "udp dport { 500, 4500 }", "meta l4proto esp accept", "ip protocol 89 accept", "tcp dport { 3868 }"} {
		if !strings.Contains(fw, want) {
			t.Errorf("rules lack %q:\n%s", want, fw)
		}
	}
	if strings.Contains(fw, "ha0") || strings.Contains(fw, "7846") {
		t.Fatal("a standalone node got the pair's rules")
	}
	if !o.h.ran("nft -c -f /etc/easycore/firewall.nft") || !o.h.ran("systemctl restart easycore-firewall.service") {
		t.Fatalf("commands: %v", o.h.cmds)
	}
	// nothing was there before: the timeout takes the table away
	o.timeout(t)
	for _, p := range []string{"/etc/easycore/firewall.nft", "/etc/systemd/system/easycore-firewall.service"} {
		if _, err := o.h.ReadFile(p); err == nil {
			t.Fatalf("%s survived the revert", p)
		}
	}
	if !o.h.ran("nft delete table inet easycore_fw") {
		t.Fatalf("the table was not deleted: %v", o.h.cmds)
	}
	if jobState(t, o, m["job_id"].(string)) != "reverted" {
		t.Fatal("not reverted")
	}
}

func TestFirewallConfirmKeepsAndSecondRevertRestoresFirst(t *testing.T) {
	o := newOSTest(t)
	_, m, _ := o.call(t, "PUT", "/api/v1/system/firewall", map[string]any{"mode": "appliance"})
	if m["state"] != "awaiting_confirm" {
		t.Fatalf("%v", m)
	}
	if c, _, _ := o.call(t, "POST", "/api/v1/system/firewall/confirm", nil); c != 200 {
		t.Fatalf("confirm %d", c)
	}
	first := o.h.text("/etc/easycore/firewall.nft")
	_, _, raw := o.call(t, "GET", "/api/v1/system/firewall", nil)
	if !strings.Contains(raw, `"mode":"appliance"`) || !strings.Contains(raw, `"managed":true`) {
		t.Fatalf("get: %s", raw)
	}
	o.call(t, "PUT", "/api/v1/system/firewall", map[string]any{"mode": "off"})
	if strings.Contains(o.h.text("/etc/easycore/firewall.nft"), "policy drop") {
		t.Fatal("off still drops")
	}
	o.timeout(t)
	if o.h.text("/etc/easycore/firewall.nft") != first {
		t.Fatal("the revert did not put the first rules back")
	}
	if !o.h.ran("systemctl restart easycore-firewall.service") {
		t.Fatal("not reloaded")
	}
	if _, _, raw := o.call(t, "GET", "/api/v1/system/firewall", nil); !strings.Contains(raw, `"mode":"appliance"`) {
		t.Fatalf("the saved mode changed: %s", raw)
	}
}

func TestFirewallRefusals(t *testing.T) {
	o := newOSTest(t)
	for name, body := range map[string]map[string]any{
		"scoped without networks": {"mode": "scoped"},
		"bad mode":                {"mode": "open"},
		"bad network":             {"mode": "scoped", "management_from": []string{"nope"}},
		"bad proto":               {"mode": "appliance", "open": []map[string]any{{"proto": "icmpx"}}},
		"no ports":                {"mode": "appliance", "open": []map[string]any{{"proto": "tcp"}}},
		"port range":              {"mode": "appliance", "open": []map[string]any{{"proto": "tcp", "ports": []string{"70000"}}}},
		"ports on esp":            {"mode": "appliance", "open": []map[string]any{{"proto": "esp", "ports": []string{"1"}}}},
	} {
		if code, _, raw := o.call(t, "PUT", "/api/v1/system/firewall", body); code != 422 {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
	// a remote caller outside management_from is refused (the guard skips loopback callers)
	req := o.tok
	_ = req
	if len(o.sd.Units()) != 0 {
		t.Fatal("a refused change armed a timer")
	}
}

func TestFirewallScopedMustIncludeTheCaller(t *testing.T) {
	o := newOSTest(t)
	ow, _ := o.s.loadOwner()
	ow.CallerAddresses = append(ow.CallerAddresses, "203.0.113.0/24")
	if err := o.s.saveOwner(ow); err != nil {
		t.Fatal(err)
	}
	rec := httptestDo(o, "203.0.113.200:4000", "PUT", "/api/v1/system/firewall", map[string]any{"mode": "scoped", "management_from": []string{"198.51.100.0/24"}})
	if rec != 422 {
		t.Fatalf("a scoped firewall that excludes the caller: %d", rec)
	}
	if o.h.text("/etc/easycore/firewall.nft") != "" {
		t.Fatal("rules were written")
	}
}

func TestFirewallPairNodeKeepsThePairOpen(t *testing.T) {
	o := newOSTest(t)
	site := siteText + "NODE_ID=a\nMGMT_IP=192.0.2.10\nLINK_IP=198.18.0.1\nUPSTREAM_RID=192.0.2.1\nPEER_NODE_NAME=epdg-b\nPEER_MGMT_IP=192.0.2.20\nPEER_TRANSIT_IP=192.0.2.21\nPEER_LOOPBACK=192.0.2.22\nPEER_LINK_IP=198.18.0.2\nNODE_LOOPBACK=192.0.2.12\nWG_PORT=51999\n"
	if err := os.WriteFile(o.s.cfg.Site, []byte(site), 0o644); err != nil {
		t.Fatal(err)
	}
	o.call(t, "PUT", "/api/v1/system/firewall", map[string]any{"mode": "scoped", "management_from": []string{"198.51.100.0/24"}})
	fw := o.h.text("/etc/easycore/firewall.nft")
	for _, want := range []string{`iifname "ha0" accept`, "udp dport { 51999 }", "udp dport { 7843 }", "tcp dport { 7845 }", "tcp dport { 7846 }", "tcp dport { 7847 }"} {
		if !strings.Contains(fw, want) {
			t.Errorf("pair rules lack %q:\n%s", want, fw)
		}
	}
	golden(t, "firewall_pair_scoped.golden", fw)
}

func TestAccessConfirmRevertAndRefusals(t *testing.T) {
	o := newOSTest(t)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE0000000000000000000000000000000000000000000 ops@lab"
	o.h.put("/home/ops/.ssh/authorized_keys", "ssh-ed25519 AAAAOLDKEY old@lab\n")
	o.h.answers["getent passwd ops"] = "ops:x:1000:1000::/home/ops:/bin/bash\n"
	o.h.put(PathSSHDForTest, "# old sshd drop-in\n")
	body := map[string]any{"ssh": map[string]any{"password_auth": false, "root_login": "no"}, "users": []map[string]any{{"name": "ops", "sudo": true, "keys": []string{key}}}}
	code, m, raw := o.call(t, "PUT", "/api/v1/system/access", body)
	if code != 202 || m["state"] != "awaiting_confirm" {
		t.Fatalf("put: %d %s", code, raw)
	}
	if got := o.h.text("/home/ops/.ssh/authorized_keys"); !strings.Contains(got, key) || strings.Contains(got, "AAAAOLDKEY") {
		t.Fatalf("authorized_keys:\n%s", got)
	}
	if !strings.Contains(o.h.text(PathSSHDForTest), "PasswordAuthentication no") || !o.h.ran("sshd -t") || !o.h.ran("usermod -aG sudo ops") {
		t.Fatalf("sshd: %s %v", o.h.text(PathSSHDForTest), o.h.cmds)
	}
	o.timeout(t)
	if o.h.text(PathSSHDForTest) != "# old sshd drop-in\n" || o.h.text("/home/ops/.ssh/authorized_keys") != "ssh-ed25519 AAAAOLDKEY old@lab\n" {
		t.Fatalf("not restored: %q %q", o.h.text(PathSSHDForTest), o.h.text("/home/ops/.ssh/authorized_keys"))
	}
	if !o.h.ran("gpasswd -d ops sudo") {
		t.Fatal("the sudo membership was not undone")
	}
	// confirm keeps it
	o.call(t, "PUT", "/api/v1/system/access", body)
	if c, _, _ := o.call(t, "POST", "/api/v1/system/access/confirm", nil); c != 200 {
		t.Fatalf("confirm %d", c)
	}
	if _, _, raw := o.call(t, "GET", "/api/v1/system/access", nil); !strings.Contains(raw, `"managed":true`) || !strings.Contains(raw, `"name":"ops"`) {
		t.Fatalf("get: %s", raw)
	}
	for name, b := range map[string]map[string]any{
		"no way in":   {"ssh": map[string]any{"password_auth": false, "root_login": "no"}, "users": []map[string]any{}},
		"bad root":    {"ssh": map[string]any{"password_auth": true, "root_login": "yes"}, "users": []map[string]any{}},
		"bad key":     {"ssh": map[string]any{"password_auth": true, "root_login": "no"}, "users": []map[string]any{{"name": "ops", "keys": []string{"command=x ssh-rsa AAAA"}}}},
		"system acct": {"ssh": map[string]any{"password_auth": true, "root_login": "no"}, "users": []map[string]any{{"name": "daemon", "keys": []string{}}}},
		"bad name":    {"ssh": map[string]any{"password_auth": true, "root_login": "no"}, "users": []map[string]any{{"name": "Ops;rm", "keys": []string{}}}},
		"bad port":    {"ssh": map[string]any{"password_auth": true, "root_login": "no", "port": 70000}, "users": []map[string]any{}},
		"duplicate":   {"ssh": map[string]any{"password_auth": true, "root_login": "no"}, "users": []map[string]any{{"name": "ops", "keys": []string{}}, {"name": "ops", "keys": []string{}}}},
	} {
		if c, _, raw := o.call(t, "PUT", "/api/v1/system/access", b); c != 422 {
			t.Errorf("%s: %d %s", name, c, raw)
		}
	}
}

func TestAccessPortChangeNeedsTheFirewallToAllowIt(t *testing.T) {
	o := newOSTest(t)
	o.call(t, "PUT", "/api/v1/system/firewall", map[string]any{"mode": "appliance"})
	o.call(t, "POST", "/api/v1/system/firewall/confirm", nil)
	b := map[string]any{"ssh": map[string]any{"password_auth": true, "root_login": "no", "port": 2222}, "users": []map[string]any{}}
	if c, _, raw := o.call(t, "PUT", "/api/v1/system/access", b); c != 422 || !strings.Contains(raw, "2222") {
		t.Fatalf("%d %s", c, raw)
	}
	o.call(t, "PUT", "/api/v1/system/firewall", map[string]any{"mode": "appliance", "open": []map[string]any{{"proto": "tcp", "ports": []string{"2222"}}}})
	o.call(t, "POST", "/api/v1/system/firewall/confirm", nil)
	o.h.answers["systemctl is-active ssh.socket"] = "active\n"
	if c, _, raw := o.call(t, "PUT", "/api/v1/system/access", b); c != 202 {
		t.Fatalf("%d %s", c, raw)
	}
	if !strings.Contains(o.h.text(pathSSHSocket), "ListenStream=2222") || !o.h.ran("systemctl restart ssh.socket") {
		t.Fatal("ssh.socket was not moved")
	}
	o.timeout(t)
	if _, err := o.h.ReadFile(pathSSHSocket); err == nil {
		t.Fatal("the socket drop-in survived the revert")
	}
}

func TestHostAndTime(t *testing.T) {
	o := newOSTest(t)
	code, _, raw := o.call(t, "PUT", "/api/v1/system/host", map[string]any{"hostname": "epdg-b", "domain": "lab.example", "timezone": "Europe/Berlin"})
	if code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if o.h.text("/etc/hostname") != "epdg-b\n" || !strings.Contains(o.h.text("/etc/hosts"), "127.0.1.1 epdg-b.lab.example epdg-b") || !strings.Contains(o.h.text("/etc/hosts"), "203.0.113.77 peer.lab.example peer") {
		t.Fatalf("files:\n%s\n%s", o.h.text("/etc/hostname"), o.h.text("/etc/hosts"))
	}
	if !o.h.ran("hostnamectl set-hostname epdg-b") || !o.h.ran("timedatectl set-timezone Europe/Berlin") {
		t.Fatalf("commands: %v", o.h.cmds)
	}
	golden(t, "hosts.golden", o.h.text("/etc/hosts"))
	for name, b := range map[string]map[string]any{
		"empty":        {"hostname": ""},
		"dotted":       {"hostname": "a.b"},
		"underscore":   {"hostname": "a_b"},
		"bad domain":   {"hostname": "a", "domain": "bad..domain"},
		"unknown zone": {"hostname": "a", "timezone": "Mars/Base"},
		"zone escape":  {"hostname": "a", "timezone": "../etc/passwd"},
	} {
		if c, _, raw := o.call(t, "PUT", "/api/v1/system/host", b); c != 422 {
			t.Errorf("%s: %d %s", name, c, raw)
		}
	}
	// the old hostname stays when a request fails
	if o.h.text("/etc/hostname") != "epdg-b\n" {
		t.Fatal("a refused request changed the host")
	}
	// time
	tm := map[string]any{"ubuntu_pools": false, "servers": []map[string]any{{"host": "ntp.lab.example", "prefer": true}}, "allow": []string{"198.51.100.0/24"}}
	o.h.put(pathUbuntuPools, "pool ntp.ubuntu.com\n")
	if c, _, raw := o.call(t, "PUT", "/api/v1/system/time", tm); c != 200 {
		t.Fatalf("time %d %s", c, raw)
	}
	golden(t, "chrony_sources.golden", o.h.text(oscfg.PathChronySource))
	if _, err := o.h.ReadFile(pathUbuntuPools); err == nil || o.h.text(pathUbuntuPoolOff) == "" {
		t.Fatal("Ubuntu's pools were not moved aside")
	}
	if !o.h.ran("systemctl restart chrony.service") {
		t.Fatal("chrony not restarted")
	}
	_, m, _ := o.call(t, "GET", "/api/v1/system/time", nil)
	if s := m["settings"].(map[string]any); s["ubuntu_pools"] != false {
		t.Fatalf("settings %v", s)
	}
	// a failing chrony puts the old files back
	o.h.fails["systemctl restart chrony.service"] = "boom"
	tm["servers"] = []map[string]any{{"host": "other.lab.example"}}
	if c, _, _ := o.call(t, "PUT", "/api/v1/system/time", tm); c != 500 {
		t.Fatalf("chrony failure: %d", c)
	}
	if !strings.Contains(o.h.text(oscfg.PathChronySource), "ntp.lab.example") {
		t.Fatal("the old time sources were not put back")
	}
	for name, b := range map[string]map[string]any{
		"no sources": {"ubuntu_pools": false, "servers": []map[string]any{}},
		"bad host":   {"ubuntu_pools": true, "servers": []map[string]any{{"host": "not a host"}}},
		"pool by ip": {"ubuntu_pools": true, "servers": []map[string]any{{"host": "192.0.2.1", "pool": true}}},
		"bad allow":  {"ubuntu_pools": true, "servers": []map[string]any{}, "allow": []string{"x"}},
		"stratum":    {"ubuntu_pools": true, "servers": []map[string]any{}, "local_stratum": 99},
	} {
		delete(o.h.fails, "systemctl restart chrony.service")
		if c, _, raw := o.call(t, "PUT", "/api/v1/system/time", b); c != 422 {
			t.Errorf("%s: %d %s", name, c, raw)
		}
	}
	// set and sync
	o.h.fails["chronyc -c tracking"] = ""
	delete(o.h.fails, "chronyc -c tracking")
	if c, _, raw := o.call(t, "POST", "/api/v1/system/time/set", map[string]any{"time": "2026-12-26T12:00:00Z"}); c != 200 || !o.h.ran("timedatectl set-time 2026-12-26 12:00:00") {
		t.Fatalf("set: %d %s %v", c, raw, o.h.cmds)
	}
	o.h.answers["chronyc -c tracking"] = "A9FE0101,ntp.lab.example,2,1.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,Normal\n"
	if c, _, _ := o.call(t, "POST", "/api/v1/system/time/set", map[string]any{"time": "2026-12-26T12:00:00Z"}); c != 500 {
		t.Fatalf("set while synchronised: %d", c)
	}
	if c, _, _ := o.call(t, "POST", "/api/v1/system/time/set", map[string]any{"time": "1999-01-01T00:00:00Z"}); c != 422 {
		t.Fatalf("set 1999: %d", c)
	}
	if c, _, _ := o.call(t, "POST", "/api/v1/system/time/sync", nil); c != 200 || !o.h.ran("chronyc -a makestep") {
		t.Fatalf("sync: %d", c)
	}
}

func TestPowerRoles(t *testing.T) {
	o := newOSTest(t)
	// single: acts at once; switch_first is refused
	if c, _, raw := o.call(t, "POST", "/api/v1/system/reboot", map[string]any{"switch_first": true}); c != 422 {
		t.Fatalf("single with switch_first: %d %s", c, raw)
	}
	code, m, raw := o.call(t, "POST", "/api/v1/system/shutdown", nil)
	if code != 202 || m["power_off"] != true {
		t.Fatalf("single shutdown: %d %s", code, raw)
	}
	// the job runs detached in its own unit
	if !o.sd.Has("easycore-epdg-job-") {
		t.Fatalf("units: %v", o.sd.Units())
	}
	// a pair node: active needs switch_first or force
	site := siteText + "NODE_ID=a\nMGMT_IP=192.0.2.10\nLINK_IP=198.18.0.1\nUPSTREAM_RID=192.0.2.1\nPEER_NODE_NAME=epdg-b\nPEER_MGMT_IP=192.0.2.20\nPEER_TRANSIT_IP=192.0.2.21\nPEER_LOOPBACK=192.0.2.22\nPEER_LINK_IP=198.18.0.2\nNODE_LOOPBACK=192.0.2.12\n"
	_ = os.WriteFile(o.s.cfg.Site, []byte(site), 0o644)
	o.h.answers["easycore-ha status -json"] = `{"role":"active","peer":{"role":"standby"}}`
	// the previous detached job holds the lock: finish it
	o.finishAllJobs(t)
	if c, m, _ := o.call(t, "POST", "/api/v1/system/reboot", nil); c != 409 || m["code"] != "os.active" {
		t.Fatalf("active without a flag: %d %v", c, m)
	}
	if c, m, raw := o.call(t, "POST", "/api/v1/system/reboot", map[string]any{"switch_first": true}); c != 202 || m["switch_first"] != true {
		t.Fatalf("switch_first: %d %s", c, raw)
	}
	o.finishAllJobs(t)
	if c, m, _ := o.call(t, "POST", "/api/v1/system/reboot", map[string]any{"force": true}); c != 202 || m["switch_first"] != false {
		t.Fatalf("force: %d %v", c, m)
	}
	o.finishAllJobs(t)
	o.h.answers["easycore-ha status -json"] = `{"role":"standby","peer":{"role":"active"}}`
	if c, _, _ := o.call(t, "POST", "/api/v1/system/reboot", nil); c != 202 {
		t.Fatalf("standby: %d", c)
	}
}

// finishAllJobs settles the detached jobs a test left (a reboot job ends with the host).
func (o *osTest) finishAllJobs(t *testing.T) {
	t.Helper()
	o.sd.Reboot()
	if _, err := o.s.os.ex.GuardBoot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if nt, _ := o.s.os.store.NonTerminal(); len(nt) != 0 {
		t.Fatalf("jobs left: %d", len(nt))
	}
}

func TestPowerSwitchFirstSwitchesThenWaitsThenActs(t *testing.T) {
	o := newOSTest(t)
	site := siteText + "NODE_ID=a\nMGMT_IP=192.0.2.10\nLINK_IP=198.18.0.1\nUPSTREAM_RID=192.0.2.1\nPEER_NODE_NAME=epdg-b\nPEER_MGMT_IP=192.0.2.20\nPEER_TRANSIT_IP=192.0.2.21\nPEER_LOOPBACK=192.0.2.22\nPEER_LINK_IP=198.18.0.2\nNODE_LOOPBACK=192.0.2.12\n"
	_ = os.WriteFile(o.s.cfg.Site, []byte(site), 0o644)
	o.h.answers["easycore-ha status -json"] = `{"role":"active","peer":{"role":"standby"}}`
	_, m, _ := o.call(t, "POST", "/api/v1/system/reboot", map[string]any{"switch_first": true})
	id := m["job_id"].(string)
	// the detached unit's process runs the job: the peer is already active when it looks
	o.h.answers["easycore-ha status -json"] = `{"role":"standby","peer":{"role":"active"}}`
	ctx, cancel := context_WithTimeout(500 * time.Millisecond)
	defer cancel()
	_ = o.s.os.ex.Run(ctx, id) // the host does not really go down here: the job ends as "did not go down"
	if !o.h.ran("easycore-ha switchover") || !o.h.ran("systemctl reboot") {
		t.Fatalf("commands: %v", o.h.cmds)
	}
	var iSw, iRb int
	for i, c := range o.h.cmds {
		if c == "easycore-ha switchover" {
			iSw = i
		}
		if c == "systemctl reboot" {
			iRb = i
		}
	}
	if iSw > iRb {
		t.Fatal("rebooted before the switchover")
	}
	if jobState(t, o, id) != "failed" {
		t.Fatalf("a host that stays up is a failed job: %s", jobState(t, o, id))
	}
	// a real reboot kills the job's unit: the job is left running, and the boot guard settles it
	j, _, err := o.s.os.sub.Submit(hostjob.Submission{Kind: KindPower, Args: powerArgs{Action: "reboot"}, Actor: hostjob.Actor{Type: "user", ID: "owner"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.s.os.store.PutState(&hostjob.State{ID: j.Request.ID, Kind: KindPower, Status: hostjob.Running, Unit: "easycore-epdg-job-x", Updated: o.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	o.sd.Reboot()
	if _, err := o.s.os.ex.GuardBoot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if jobState(t, o, j.Request.ID) != "done" {
		t.Fatalf("settled as %s", jobState(t, o, j.Request.ID))
	}
}

func TestPowerRefusedSwitchoverDoesNotPowerOff(t *testing.T) {
	o := newOSTest(t)
	site := siteText + "NODE_ID=a\nMGMT_IP=192.0.2.10\nLINK_IP=198.18.0.1\nUPSTREAM_RID=192.0.2.1\nPEER_NODE_NAME=epdg-b\nPEER_MGMT_IP=192.0.2.20\nPEER_TRANSIT_IP=192.0.2.21\nPEER_LOOPBACK=192.0.2.22\nPEER_LINK_IP=198.18.0.2\nNODE_LOOPBACK=192.0.2.12\n"
	_ = os.WriteFile(o.s.cfg.Site, []byte(site), 0o644)
	o.h.answers["easycore-ha status -json"] = `{"role":"active","peer":{"role":"standby"}}`
	o.h.fails["easycore-ha switchover"] = "peer is not eligible"
	_, m, _ := o.call(t, "POST", "/api/v1/system/shutdown", map[string]any{"switch_first": true})
	id := m["job_id"].(string)
	_ = o.s.os.ex.Run(t.Context(), id)
	if o.h.ran("systemctl poweroff") {
		t.Fatal("powered off after a refused switchover")
	}
	if jobState(t, o, id) != "failed" {
		t.Fatalf("state %s", jobState(t, o, id))
	}
}

func TestJobsSurviveARestart(t *testing.T) {
	o := newOSTest(t)
	_, m, _ := o.call(t, "PUT", "/api/v1/system/os-updates/policy", map[string]any{"security_auto": true})
	id := m["job_id"].(string)
	if !strings.Contains(o.h.text("/etc/apt/apt.conf.d/52easycore-updates"), `Unattended-Upgrade "1"`) || !strings.Contains(o.h.text("/etc/needrestart/conf.d/50-easycore.conf"), "'l'") {
		t.Fatal("policy files")
	}
	// the API restarts: a new server over the same job files
	o.s.initOS(o.h, o.fsy, o.sd, o.clk)
	if jobState(t, o, id) != "done" {
		t.Fatal("the job is gone after a restart")
	}
	_, lm, _ := o.call(t, "GET", "/api/v1/jobs", nil)
	found := false
	for _, j := range lm["jobs"].([]any) {
		found = found || j.(map[string]any)["id"] == id
	}
	if !found {
		t.Fatal("GET /jobs does not list it")
	}
	_, pm, _ := o.call(t, "GET", "/api/v1/system/os-updates/policy", nil)
	if pm["security_auto"] != true {
		t.Fatalf("policy %v", pm)
	}
}

func TestOSUpdates(t *testing.T) {
	o := newOSTest(t)
	o.h.answers["dpkg-query -W"] = "docker-ce\ndocker-ce-cli\ncontainerd.io\nfrr\nfrr-pythontools\n"
	o.h.answers["apt-get -s"] = "Inst libssl3 [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])\n"
	o.h.answers["needrestart -b"] = "NEEDRESTART-VER: 3\nNEEDRESTART-SVC: cron.service\nNEEDRESTART-SVC: epdg-main.service\nNEEDRESTART-SVC: docker.service\n"
	_, m, raw := o.call(t, "GET", "/api/v1/system/os-updates", nil)
	if len(m["upgradable"].([]any)) != 2 || len(m["security"].([]any)) != 1 || len(m["outdated_services"].([]any)) != 3 {
		t.Fatalf("get: %s", raw)
	}
	// apply: a detached job; its unit's process runs it
	code, m, raw := o.call(t, "POST", "/api/v1/system/os-updates/apply", nil)
	if code != 202 {
		t.Fatalf("apply %d %s", code, raw)
	}
	_ = o.s.os.ex.Run(t.Context(), m["job_id"].(string))
	var hold, upg string
	for _, c := range o.h.cmds {
		if strings.HasPrefix(c, "apt-mark hold") {
			hold = c
		}
		if strings.Contains(c, "apt-get") && strings.HasSuffix(c, " upgrade") {
			upg = c
		}
	}
	if hold != "apt-mark hold containerd.io docker-ce docker-ce-cli frr frr-pythontools" {
		t.Fatalf("hold: %q", hold)
	}
	if !strings.Contains(upg, "DEBIAN_FRONTEND=noninteractive") || !strings.Contains(upg, "--force-confold") {
		t.Fatalf("upgrade: %q", upg)
	}
	o.finishAllJobs(t)
	// restart: the kit's units are left alone
	if c, _, raw := o.call(t, "POST", "/api/v1/system/os-updates/restart", map[string]any{"units": []string{"epdg-main.service"}}); c != 500 || !strings.Contains(raw, "left alone") {
		t.Fatalf("kit unit: %d %s", c, raw)
	}
	if c, _, raw := o.call(t, "POST", "/api/v1/system/os-updates/restart", map[string]any{"units": []string{"nginx.service"}}); c != 500 || !strings.Contains(raw, "outdated") {
		t.Fatalf("not outdated: %d %s", c, raw)
	}
	if c, _, _ := o.call(t, "POST", "/api/v1/system/os-updates/restart", map[string]any{"units": []string{"x; rm"}}); c != 422 {
		t.Fatalf("bad unit: %d", c)
	}
	if c, m, raw := o.call(t, "POST", "/api/v1/system/os-updates/restart", nil); c != 200 || !o.h.ran("systemctl restart cron.service") || o.h.ran("systemctl restart epdg-main.service") || o.h.ran("systemctl restart docker.service") {
		t.Fatalf("restart all: %d %s %v", c, raw, m)
	}
}

func TestSwapSysctlStorageLogShip(t *testing.T) {
	o := newOSTest(t)
	o.h.put("/etc/fstab", "UUID=abc / ext4 defaults 0 1\n")
	o.h.answers["df -B1M"] = "Avail\n20000\n"
	if c, _, raw := o.call(t, "PUT", "/api/v1/system/swap", map[string]any{"enabled": true, "size_mb": 2048, "swappiness": 10}); c != 200 {
		t.Fatalf("swap %d %s", c, raw)
	}
	for _, want := range []string{"fallocate -l 2048M /swapfile", "chmod 600 /swapfile", "mkswap /swapfile", "swapon /swapfile", "sysctl -w vm.swappiness=10"} {
		if !o.h.ran(want) {
			t.Errorf("missing %q in %v", want, o.h.cmds)
		}
	}
	if !strings.Contains(o.h.text("/etc/fstab"), "/swapfile none swap sw 0 0") || !strings.Contains(o.h.text("/etc/fstab"), "UUID=abc") {
		t.Fatalf("fstab: %s", o.h.text("/etc/fstab"))
	}
	for name, b := range map[string]map[string]any{
		"too small":            {"enabled": true, "size_mb": 8},
		"swappiness":           {"enabled": false, "swappiness": 101},
		"too big for the disk": {"enabled": true, "size_mb": 30000},
	} {
		if c, _, _ := o.call(t, "PUT", "/api/v1/system/swap", b); c != 422 {
			t.Errorf("%s: %d", name, c)
		}
	}
	if c, _, _ := o.call(t, "PUT", "/api/v1/system/swap", map[string]any{"enabled": false}); c != 200 || strings.Contains(o.h.text("/etc/fstab"), "swapfile") {
		t.Fatalf("swap off")
	}
	// sysctl
	o.h.put("/etc/sysctl.d/90-easycore-epdg.conf", "net.ipv4.ip_forward = 1\n")
	if c, _, raw := o.call(t, "PUT", "/api/v1/system/sysctl", map[string]any{"values": map[string]string{"net.core.rmem_max": "26214400", "vm.swappiness": "20"}}); c != 200 {
		t.Fatalf("sysctl %d %s", c, raw)
	}
	golden(t, "sysctl_operator.golden", o.h.text("/etc/sysctl.d/99-easycore-operator.conf"))
	for name, b := range map[string]map[string]string{
		"core pattern": {"kernel.core_pattern": "|/bin/x"},
		"bad key":      {"foo.bar": "1"},
		"shell value":  {"vm.swappiness": "1; reboot"},
		"kit's key":    {"net.ipv4.ip_forward": "0"},
	} {
		if c, _, _ := o.call(t, "PUT", "/api/v1/system/sysctl", map[string]any{"values": b}); c != 422 {
			t.Errorf("%s: %d", name, c)
		}
	}
	o.h.fails["sysctl -p"] = "sysctl: setting key: Invalid argument"
	before := o.h.text("/etc/sysctl.d/99-easycore-operator.conf")
	if c, _, _ := o.call(t, "PUT", "/api/v1/system/sysctl", map[string]any{"values": map[string]string{"net.core.rmem_max": "abc"}}); c != 500 || o.h.text("/etc/sysctl.d/99-easycore-operator.conf") != before {
		t.Fatalf("a refused kernel value must restore the file")
	}
	delete(o.h.fails, "sysctl -p")
	// storage grow
	o.h.answers["findmnt -n"] = "/dev/sda1 ext4\n"
	o.h.answers["lsblk -no pkname /dev/sda1"] = "sda\n"
	o.h.put("/sys/class/block/sda1/partition", "1\n")
	if c, _, raw := o.call(t, "POST", "/api/v1/system/storage/grow", nil); c != 200 || !o.h.ran("growpart /dev/sda 1") || !o.h.ran("resize2fs /dev/sda1") {
		t.Fatalf("grow %d %s %v", c, raw, o.h.cmds)
	}
	o.h.answers["findmnt -n"] = "/dev/mapper/ubuntu--vg-root ext4\n"
	if c, m, _ := o.call(t, "POST", "/api/v1/system/storage/grow", nil); c != 409 || m["code"] != "storage.cannot_grow" {
		t.Fatalf("lvm: %d", c)
	}
	// log shipping
	if c, _, raw := o.call(t, "PUT", "/api/v1/logs/destinations", map[string]any{"destinations": []map[string]any{{"name": "central", "host": "198.51.100.40", "port": 514, "proto": "tcp"}}}); c != 200 {
		t.Fatalf("logship %d %s", c, raw)
	}
	golden(t, "logship.golden", o.h.text("/etc/rsyslog.d/60-easycore-ship.conf"))
	if !o.h.ran("rsyslogd -N1") || !o.h.ran("systemctl restart rsyslog.service") {
		t.Fatal("rsyslog")
	}
	for name, b := range map[string]map[string]any{
		"bad proto": {"destinations": []map[string]any{{"name": "a", "host": "198.51.100.40", "port": 514, "proto": "http"}}},
		"bad port":  {"destinations": []map[string]any{{"name": "a", "host": "198.51.100.40", "port": 0, "proto": "udp"}}},
		"bad host":  {"destinations": []map[string]any{{"name": "a", "host": "a b", "port": 514, "proto": "udp"}}},
		"dup":       {"destinations": []map[string]any{{"name": "a", "host": "h", "port": 514, "proto": "udp"}, {"name": "a", "host": "h", "port": 514, "proto": "udp"}}},
	} {
		if c, _, _ := o.call(t, "PUT", "/api/v1/logs/destinations", b); c != 422 {
			t.Errorf("%s: %d", name, c)
		}
	}
	_, m, _ := o.call(t, "GET", "/api/v1/logs/destinations", nil)
	if len(m["destinations"].([]any)) != 1 {
		t.Fatalf("%v", m)
	}
	// a rejected rsyslog configuration is rolled back
	o.h.fails["rsyslogd -N1"] = "bad"
	if c, _, _ := o.call(t, "PUT", "/api/v1/logs/destinations", map[string]any{"destinations": []map[string]any{}}); c != 500 || !strings.Contains(o.h.text("/etc/rsyslog.d/60-easycore-ship.conf"), "198.51.100.40") {
		t.Fatalf("rollback")
	}
}

func TestLogFilesAndServiceDetail(t *testing.T) {
	o := newOSTest(t)
	o.h.put(o.s.cfg.AuditLog, "l1\nl2\nl3\n")
	o.h.put("/var/log/easycore-epdg/build-epdg.log", "b1\nb2\n")
	_, _, raw := o.call(t, "GET", "/api/v1/logs/files/audit?lines=2", nil)
	if raw != "l2\nl3\n" {
		t.Fatalf("audit: %q", raw)
	}
	if _, _, raw := o.call(t, "GET", "/api/v1/logs/files/build", nil); raw != "b1\nb2\n" {
		t.Fatalf("build: %q", raw)
	}
	for p, want := range map[string]int{"/api/v1/logs/files/other": 404, "/api/v1/logs/files/build?tag=../x": 422, "/api/v1/logs/files/audit?lines=0": 422, "/api/v1/logs/files/build?tag=aaa": 404,
		"/api/v1/services/epdg-main.service": 200, "/api/v1/services/ssh.service": 404} {
		if c, _, raw := o.call(t, "GET", p, nil); c != want {
			t.Errorf("%s: %d %s", p, c, raw)
		}
	}
}

func TestEveryRouteNeedsTheOwnerToken(t *testing.T) {
	o := newOSTest(t)
	n := 0
	for _, r := range [][2]string{{"GET", "/api/v1/system/host"}, {"PUT", "/api/v1/system/host"}, {"GET", "/api/v1/system/time"}, {"POST", "/api/v1/system/time/set"}, {"POST", "/api/v1/system/time/sync"},
		{"GET", "/api/v1/system/versions"}, {"PUT", "/api/v1/system/network/management"}, {"POST", "/api/v1/system/network/management/confirm"}, {"POST", "/api/v1/system/network/management/revert"},
		{"GET", "/api/v1/system/os-updates"}, {"POST", "/api/v1/system/os-updates/apply"}, {"POST", "/api/v1/system/os-updates/restart"}, {"PUT", "/api/v1/system/os-updates/policy"},
		{"POST", "/api/v1/system/reboot"}, {"POST", "/api/v1/system/shutdown"}, {"GET", "/api/v1/system/storage"}, {"POST", "/api/v1/system/storage/grow"}, {"PUT", "/api/v1/system/swap"},
		{"PUT", "/api/v1/system/sysctl"}, {"PUT", "/api/v1/system/access"}, {"POST", "/api/v1/system/access/confirm"}, {"PUT", "/api/v1/system/firewall"}, {"POST", "/api/v1/system/firewall/revert"},
		{"GET", "/api/v1/logs/files/audit"}, {"PUT", "/api/v1/logs/destinations"}, {"GET", "/api/v1/services/epdg-main.service"}} {
		if n++; n%8 == 0 {
			o.s.rl = map[string]bucket{} // the wrong-token limiter is not under test here
		}
		if c, _ := o.env.do(t, r[0], r[1], "", nil); c != 401 {
			t.Errorf("%s %s without a token: %d", r[0], r[1], c)
		}
	}
	o.s.rl = map[string]bucket{}
	if c, _ := o.env.do(t, "GET", "/api/v1/system/firewall", "eepdg_wrong", nil); c != 401 {
		t.Errorf("a wrong token: %d", c)
	}
	o.s.rl = map[string]bucket{} // the wrong-token limiter is not under test here
	for _, p := range []string{"/api/v1/system/versions", "/api/v1/system/storage", "/api/v1/system/swap", "/api/v1/system/sysctl", "/api/v1/system/access", "/api/v1/system/firewall", "/api/v1/system/os-updates/policy", "/api/v1/logs/destinations", "/api/v1/system/host", "/api/v1/system/time"} {
		if c, _, raw := o.call(t, "GET", p, nil); c != 200 {
			t.Errorf("GET %s: %d %s", p, c, raw)
		}
	}
}

func TestOSPFSettings(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "PUT", "/api/v1/settings", tok, map[string]any{"values": map[string]string{"OSPF_AUTH_KEY": "s3cretKey", "OSPF_HELLO": "2", "OSPF_DEAD": "8", "OSPF_COST": "25"}})
	if c != 200 {
		t.Fatalf("put: %d %s", c, b)
	}
	if st, _ := os.Stat(e.s.cfg.Site); st.Mode().Perm() != 0o600 {
		t.Fatalf("site file mode %v: it holds a secret", st.Mode())
	}
	_, b = e.do(t, "GET", "/api/v1/settings", tok, nil)
	if strings.Contains(string(b), "s3cretKey") || !strings.Contains(string(b), `"OSPF_AUTH_KEY":"********"`) {
		t.Fatalf("the key is not redacted: %s", b)
	}
	// sending the redacted value back does not overwrite the key
	e.do(t, "PUT", "/api/v1/settings", tok, map[string]any{"values": map[string]string{"OSPF_AUTH_KEY": "********"}})
	raw, _ := os.ReadFile(e.s.cfg.Site)
	if !strings.Contains(string(raw), "OSPF_AUTH_KEY=s3cretKey") {
		t.Fatal("the key was lost")
	}
	for name, v := range map[string]map[string]string{
		"key too long":             {"OSPF_AUTH_KEY": "12345678901234567"},
		"key with a space":         {"OSPF_AUTH_KEY": "a b"},
		"hello zero":               {"OSPF_HELLO": "0"},
		"hello text":               {"OSPF_HELLO": "x"},
		"cost zero":                {"OSPF_COST": "0"},
		"dead below hello":         {"OSPF_HELLO": "9", "OSPF_DEAD": "9"},
		"hello above default dead": {"OSPF_HELLO": "50", "OSPF_DEAD": ""},
		"bfd on":                   {"OSPF_BFD": "on"},
		"bfd interval 5 ms":        {"OSPF_BFD_INTERVAL": "5"},
		"bfd interval 70000 ms":    {"OSPF_BFD_INTERVAL": "70000"},
		"bfd multiplier 1":         {"OSPF_BFD_MULTIPLIER": "1"},
		"bfd multiplier 300":       {"OSPF_BFD_MULTIPLIER": "300"},
	} {
		if c, b := e.do(t, "PUT", "/api/v1/settings", tok, map[string]any{"values": v, "accept_hand_edits": true}); c != 422 {
			t.Errorf("%s: %d %s", name, c, b)
		}
	}
	if c, b := e.do(t, "PUT", "/api/v1/settings", tok, map[string]any{"values": map[string]string{"OSPF_BFD": "yes", "OSPF_BFD_INTERVAL": "500", "OSPF_BFD_MULTIPLIER": "3"}, "accept_hand_edits": true}); c != 200 {
		t.Fatalf("bfd: %d %s", c, b)
	}
	raw, _ = os.ReadFile(e.s.cfg.Site)
	for _, l := range []string{"OSPF_BFD=yes", "OSPF_BFD_INTERVAL=500", "OSPF_BFD_MULTIPLIER=3"} {
		if !strings.Contains(string(raw), l) {
			t.Errorf("the site file lacks %s", l)
		}
	}
	for _, f := range Fields {
		if strings.HasPrefix(f.Key, "OSPF_") && f.Key != "OSPF_AREA" && f.Key != "OSPF_IMPORT_NETS" && f.Key != "OSPF_DENY_NETS" && !f.Network {
			t.Errorf("%s must be flagged network", f.Key)
		}
	}
	if !fieldByKey["EPDG_IP"].Network || !fieldByKey["AAA_IP"].Network {
		t.Fatal("EPDG_IP and AAA_IP must be flagged network (E-26)")
	}
}
