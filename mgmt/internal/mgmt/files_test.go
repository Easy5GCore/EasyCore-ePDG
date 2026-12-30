package mgmt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kitFile writes a target and its base copy the way deploy/lib.sh put does.
func kitFile(t *testing.T, e *env, rel, live, base string) string {
	t.Helper()
	p := filepath.Join(e.s.cfg.Prefix, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(live), 0o644); err != nil {
		t.Fatal(err)
	}
	b := e.s.baseOf(p)
	if err := os.MkdirAll(filepath.Dir(b), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFilesListReadAndHandEdit(t *testing.T) {
	e, tok := stackEnv(t)
	cp := kitFile(t, e, "compose.yml", "services: {}\n", "services: {}\n")
	ep := kitFile(t, e, "epdg/epdg.yaml", "epdg:\n  name: x\n", "epdg:\n  name: x\n")
	kitFile(t, e, "epdg-cleanup.sh", "#!/bin/sh\n", "#!/bin/sh\n")
	// a secret-bearing file outside the allow-list is never listed
	kitFile(t, e, "certs/server.key", "k", "k")

	c, b := e.do(t, "GET", "/api/v1/files", tok, nil)
	if c != 200 {
		t.Fatalf("list %d %s", c, b)
	}
	var l struct{ Files []FileInfo }
	_ = json.Unmarshal(b, &l)
	got := map[string]FileInfo{}
	for _, f := range l.Files {
		if f.Tracked { // this machine's own /etc/docker/daemon.json may be listed as an untracked extra
			got[f.Path] = f
		}
	}
	if len(got) != 3 || got[cp].State != "in_sync" || !got[cp].Writable || got[filepath.Join(e.s.cfg.Prefix, "epdg-cleanup.sh")].Writable {
		t.Fatalf("list: %+v", got)
	}

	// read it: content, base, hash
	rel := strings.TrimPrefix(cp, "/")
	c, b = e.do(t, "GET", "/api/v1/files/"+rel, tok, nil)
	var fc FileContent
	_ = json.Unmarshal(b, &fc)
	if c != 200 || fc.Content != "services: {}\n" || fc.Base == nil || fc.SHA256 == "" {
		t.Fatalf("get %d %s", c, b)
	}
	// not allow-listed: 404 (also a traversal)
	for _, p := range []string{"etc/passwd", "etc/easycore-epdg/api.env", rel + "/../../../etc/passwd"} {
		if c, _ := e.do(t, "GET", "/api/v1/files/"+p, tok, nil); c != 404 {
			t.Errorf("GET %s: %d", p, c)
		}
	}

	// hand edit: kept (differs from the base), the stale hash is refused
	if c, _ := e.do(t, "PUT", "/api/v1/files/"+rel, tok, map[string]string{"content": "services: {a: 1}\n", "hash": "0000"}); c != 409 {
		t.Errorf("stale hash: %d", c)
	}
	if c, b := e.do(t, "PUT", "/api/v1/files/"+rel, tok, map[string]string{"content": "services: {a: 1}\n", "hash": fc.SHA256}); c != 200 {
		t.Fatalf("put %d %s", c, b)
	}
	if on, _ := os.ReadFile(cp); string(on) != "services: {a: 1}\n" {
		t.Fatalf("file: %q", on)
	}
	if bs, _ := os.ReadFile(e.s.baseOf(cp)); string(bs) != "services: {}\n" {
		t.Fatalf("the base moved: %q", bs)
	}
	if fi := e.s.fileInfo(cp); fi.State != "hand_edited" {
		t.Fatalf("state %s", fi.State)
	}
	// an invalid stack file is refused, a read-only one too
	if c, _ := e.do(t, "PUT", "/api/v1/files/"+strings.TrimPrefix(ep, "/"), tok, map[string]string{"content": "epdg:\n  name: x\nlogging:\n  level: loud\n"}); c != 422 {
		t.Errorf("invalid epdg.yaml: %d", c)
	}
	if c, _ := e.do(t, "PUT", "/api/v1/files/"+strings.TrimPrefix(filepath.Join(e.s.cfg.Prefix, "epdg-cleanup.sh"), "/"), tok, map[string]string{"content": "x"}); c != 405 {
		t.Errorf("read only: %d", c)
	}
	// no token, no files
	if c, _ := e.do(t, "GET", "/api/v1/files", "", nil); c != 401 && c != 403 {
		t.Errorf("anonymous: %d", c)
	}
}

func TestKeptNewResolution(t *testing.T) {
	e, tok := stackEnv(t)
	cp := kitFile(t, e, "compose.yml", "mine\n", "old\n")
	unit := kitFile(t, e, "epdg-cleanup.sh", "mine\n", "old\n")
	for _, p := range []string{cp, unit} {
		if err := os.WriteFile(p+".new", []byte("new\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rel := strings.TrimPrefix(cp, "/")
	fi := e.s.fileInfo(cp)
	if !fi.NewPending || fi.State != "hand_edited" {
		t.Fatalf("%+v", fi)
	}
	// a read-only file's new version cannot be adopted from here, only discarded
	urel := strings.TrimPrefix(unit, "/")
	if c, _ := e.do(t, "POST", "/api/v1/settings/kept/"+urel, tok, map[string]string{"action": "adopt"}); c != 405 {
		t.Errorf("adopt read-only: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/settings/kept/"+urel, tok, map[string]string{"action": "discard"}); c != 200 {
		t.Errorf("discard read-only: %d", c)
	}
	if _, err := os.Stat(unit + ".new"); err == nil {
		t.Error(".new not removed")
	}
	if on, _ := os.ReadFile(unit); string(on) != "mine\n" {
		t.Errorf("discard changed the hand edit: %q", on)
	}
	// adopt: the kit's version replaces the file and becomes its base
	if c, b := e.do(t, "POST", "/api/v1/settings/kept/"+rel, tok, map[string]string{"action": "adopt", "hash": fi.NewSHA256}); c != 200 {
		t.Fatalf("adopt %d %s", c, b)
	}
	on, _ := os.ReadFile(cp)
	bs, _ := os.ReadFile(e.s.baseOf(cp))
	if string(on) != "new\n" || string(bs) != "new\n" || e.s.fileInfo(cp).State != "in_sync" || e.s.fileInfo(cp).NewPending {
		t.Fatalf("adopt: %q %q %+v", on, bs, e.s.fileInfo(cp))
	}
	if c, _ := e.do(t, "POST", "/api/v1/settings/kept/"+rel, tok, map[string]string{"action": "adopt"}); c != 404 {
		t.Errorf("nothing kept: %d", c)
	}
}

func TestClassifyAndMask(t *testing.T) {
	e := newEnv(t)
	for p, w := range map[string]string{
		"/etc/frr/frr.conf": "frr", "/etc/systemd/network/10-svc0.network": "network", "/etc/systemd/system/epdg-main.service": "unit",
		"/etc/sysctl.d/90-easycore-epdg.conf": "sysctl", "/etc/epdg/ha/epdg.yaml": "stack", "/etc/docker/daemon.json": "docker",
	} {
		if sp, ok := e.s.classify(p); !ok || sp.kind != w || sp.writable && w != "stack" {
			t.Errorf("%s: %+v %v", p, sp, ok)
		}
	}
	for _, p := range []string{"/etc/easycore-epdg/api.env", "/etc/passwd", "/etc/epdg/node.yaml", "/opt/epdg/certs/x.key"} {
		if _, ok := e.s.classify(p); ok {
			t.Errorf("%s classified", p)
		}
	}
	if m := maskFile(" ip ospf message-digest-key 1 md5 hunter2\n"); strings.Contains(m, "hunter2") {
		t.Errorf("not masked: %q", m)
	}
}

func TestControllerCostsAreNoHandEdit(t *testing.T) {
	base := "interface ens19\n ip ospf cost 7\nexit\n!\ninterface svc0\n ip ospf passive\n ip ospf cost 65535\nexit\n!\ninterface swu0\n ip ospf passive\nexit\n"
	live := "interface ens19\n ip ospf cost 7\nexit\n!\ninterface svc0\n ip ospf passive\n ip ospf cost 11\nexit\n!\ninterface swu0\n ip ospf passive\n ip ospf cost 59882\nexit\n"
	if string(withoutControllerCosts([]byte(base))) != string(withoutControllerCosts([]byte(live))) {
		t.Fatalf("the controller's costs count as an edit:\n%s", withoutControllerCosts([]byte(live)))
	}
	edited := strings.Replace(live, " ip ospf cost 7", " ip ospf cost 8", 1)
	if string(withoutControllerCosts([]byte(base))) == string(withoutControllerCosts([]byte(edited))) {
		t.Fatal("a cost on the transit interface is the owner's edit, not the controller's")
	}
}
