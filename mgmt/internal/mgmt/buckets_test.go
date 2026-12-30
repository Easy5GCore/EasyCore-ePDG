package mgmt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/oscfg"
)

// The fake easycore-ha answers the contract's CLI (section 4); the fake daemon answers section 5.

const bucketsJSON = `{"mode":"dual-active","node":"a","peer":"b","term":7,
 "serving":{"a":{"ready":true,"sessions":12,"calls":1,"held":2,"draining":false},"b":{"ready":true,"sessions":10,"calls":0,"held":2,"draining":false}},
 "buckets":[{"index":0,"address":"203.0.113.10","preferred":"a","holder":"a","state":"held","cost":101,"sessions":3,"calls":0,"accepting":true},
            {"index":1,"address":"203.0.113.14","preferred":"b","holder":"b","state":"held","cost":101,"sessions":2,"calls":0,"accepting":true},
            {"index":2,"address":"203.0.113.15","preferred":"a","holder":"a","state":"held","cost":101,"sessions":2,"calls":0,"accepting":true},
            {"index":3,"address":"203.0.113.16","preferred":"b","holder":"b","state":"held","cost":101,"sessions":2,"calls":0,"accepting":true}],
 "hold_down_until":{},"alerts":[]}`

const okAnswer = `{"accepted":true,"reason":"","moved":["203.0.113.14"],"skipped_calls":[]}`

// pairSite makes the site file a complete pair node (the mode switch checks the whole file).
func (e *env) pairSite(t *testing.T, extra ...string) {
	t.Helper()
	b, _ := os.ReadFile(e.s.cfg.Site)
	add := "\nNODE_ID=a\nMGMT_IP=192.0.2.101\nLINK_IP=203.0.113.1\nUPSTREAM_RID=192.0.2.1\nNODE_LOOPBACK=203.0.113.12\nPEER_NODE_NAME=epdg-b\n" +
		"PEER_MGMT_IP=192.0.2.102\nPEER_TRANSIT_IP=192.0.2.12\nPEER_LOOPBACK=203.0.113.13\nPEER_LINK_IP=203.0.113.2\n" + strings.Join(extra, "\n") + "\n"
	if err := os.WriteFile(e.s.cfg.Site, append(b, []byte(add)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.s.cfg.Kit, "deploy"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"api.sh", "install.sh", "pair.sh", "network.sh"} {
		if err := os.WriteFile(e.s.cfg.deploy(f), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

var dualSite = []string{"S2B_SOURCE=node", "SWM_IDENTITY=node", "EPDG_MODE=dual-active", `SWU_BUCKETS="203.0.113.10 203.0.113.14 203.0.113.15 203.0.113.16"`}

func (e *env) ranCount(sub string) int {
	e.run.mu.Lock()
	defer e.run.mu.Unlock()
	n := 0
	for _, c := range e.run.calls {
		if strings.Contains(c.Name+" "+strings.Join(c.Args, " "), sub) {
			n++
		}
	}
	return n
}

func (e *env) auditHas(t *testing.T, action string) bool {
	t.Helper()
	b, _ := os.ReadFile(e.s.cfg.AuditLog)
	return strings.Contains(string(b), `"action":"`+action+`"`)
}

func TestBucketsStateIsTheControllersAnswer(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "GET", "/api/v1/buckets", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	e.pairSite(t, dualSite...) // dual-active: a controller that does not answer is an error (active-standby answers its mode)
	if c, b := e.do(t, "GET", "/api/v1/buckets", tok, nil); c != 503 || !strings.Contains(string(b), "buckets.down") {
		t.Fatalf("controller down: %d %s", c, b)
	}
	e.run.answer["easycore-ha buckets -json"] = bucketsJSON
	c, b := e.do(t, "GET", "/api/v1/buckets", tok, nil)
	if c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	var v struct {
		Mode    string `json:"mode"`
		Term    int    `json:"term"`
		Buckets []struct {
			Address string `json:"address"`
			Holder  string `json:"holder"`
		} `json:"buckets"`
	}
	if json.Unmarshal(b, &v) != nil || v.Mode != "dual-active" || v.Term != 7 || len(v.Buckets) != 4 || v.Buckets[1].Holder != "b" {
		t.Fatalf("answer changed: %s", b)
	}
	// the live status carries it too, in dual-active only
	e.run.answer["easycore-ha status -json"] = `{"role":"active"}`
	_, b = e.do(t, "GET", "/api/v1/status", tok, nil)
	var st map[string]any
	_ = json.Unmarshal(b, &st)
	if st["mode"] != "dual-active" || st["buckets"] == nil {
		t.Fatalf("status has no mode and buckets: %s", b)
	}
}

func TestBucketCommandsRunTheControllersCLI(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.run.answer["easycore-ha bucket "] = okAnswer
	for _, tc := range []struct {
		path string
		body any
		cli  string
		act  string
	}{
		{"/api/v1/buckets/move", map[string]any{"address": "203.0.113.14", "to": "a"}, "easycore-ha bucket move -addr 203.0.113.14 -to a -json", "buckets.move"},
		{"/api/v1/buckets/move", map[string]any{"address": "203.0.113.14", "to": "a", "force": true}, "easycore-ha bucket move -addr 203.0.113.14 -to a -force -json", "buckets.move"},
		{"/api/v1/buckets/drain", map[string]any{"node": "b"}, "easycore-ha bucket drain -node b -json", "buckets.drain"},
		{"/api/v1/buckets/drain", map[string]any{"node": "b", "force": true}, "easycore-ha bucket drain -node b -force -json", "buckets.drain"},
		{"/api/v1/buckets/undrain", map[string]any{"node": "b"}, "easycore-ha bucket undrain -node b -json", "buckets.undrain"},
		{"/api/v1/buckets/handback", nil, "easycore-ha bucket handback -json", "buckets.handback"},
		{"/api/v1/buckets/rebalance", nil, "easycore-ha bucket rebalance -json", "buckets.rebalance"},
	} {
		c, b := e.do(t, "POST", tc.path, tok, tc.body)
		if c != 200 || !strings.Contains(string(b), `"moved"`) || !strings.Contains(string(b), "203.0.113.14") {
			t.Fatalf("%s: %d %s", tc.path, c, b)
		}
		if !e.run.ran(tc.cli) {
			t.Errorf("%s did not run %q", tc.path, tc.cli)
		}
		if !e.auditHas(t, tc.act) {
			t.Errorf("%s is not audited", tc.act)
		}
	}
	// bad input never reaches the CLI
	n := len(e.run.calls)
	for _, bad := range []struct {
		path string
		body any
	}{
		{"/api/v1/buckets/move", map[string]any{"address": "nope", "to": "a"}},
		{"/api/v1/buckets/move", map[string]any{"address": "203.0.113.14", "to": "c"}},
		{"/api/v1/buckets/drain", map[string]any{"node": "both"}},
		{"/api/v1/buckets/undrain", map[string]any{}},
	} {
		if c, _ := e.do(t, "POST", bad.path, tok, bad.body); c != 422 {
			t.Errorf("%s %v: %d", bad.path, bad.body, c)
		}
	}
	if len(e.run.calls) != n {
		t.Error("a bad request ran a command")
	}
}

func TestABucketCommandTheControllerRefusesIsA409WithItsReason(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	const refused = `{"accepted":false,"reason":"calls are up on 203.0.113.14 (1): use force","moved":[],"skipped_calls":["203.0.113.14"]}`
	e.run.answer["easycore-ha bucket move"] = refused
	e.run.fail["easycore-ha bucket move"] = true // the CLI exits non-zero when it refuses
	c, b := e.do(t, "POST", "/api/v1/buckets/move", tok, map[string]any{"address": "203.0.113.14", "to": "a"})
	if c != 409 || !strings.Contains(string(b), "buckets.refused") || !strings.Contains(string(b), "use force") || !strings.Contains(string(b), `"skipped_calls"`) {
		t.Fatalf("%d %s", c, b)
	}
}

func TestEpdgRestartIsTheDrainedRestartInDualActiveAndTodaysInActiveStandby(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.pairSite(t)
	e.run.answer["easycore-ha status -json"] = `{"role":"active"}`
	e.run.answer["systemctl is-active"] = "active\n"
	run := func(body any) Job {
		c, b := e.do(t, "POST", "/api/v1/epdg/restart", tok, body)
		if c != 202 {
			t.Fatalf("%d %s", c, b)
		}
		var a struct {
			JobID string `json:"job_id"`
		}
		_ = json.Unmarshal(b, &a)
		return waitJob(t, e, tok, a.JobID)
	}
	// active-standby: the unit, here only
	if j := run(nil); j.State != JobDone || !e.run.ran("systemctl restart epdg-main.service") || e.ranCount("serve restart") != 0 {
		t.Fatalf("A-S: %s %s", j.State, j.Error)
	}
	if c, b := e.do(t, "POST", "/api/v1/epdg/restart", tok, map[string]any{"node": "b"}); c != 422 {
		t.Fatalf("A-S, the other node: %d %s", c, b)
	}
	// dual-active
	if c, b := e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: map[string]string{"S2B_SOURCE": "node", "SWM_IDENTITY": "node", "SWU_BUCKETS": "203.0.113.10 203.0.113.14", "EPDG_MODE": "dual-active"}}); c != 200 {
		t.Fatalf("site: %d %s", c, b)
	}
	e.run.answer["easycore-ha serve restart"] = okAnswer
	if j := run(map[string]any{"node": "both"}); j.State != JobDone || !e.run.ran("easycore-ha serve restart -node both -json") {
		t.Fatalf("dual: %s %s %v", j.State, j.Error, j.Log)
	}
	if j := run(map[string]any{"node": "b", "force": true}); j.State != JobDone || !e.run.ran("easycore-ha serve restart -node b -force -json") {
		t.Fatalf("dual b: %s %s", j.State, j.Error)
	}
	// refused: the job fails with the controller's reason
	e.run.answer["easycore-ha serve restart"] = `{"accepted":false,"reason":"peer not serving","moved":[]}`
	if j := run(nil); j.State != JobFailed || !strings.Contains(j.Error, "peer not serving") {
		t.Fatalf("refused: %s %s", j.State, j.Error)
	}
}

func TestSettingsApplyRestartEpdgIsADrainedRestartOfThisNodeInDualActive(t *testing.T) {
	apply := func(e *env, tok string) Job {
		t.Helper()
		c, b := e.do(t, "POST", "/api/v1/settings/apply", tok, applyIn{Restart: []string{"epdg"}, ConfirmNetwork: boolp(false)})
		var a struct {
			JobID string `json:"job_id"`
		}
		_ = json.Unmarshal(b, &a)
		if c != 202 {
			t.Fatalf("apply: %d %s", c, b)
		}
		return waitJob(t, e, tok, a.JobID)
	}
	// dual-active, and this node is the standby: the serving daemon still restarts on both
	e := newEnv(t)
	tok := e.claim(t)
	e.pairSite(t, dualSite...)
	e.run.answer["easycore-ha status -json"] = `{"role":"standby"}`
	e.run.answer["easycore-ha serve restart"] = okAnswer
	if j := apply(e, tok); j.State != JobDone || !e.run.ran("easycore-ha serve restart -node a -json") || e.ran("-node both") || e.run.ran("restart epdg-main.service") {
		t.Fatalf("dual-active: %s %s %v", j.State, j.Error, j.Log)
	}
	// active-standby: unchanged (the active node's unit, nothing on the standby)
	e2 := newEnv(t)
	tok2 := e2.claim(t)
	e2.pairSite(t)
	e2.run.answer["easycore-ha status -json"] = `{"role":"active"}`
	if j := apply(e2, tok2); j.State != JobDone || !e2.run.ran("systemctl restart epdg-main.service") || e2.ranCount("serve restart") != 0 {
		t.Fatalf("active-standby: %s %s", j.State, j.Error)
	}
	e3 := newEnv(t)
	tok3 := e3.claim(t)
	e3.pairSite(t)
	e3.run.answer["easycore-ha status -json"] = `{"role":"standby"}`
	if j := apply(e3, tok3); j.State != JobDone || e3.ran("restart") {
		t.Fatalf("standby: %s %s", j.State, j.Error)
	}
}

func (e *env) ran(sub string) bool { return e.run.ran(sub) }

func boolp(b bool) *bool { return &b }

func TestUpgradeInDualActiveDrainsThisNodeFirstAndUndrainsAfter(t *testing.T) {
	e := newEnv(t)
	e.claim(t)
	e.pairSite(t, dualSite...)
	jc := &JobCtx{m: e.s.jobs, j: &Job{ID: "x"}}
	e.s.jobs.byID["x"] = jc.j
	var seq []string
	e.run.answer["easycore-ha bucket drain -node a -json"] = okAnswer
	e.run.answer["easycore-ha bucket undrain -node a -json"] = okAnswer
	body := func() error { seq = append(seq, "upgrade"); return nil }
	if err := e.s.withDrain(context.Background(), jc, upgradeIn{}, true, body); err != nil {
		t.Fatal(err)
	}
	order := ""
	for _, c := range e.run.calls {
		order += c.Name + " " + strings.Join(c.Args, " ") + "|"
	}
	if !(strings.Index(order, "bucket drain -node a") < strings.Index(order, "bucket undrain -node a")) || len(seq) != 1 {
		t.Fatalf("order: %s", order)
	}
	// refused drain: the upgrade does not start
	e.run.answer["easycore-ha bucket drain -node a -json"] = `{"accepted":false,"reason":"calls up"}`
	seq = nil
	if err := e.s.withDrain(context.Background(), jc, upgradeIn{}, true, body); err == nil || len(seq) != 0 || !strings.Contains(err.Error(), "calls up") {
		t.Fatalf("refused drain: %v %v", err, seq)
	}
	// a failed upgrade leaves the node drained
	e.run.answer["easycore-ha bucket drain -node a -json"] = okAnswer
	before := e.ranCount("bucket undrain")
	if err := e.s.withDrain(context.Background(), jc, upgradeIn{}, true, func() error { return io.ErrUnexpectedEOF }); err == nil || e.ranCount("bucket undrain") != before {
		t.Fatalf("failed upgrade: %v", err)
	}
	// force reaches the CLI; a dry run and active-standby never drain
	_ = e.s.withDrain(context.Background(), jc, upgradeIn{Force: true}, true, body)
	if !e.run.ran("bucket drain -node a -force -json") {
		t.Error("force is not passed")
	}
	n := e.ranCount("bucket drain")
	_ = e.s.withDrain(context.Background(), jc, upgradeIn{DryRun: true}, true, body)
	e2 := newEnv(t)
	e2.claim(t)
	e2.pairSite(t)
	_ = e2.s.withDrain(context.Background(), jc, upgradeIn{}, true, body)
	if e.ranCount("bucket drain") != n || e2.ranCount("bucket drain") != 0 {
		t.Error("a dry run or active-standby drained")
	}
}

// ---- the daemon

type fakeDaemon struct {
	mu   sync.Mutex
	reqs []string
	body map[string]string
}

func newFakeDaemon(t *testing.T) (*fakeDaemon, string) {
	t.Helper()
	d := &fakeDaemon{body: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.reqs = append(d.reqs, r.Method+" "+r.URL.RequestURI())
		d.body[r.URL.Path] = string(b)
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/swu-addresses":
			_, _ = io.WriteString(w, `{"addresses":[{"address":"203.0.113.10","local":true,"accepting":true,"ike_sas":12,"sessions":12,"calls":1,"active_media":1,"linked_addresses":["203.0.113.14"],"init_dropped":0}]}`)
		case strings.HasSuffix(r.URL.Path, "/accept"):
			_, _ = io.WriteString(w, `{"address":"203.0.113.10","accepting":false}`)
		case strings.HasSuffix(r.URL.Path, "/release"):
			_, _ = io.WriteString(w, `{"released":11,"skipped_calls":["001010000000001"],"failed":[],"duration_ms":120}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return d, srv.URL
}

func (d *fakeDaemon) last(path string) string { d.mu.Lock(); defer d.mu.Unlock(); return d.body[path] }

func TestSWuAddressesAreForwardedToTheDaemonAndAudited(t *testing.T) {
	d, base := newFakeDaemon(t)
	e := newEnvWith(t, nil, func(c *Config) { c.AdminBase = base })
	tok := e.claim(t)
	if c, _ := e.do(t, "GET", "/api/v1/epdg/swu-addresses", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	c, b := e.do(t, "GET", "/api/v1/epdg/swu-addresses?quiet_sec=30&rtp_bps=8000", tok, nil)
	if c != 200 || !strings.Contains(string(b), `"init_dropped":0`) || !strings.Contains(string(b), `"linked_addresses"`) {
		t.Fatalf("list: %d %s", c, b)
	}
	if d.reqs[0] != "GET /api/v1/swu-addresses?quiet_sec=30&rtp_bps=8000" {
		t.Fatalf("query: %v", d.reqs)
	}
	if c, _ := e.do(t, "GET", "/api/v1/epdg/swu-addresses?quiet_sec=x", tok, nil); c != 422 {
		t.Fatalf("bad query: %d", c)
	}
	c, b = e.do(t, "POST", "/api/v1/epdg/swu-addresses/203.0.113.10/accept", tok, map[string]any{"accept": false})
	if c != 200 || !strings.Contains(string(b), `"accepting":false`) || d.last("/api/v1/swu-addresses/203.0.113.10/accept") != `{"accept":false}` {
		t.Fatalf("accept: %d %s %q", c, b, d.last("/api/v1/swu-addresses/203.0.113.10/accept"))
	}
	if c, _ := e.do(t, "POST", "/api/v1/epdg/swu-addresses/203.0.113.10/accept", tok, map[string]any{}); c != 422 {
		t.Fatalf("accept without a value: %d", c)
	}
	// release: skip_calls is passed explicitly (true when omitted), the answer is the daemon's
	c, b = e.do(t, "POST", "/api/v1/epdg/swu-addresses/203.0.113.10/release", tok, map[string]any{"deadline_ms": 2500})
	if c != 200 || !strings.Contains(string(b), `"skipped_calls":["001010000000001"]`) {
		t.Fatalf("release: %d %s", c, b)
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte(d.last("/api/v1/swu-addresses/203.0.113.10/release")), &sent)
	if sent["skip_calls"] != true || sent["cause"] != "reactivation" || sent["deadline_ms"] != float64(2500) {
		t.Fatalf("release body: %v", sent)
	}
	e.do(t, "POST", "/api/v1/epdg/swu-addresses/203.0.113.10/release", tok, map[string]any{"skip_calls": false, "cause": "none"})
	_ = json.Unmarshal([]byte(d.last("/api/v1/swu-addresses/203.0.113.10/release")), &sent)
	if sent["skip_calls"] != false || sent["cause"] != "none" {
		t.Fatalf("release with calls: %v", sent)
	}
	if c, _ := e.do(t, "POST", "/api/v1/epdg/swu-addresses/203.0.113.10/release", tok, map[string]any{"cause": "bad"}); c != 422 {
		t.Fatalf("bad cause: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/epdg/swu-addresses/..%2Fx/release", tok, nil); c == 200 || c == 202 {
		t.Fatalf("a path as the address: %d", c)
	}
	for _, a := range []string{"epdg.swu.accept", "epdg.swu.release"} {
		if !e.auditHas(t, a) {
			t.Errorf("%s is not audited", a)
		}
	}
}

func TestSWuProxyAnswers503WhenTheDaemonIsDown(t *testing.T) {
	e := newEnvWith(t, nil, func(c *Config) { c.AdminBase = "http://127.0.0.1:1" })
	tok := e.claim(t)
	if c, b := e.do(t, "GET", "/api/v1/epdg/swu-addresses", tok, nil); c != 503 {
		t.Fatalf("%d %s", c, b)
	}
}

// ---- public certificates

func TestCertPEMGivesOnlyThePublicCertificate(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	dir := filepath.Join(e.s.cfg.Prefix, "certs")
	_ = os.MkdirAll(dir, 0o755)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "EasyCore ePDG CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kb, _ := x509.MarshalECPrivateKey(k)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	_ = os.WriteFile(filepath.Join(dir, "ca.crt"), certPEM, 0o644)
	_ = os.WriteFile(filepath.Join(dir, "ca.key"), keyPEM, 0o600)
	// a bundle that also holds a key still gives only the certificate
	_ = os.WriteFile(filepath.Join(dir, "epdg.crt"), append(append([]byte{}, keyPEM...), certPEM...), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "epdg.key"), keyPEM, 0o600)
	for _, f := range []string{"ca.crt", "epdg.crt"} {
		c, b := e.do(t, "GET", "/api/v1/certs/"+f+"/pem", tok, nil)
		if c != 200 || string(b) != string(certPEM) || strings.Contains(string(b), "PRIVATE") {
			t.Fatalf("%s: %d %s", f, c, b)
		}
	}
	for _, f := range []string{"ca.key", "epdg.key", "..%2Fsite.env", "api.crt", "nope.crt"} {
		if c, b := e.do(t, "GET", "/api/v1/certs/"+f+"/pem", tok, nil); c != 404 || strings.Contains(string(b), "PRIVATE") {
			t.Fatalf("%s: %d %s", f, c, b)
		}
	}
	if c, _ := e.do(t, "GET", "/api/v1/certs/ca.crt/pem", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
}

// ---- the mode switch

func ownerProduct(t *testing.T, e *env, product string) {
	t.Helper()
	b, err := os.ReadFile(e.s.cfg.ownerFile())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["product"] = product
	nb, _ := json.Marshal(m)
	if err := os.WriteFile(e.s.cfg.ownerFile(), nb, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestModeSwitchNeedsAManager(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.pairSite(t)
	ownerProduct(t, e, "easyopen5gs")
	c, b := e.do(t, "POST", "/api/v1/ha/mode", tok, map[string]any{"mode": "dual-active", "confirm": true})
	if c != 409 || !strings.Contains(string(b), "ha.mode_needs_manager") {
		t.Fatalf("%d %s", c, b)
	}
}

func TestModeSwitchToDualActiveOnTheStandby(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.pairSite(t)
	e.run.answer["easycore-ha status -json"] = `{"role":"standby"}`
	e.run.answer["systemctl show -p LoadState --value epdg-serve.service"] = "loaded\n"
	e.run.answer["easycore-ha version"] = "easycore-ha v0.6.0-aa.2\n"
	in := map[string]any{"mode": "dual-active", "confirm": true, "values": map[string]string{"S2B_SOURCE": "node", "SWM_IDENTITY": "node", "SWU_BUCKETS": "203.0.113.10 203.0.113.14 203.0.113.15 203.0.113.16"}}
	if c, _ := e.do(t, "POST", "/api/v1/ha/mode", tok, map[string]any{"mode": "dual-active"}); c != 422 {
		t.Fatalf("no confirm: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/ha/mode", tok, map[string]any{"mode": "dual-active", "confirm": true}); c != 422 {
		t.Fatalf("no buckets: %d", c) // the site would be invalid
	}
	if c, _ := e.do(t, "POST", "/api/v1/ha/mode", tok, map[string]any{"mode": "dual-active", "confirm": true, "values": map[string]string{"MCC": "999"}}); c != 422 {
		t.Fatalf("a key outside the switch: %d", c)
	}
	c, b := e.do(t, "POST", "/api/v1/ha/mode", tok, in)
	if c != 202 {
		t.Fatalf("%d %s", c, b)
	}
	var a struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal(b, &a)
	j := waitJob(t, e, tok, a.JobID)
	if j.State != JobDone {
		t.Fatalf("%s %s %v", j.State, j.Error, j.Log)
	}
	site, _ := e.s.readSite()
	if site["EPDG_MODE"] != "dual-active" || site["SWU_BUCKETS"] != "203.0.113.10 203.0.113.14 203.0.113.15 203.0.113.16" {
		t.Fatalf("site: %v", site)
	}
	for _, want := range []string{"network.sh --site", "install.sh --site", "pair.sh --site " + e.s.cfg.Site + " render", "systemctl restart easycore-ha.service"} {
		if !e.run.ran(want) {
			t.Errorf("did not run %q", want)
		}
	}
	if !e.auditHas(t, "ha.mode") {
		t.Error("not audited")
	}
	// the same call again is a no-op that still succeeds (idempotent)
	c, b = e.do(t, "POST", "/api/v1/ha/mode", tok, in)
	_ = json.Unmarshal(b, &a)
	if j := waitJob(t, e, tok, a.JobID); c != 202 || j.State != JobDone {
		t.Fatalf("again: %d %s %s", c, j.State, j.Error)
	}
}

func TestModeSwitchRefusesOnTheActiveNodeBothWays(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.pairSite(t, dualSite...)
	e.run.answer["easycore-ha status -json"] = `{"role":"active"}`
	e.run.answer["systemctl show -p LoadState --value epdg-serve.service"] = "loaded\n"
	e.run.answer["easycore-ha version"] = "easycore-ha v0.6.0-aa.2\n"
	for _, mode := range []string{"active-standby", "dual-active"} {
		c, body := e.do(t, "POST", "/api/v1/ha/mode", tok, map[string]any{"mode": mode, "confirm": true})
		var a struct {
			JobID string `json:"job_id"`
		}
		_ = json.Unmarshal(body, &a)
		j := waitJob(t, e, tok, a.JobID)
		if c != 202 || j.State != JobFailed || !strings.Contains(j.Error, "Make Active") || e.run.ran("buckets retire") || e.run.ran("systemctl restart easycore-ha.service") {
			t.Fatalf("%s: %d %s %s", mode, c, j.State, j.Error)
		}
	}
	site, _ := e.s.readSite()
	if site["EPDG_MODE"] != "dual-active" {
		t.Fatalf("a refused switch changed the site: %v", site)
	}
}

func TestModeSwitchRefusesWithoutDualActiveSupportAndHoldsBackBucketHolders(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.pairSite(t, dualSite...)
	e.run.answer["easycore-ha status -json"] = `{"role":"standby"}`
	e.run.answer["easycore-ha buckets retire -json"] = `{"accepted":true,"reason":"retired"}`
	// back to active-standby while this node holds buckets: refused, with the way out
	e.run.answer["easycore-ha buckets -json"] = bucketsJSON
	e.run.answer["easycore-ha version"] = "easycore-ha v0.6.0-aa.2\n"
	run := func(in map[string]any) Job {
		c, b := e.do(t, "POST", "/api/v1/ha/mode", tok, in)
		if c != 202 {
			t.Fatalf("%d %s", c, b)
		}
		var a struct {
			JobID string `json:"job_id"`
		}
		_ = json.Unmarshal(b, &a)
		return waitJob(t, e, tok, a.JobID)
	}
	if j := run(map[string]any{"mode": "active-standby", "confirm": true}); j.State != JobFailed || !strings.Contains(j.Error, "drain") || e.run.ran("buckets retire") {
		t.Fatalf("holder: %s %s", j.State, j.Error)
	}
	site, _ := e.s.readSite()
	if site["EPDG_MODE"] != "dual-active" {
		t.Fatalf("the refused switch changed the site: %v", site)
	}
	// retire refused (calls): the site stays dual-active and nothing is rendered or restarted
	e.run.answer["easycore-ha buckets -json"] = strings.ReplaceAll(bucketsJSON, `"holder":"a"`, `"holder":"b"`)
	e.run.answer["easycore-ha buckets retire -json"] = `{"accepted":false,"reason":"calls on 203.0.113.14"}`
	if j := run(map[string]any{"mode": "active-standby", "confirm": true}); j.State != JobFailed || !strings.Contains(j.Error, "calls on 203.0.113.14") || e.run.ran("systemctl restart easycore-ha.service") {
		t.Fatalf("retire refused: %s %s", j.State, j.Error)
	}
	if site, _ = e.s.readSite(); site["EPDG_MODE"] != "dual-active" {
		t.Fatalf("site: %v", site)
	}
	// a node that holds nothing may go back: retire first, then site, render, restart
	e.run.answer["easycore-ha buckets retire -json"] = `{"accepted":true,"reason":"retired"}`
	if j := run(map[string]any{"mode": "active-standby", "confirm": true}); j.State != JobDone {
		t.Fatalf("empty node: %s %s %v", j.State, j.Error, j.Log)
	}
	if site, _ = e.s.readSite(); site["EPDG_MODE"] != "active-standby" {
		t.Fatalf("site: %v", site)
	}
	if !e.run.ran("easycore-ha buckets retire -json") || e.run.ran("buckets retire -json -force") {
		t.Fatal("retire not run, or forced without force")
	}
}

func TestModeSwitchForceRetiresWithForce(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.pairSite(t, dualSite...)
	e.run.answer["easycore-ha status -json"] = `{"role":"standby"}`
	e.run.answer["easycore-ha buckets -json"] = bucketsJSON
	e.run.answer["easycore-ha buckets retire -json -force"] = `{"accepted":true,"reason":"retired"}`
	c, b := e.do(t, "POST", "/api/v1/ha/mode", tok, map[string]any{"mode": "active-standby", "confirm": true, "force": true})
	var a struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal(b, &a)
	j := waitJob(t, e, tok, a.JobID)
	if c != 202 || j.State != JobDone || !e.run.ran("easycore-ha buckets retire -json -force") || !e.run.ran("systemctl restart easycore-ha.service") {
		t.Fatalf("%d %s %s %v", c, j.State, j.Error, j.Log)
	}
}

func TestHAVersionAtLeastAA2(t *testing.T) {
	for v, want := range map[string]bool{"easycore-ha v0.6.0-aa.2\n": true, "easycore-ha v0.6.0-aa.10": true, "v0.6.0": true, "easycore-ha v0.6.1": true, "v1.0.0": true,
		"easycore-ha v0.6.0-aa.1": false, "easycore-ha v0.5.7": false, "": false, "garbage": false, "v0.6.0-rc.1": false, "v0.6.0-aa.2+dirty": true} {
		if got := haVersionAtLeastAA2(v); got != want {
			t.Errorf("%q: %v", v, got)
		}
	}
}

// ---- the site model

func TestSiteModelValidatesTheBuckets(t *testing.T) {
	base := map[string]string{"EPDG_IP": "203.0.113.10", "AAA_IP": "203.0.113.11", "PGW_GTPC_IP": "198.51.100.37", "MCC": "001", "MNC": "01", "XDP_IF": "ens19",
		"NODE_ID": "a", "MGMT_IP": "192.0.2.101", "TRANSIT_IP": "192.0.2.11", "NODE_LOOPBACK": "203.0.113.12", "LINK_IP": "203.0.113.1", "UPSTREAM_RID": "192.0.2.1",
		"PEER_NODE_NAME": "epdg-b", "PEER_MGMT_IP": "192.0.2.102", "PEER_TRANSIT_IP": "192.0.2.12", "PEER_LOOPBACK": "203.0.113.13", "PEER_LINK_IP": "203.0.113.2",
		"S2B_SOURCE": "node", "SWM_IDENTITY": "node", "EPDG_MODE": "dual-active", "SWU_BUCKETS": "203.0.113.10 203.0.113.14 203.0.113.15 203.0.113.16"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	if errs := validateSite(base); len(errs) != 0 {
		t.Fatalf("the good site: %v", errs)
	}
	for name, vals := range map[string]map[string]string{
		"odd":             with("SWU_BUCKETS", "203.0.113.10 203.0.113.14 203.0.113.15"),
		"one":             with("SWU_BUCKETS", "203.0.113.10"),
		"first not IP":    with("SWU_BUCKETS", "203.0.113.14 203.0.113.10"),
		"aaa":             with("SWU_BUCKETS", "203.0.113.10 203.0.113.11"),
		"twice":           with("SWU_BUCKETS", "203.0.113.10 203.0.113.14 203.0.113.14 203.0.113.15"),
		"preferred len":   with("SWU_PREFERRED", "a b"),
		"preferred alone": with("SWU_BUCKETS", "", "EPDG_MODE", "active-standby", "SWU_PREFERRED", "a b"),
		"no buckets":      with("SWU_BUCKETS", ""),
		"s2b service":     with("S2B_SOURCE", "service"),
		"swm shared":      with("SWM_IDENTITY", "shared"),
		"single node":     with("NODE_ID", ""),
	} {
		if errs := validateSite(vals); len(errs) == 0 {
			t.Errorf("%s was accepted", name)
		}
	}
	// active-standby with buckets is fine (they only widen IKE)
	if errs := validateSite(with("EPDG_MODE", "active-standby")); len(errs) != 0 {
		t.Errorf("active-standby with buckets: %v", errs)
	}
	for _, k := range []string{"EPDG_MODE", "SWU_BUCKETS", "SWU_PREFERRED"} {
		f := fieldByKey[k]
		if f.Key == "" || f.Label == "" || f.Help == "" {
			t.Errorf("%s has no catalogue entry or help", k)
		}
	}
	if validateValue(fieldByKey["EPDG_MODE"], "active-active") == nil || validateValue(fieldByKey["SWU_PREFERRED"], "a c") == nil || validateValue(fieldByKey["SWU_BUCKETS"], "203.0.113.10 x") == nil {
		t.Error("a bad value was accepted")
	}
	if !fieldByKey["SWU_BUCKETS"].Network || !fieldByKey["EPDG_MODE"].Network {
		t.Error("mode and buckets change the network files (swu links)")
	}
}

func TestSiteKeysMatchTheKitsLibSh(t *testing.T) {
	b, err := os.ReadFile("../../../deploy/lib.sh")
	if err != nil {
		t.Skip("no kit checkout")
	}
	for _, f := range Fields {
		if !strings.Contains(string(b), " "+f.Key) && !strings.Contains(string(b), "\n"+f.Key) && !strings.Contains(string(b), f.Key+"\"") {
			t.Errorf("%s is in the model but not in deploy/lib.sh SITE_KEYS", f.Key)
		}
	}
}

func TestManagedFilesCoverTheNewKitFiles(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{filepath.Join(e.s.cfg.Prefix, "compose.aa.yml"), "/etc/systemd/network/10-swu3.netdev", "/etc/systemd/network/10-swu3.network", "/etc/systemd/system/epdg-serve.service", "/etc/systemd/system/epdgserve.slice"} {
		if _, ok := e.s.classify(p); !ok {
			t.Errorf("%s is not a managed file (a hand edit would go unseen)", p)
		}
	}
	if !contains(kitUnits, "epdg-serve.service") {
		t.Error("epdg-serve.service is not one of the kit's units")
	}
}

// ---- load balancing: live apply, events, the active-standby answer

func TestOnlyTheBalancingKeysApplyLiveWithAReload(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.pairSite(t, dualSite...)
	e.run.answer["easycore-ha buckets reload"] = okAnswer
	apply := func() (int, Job) {
		c, b := e.do(t, "POST", "/api/v1/settings/apply", tok, applyIn{})
		var a struct {
			JobID string `json:"job_id"`
			Live  bool   `json:"live"`
		}
		_ = json.Unmarshal(b, &a)
		if c != 202 {
			t.Fatalf("apply %d %s", c, b)
		}
		return map[bool]int{true: 1, false: 0}[a.Live], waitJob(t, e, tok, a.JobID)
	}
	// the first apply is a full one (nothing was applied before); it records the site file as applied
	if live, j := apply(); live != 0 || j.State != JobDone {
		t.Fatalf("first apply: live %d %s %s", live, j.State, j.Error)
	}
	put := func(v map[string]string) {
		if c, b := e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: v, AcceptHandEdits: true}); c != 200 {
			t.Fatalf("put %v: %d %s", v, c, b)
		}
	}
	e.run.mu.Lock()
	e.run.calls = nil
	e.run.mu.Unlock()
	put(map[string]string{"SWU_WEIGHT_A": "75", "SWU_WEIGHT_B": "25", "BUCKET_HOLD_DOWN": "30m", "SWU_PREFERRED": ""})
	live, j := apply()
	if live != 1 || j.State != JobDone || j.Result["live"] != true {
		t.Fatalf("live apply: live %d %s %s %v", live, j.State, j.Error, j.Log)
	}
	if !e.run.ran("pair.sh --site "+e.s.cfg.Site+" render") || !e.run.ran("easycore-ha buckets reload -json") {
		t.Fatal("no render and reload")
	}
	for _, no := range []string{"network.sh", "install.sh", "serve restart", "systemctl restart", "easycore-ha.service"} {
		if e.run.ran(no) {
			t.Errorf("a live apply ran %s", no)
		}
	}
	// the same again: nothing differs from what was applied, so it is the ordinary path
	if live, _ := apply(); live != 0 {
		t.Error("an apply with no change was live")
	}
	// a balancing key together with another key is the ordinary apply
	put(map[string]string{"SWU_WEIGHT_A": "60", "MNC": "02"})
	if live, _ := apply(); live != 0 {
		t.Error("a mixed change was live")
	}
	// a refused reload fails the job
	put(map[string]string{"CALL_QUIET_SEC": "45"})
	e.run.answer["easycore-ha buckets reload"] = `{"accepted":false,"reason":"bad weights"}`
	if live, j := apply(); live != 1 || j.State != JobFailed || !strings.Contains(j.Error, "bad weights") {
		t.Fatalf("refused reload: live %d %s %s", live, j.State, j.Error)
	}
}

func TestEventFeedsAreForwardedUnchanged(t *testing.T) {
	d, base := newFakeDaemon(t)
	e := newEnvWith(t, nil, func(c *Config) { c.AdminBase = base })
	tok := e.claim(t)
	// the controller's feed
	const feed = `{"boot_id":"b1","next":8,"events":[{"seq":7,"at":"2026-12-28T10:00:00Z","type":"bucket_move","from":"a","to":"b","reason":"drain","released":3,"skipped_calls":[],"duration_ms":2100}]}`
	e.run.answer["easycore-ha buckets events"] = feed
	c, b := e.do(t, "GET", "/api/v1/buckets/events?after=5&limit=100", tok, nil)
	if c != 200 || !strings.Contains(string(b), `"type":"bucket_move"`) || !strings.Contains(string(b), `"boot_id":"b1"`) {
		t.Fatalf("%d %s", c, b)
	}
	if !e.run.ran("easycore-ha buckets events -after 5 -limit 100 -json") {
		t.Error("the CLI line")
	}
	e.do(t, "GET", "/api/v1/buckets/events", tok, nil)
	if !e.run.ran("easycore-ha buckets events -json") {
		t.Error("no query: the CLI line")
	}
	for _, q := range []string{"after=x", "limit=0", "limit=99999", "after=-1"} {
		if c, _ := e.do(t, "GET", "/api/v1/buckets/events?"+q, tok, nil); c != 422 {
			t.Errorf("%s: %d", q, c)
		}
	}
	// the daemon's feed: a proxy of GET /api/v1/events, JSON as it is. The fake daemon answers 404 for it, so teach it
	if c, _ := e.do(t, "GET", "/api/v1/epdg/events?after=3&limit=50", tok, nil); c != 404 {
		t.Errorf("a daemon without the feed: %d", c)
	}
	if d.reqs[len(d.reqs)-1] != "GET /api/v1/events?after=3&limit=50" {
		t.Errorf("proxied as %v", d.reqs)
	}
	if c, _ := e.do(t, "GET", "/api/v1/epdg/events?limit=x", tok, nil); c != 422 {
		t.Errorf("bad limit: %d", c)
	}
	if c, _ := e.do(t, "GET", "/api/v1/epdg/events", "", nil); c != 401 {
		t.Errorf("no token: %d", c)
	}
	if e.auditHas(t, "buckets.events") || e.auditHas(t, "epdg.events") {
		t.Error("reads are not audited")
	}
}

func TestEventProxyPassesTheDaemonJSON(t *testing.T) {
	const feed = `{"boot_id":"x","next":3,"events":[{"seq":2,"type":"call_start","imsi":"001010000000001","ebi":6,"qci":1}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/events" {
			w.WriteHeader(404)
			return
		}
		_, _ = io.WriteString(w, feed)
	}))
	defer srv.Close()
	e := newEnvWith(t, nil, func(c *Config) { c.AdminBase = srv.URL })
	tok := e.claim(t)
	c, b := e.do(t, "GET", "/api/v1/epdg/events?after=1", tok, nil)
	if c != 200 || strings.TrimSpace(string(b)) != feed {
		t.Fatalf("%d %s", c, b)
	}
}

func TestBucketsOnAnActiveStandbyNodeIsTheModeOnly(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	// the controller prints it
	e.run.answer["easycore-ha buckets -json"] = `{"mode":"active-standby"}`
	c, b := e.do(t, "GET", "/api/v1/buckets", tok, nil)
	if c != 200 || strings.TrimSpace(string(b)) != `{"mode":"active-standby"}` {
		t.Fatalf("%d %s", c, b)
	}
	// an older controller that does not know the command: the kit answers the same
	delete(e.run.answer, "easycore-ha buckets -json")
	c, b = e.do(t, "GET", "/api/v1/buckets", tok, nil)
	if c != 200 || !strings.Contains(string(b), `"mode":"active-standby"`) {
		t.Fatalf("fallback: %d %s", c, b)
	}
}

func TestBalancingKeysAreValidated(t *testing.T) {
	for k, bad := range map[string][]string{"SWU_WEIGHT_A": {"101", "-1", "x"}, "SWU_WEIGHT_B": {"101"}, "BUCKET_AUTO_HANDBACK": {"maybe"},
		"BUCKET_HOLD_DOWN": {"30s", "0m", "25h", "1500m", "10", "m"}, "BUCKET_MAX_MOVES": {"0", "101"}, "CALL_QUIET_SEC": {"0", "3601"}, "CALL_RTP_BPS": {"0", "10000001"}} {
		for _, v := range bad {
			if validateValue(fieldByKey[k], v) == nil {
				t.Errorf("%s=%q was accepted", k, v)
			}
		}
	}
	for k, good := range map[string][]string{"SWU_WEIGHT_A": {"0", "50", "100"}, "BUCKET_AUTO_HANDBACK": {"on", "off"}, "BUCKET_HOLD_DOWN": {"1m", "10m", "1440m", "24h", "2h"},
		"BUCKET_MAX_MOVES": {"1", "6", "100"}, "CALL_QUIET_SEC": {"1", "30", "3600"}, "CALL_RTP_BPS": {"1", "8000", "10000000"}} {
		for _, v := range good {
			if err := validateValue(fieldByKey[k], v); err != nil {
				t.Errorf("%s=%q: %v", k, v, err)
			}
		}
	}
	site := map[string]string{"SWU_WEIGHT_A": "0", "SWU_WEIGHT_B": "0", "EPDG_IP": "203.0.113.10", "AAA_IP": "203.0.113.11", "PGW_GTPC_IP": "198.51.100.37", "MCC": "001", "MNC": "01", "XDP_IF": "ens19"}
	found := false
	for _, e := range validateSite(site) {
		found = found || strings.Contains(e, "must not both be 0")
	}
	if !found {
		t.Error("both weights 0 was accepted")
	}
	for _, k := range []string{"SWU_WEIGHT_A", "SWU_WEIGHT_B", "BUCKET_AUTO_HANDBACK", "BUCKET_HOLD_DOWN", "BUCKET_MAX_MOVES", "CALL_QUIET_SEC", "CALL_RTP_BPS"} {
		f := fieldByKey[k]
		if f.Help == "" || f.Label == "" || f.Default == "" || f.Network {
			t.Errorf("%s: catalogue entry %+v", k, f)
		}
	}
}

func TestTheFirewallBaseKeepsSWmOpenFromTheNodeLoopbacks(t *testing.T) {
	e := newEnv(t)
	e.pairSite(t, dualSite...)
	open := false
	for _, r := range e.s.firewallBase() {
		if r.Proto == "tcp" && len(r.Ports) == 1 && r.Ports[0] == "3868" && !r.Management {
			open = true
		}
	}
	if !open {
		t.Error("TCP 3868 (SWm, the AAA's Diameter) is not open to every source in the base rules")
	}
	// the bucket manager's peer channel: UDP 7847, from the two pair-link addresses only, in dual-active only
	chan7847 := func() *oscfg.BaseRule {
		for _, r := range e.s.firewallBase() {
			if r.Proto == "udp" && len(r.Ports) == 1 && r.Ports[0] == "7847" {
				return &r
			}
		}
		return nil
	}
	r := chan7847()
	if r == nil || len(r.From) != 2 || r.From[0] != "203.0.113.1/32" || r.From[1] != "203.0.113.2/32" || r.Management {
		t.Errorf("the peer channel rule: %+v", r)
	}
	e2 := newEnv(t)
	e2.pairSite(t)
	for _, b := range e2.s.firewallBase() {
		if b.Proto == "udp" && len(b.Ports) == 1 && b.Ports[0] == "7847" {
			t.Error("active-standby opens the bucket channel")
		}
	}
}

// The new files make the controller run a drained restart of the serving daemon right after the upgrade; it refuses
// the undrain as busy meanwhile: the undrain is asked again until it is taken (the lab, 2026-12-30).
func TestUpgradeUndrainWaitsForABusyController(t *testing.T) {
	defer func(r, w time.Duration) { undrainRetry, undrainWait = r, w }(undrainRetry, undrainWait)
	undrainRetry, undrainWait = time.Millisecond, time.Minute
	e := newEnv(t)
	e.claim(t)
	e.pairSite(t, dualSite...)
	jc := &JobCtx{m: e.s.jobs, j: &Job{ID: "x"}}
	e.s.jobs.byID["x"] = jc.j
	e.run.answer["easycore-ha bucket drain -node a -json"] = okAnswer
	busy := `{"accepted":false,"reason":"busy: restart (files changed) in progress"}`
	e.run.queue = map[string][]string{"easycore-ha bucket undrain -node a -json": {busy, busy}}
	e.run.answer["easycore-ha bucket undrain -node a -json"] = okAnswer
	if err := e.s.withDrain(context.Background(), jc, upgradeIn{}, true, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if n := e.ranCount("bucket undrain"); n != 3 {
		t.Fatalf("undrain asked %d times, want 3", n)
	}
	// any other refusal ends it at once
	e.run.queue = map[string][]string{"easycore-ha bucket undrain -node a -json": {`{"accepted":false,"reason":"not dual-active"}`}}
	before := e.ranCount("bucket undrain")
	if err := e.s.withDrain(context.Background(), jc, upgradeIn{}, true, func() error { return nil }); err == nil ||
		!strings.Contains(err.Error(), "not dual-active") || e.ranCount("bucket undrain") != before+1 {
		t.Fatalf("other refusal: %v", err)
	}
}

// A network change that restarts FRR on a dual-active node (BFD turned on, a timer) drains the node first, so the
// peer never takes its buckets as unrouted while the OSPF adjacency is down, and hands them back after.
func TestApplyNetworkChangeDrainsADualActiveNode(t *testing.T) {
	defer func(r, w time.Duration) { handBackRetry, handBackWait = r, w }(handBackRetry, handBackWait)
	handBackRetry, handBackWait = time.Millisecond, time.Minute
	apply := func(e *env, tok string, in applyIn) Job {
		t.Helper()
		c, b := e.do(t, "POST", "/api/v1/settings/apply", tok, in)
		var a struct {
			JobID string `json:"job_id"`
		}
		_ = json.Unmarshal(b, &a)
		if c != 202 {
			t.Fatalf("apply: %d %s", c, b)
		}
		return waitJob(t, e, tok, a.JobID)
	}
	setup := func(dryOut string) (*env, string) {
		e := newEnv(t)
		tok := e.claim(t)
		e.pairSite(t, dualSite...)
		e.run.answer["easycore-ha status -json"] = `{"role":"active"}`
		e.run.answer[e.s.cfg.deploy("network.sh")+" --site "+e.s.cfg.Site+" --ha --dry-run"] = dryOut
		e.run.answer["easycore-ha bucket drain -node a"] = okAnswer
		e.run.answer["easycore-ha bucket undrain -node a -json"] = okAnswer
		return e, tok
	}
	order := func(e *env, subs ...string) bool {
		e.run.mu.Lock()
		defer e.run.mu.Unlock()
		i := 0
		for _, c := range e.run.calls {
			if i < len(subs) && strings.Contains(c.Name+" "+strings.Join(c.Args, " "), subs[i]) {
				i++
			}
		}
		return i == len(subs)
	}

	// frr.conf differs: drain, network.sh, undrain, then the hand-back (refused once while OSPF comes back)
	e, tok := setup("same: /etc/systemd/network/20-ens19.network\ndiffers: /etc/frr/frr.conf\n  -x\n  +y\n")
	e.run.queue = map[string][]string{"easycore-ha bucket handback -json": {`{"accepted":false,"reason":"not serving yet"}`}}
	e.run.answer["easycore-ha bucket handback -json"] = okAnswer
	j := apply(e, tok, applyIn{Network: true, ConfirmNetwork: boolp(false)})
	if j.State != JobDone || !order(e, "bucket drain -node a -json", "network.sh --site", "bucket undrain -node a", "bucket handback", "bucket handback", "install.sh --site") {
		t.Fatalf("drained apply: %s %s %v", j.State, j.Error, j.Log)
	}
	if e.ran("bucket drain -node a -force") {
		t.Fatal("drained with force unasked")
	}

	// nothing changes: no drain
	e, tok = setup("same: /etc/frr/frr.conf\n")
	if j := apply(e, tok, applyIn{Network: true, ConfirmNetwork: boolp(false)}); j.State != JobDone || e.ran("bucket drain") || !e.ran("network.sh --site") {
		t.Fatalf("no change: %s %s", j.State, j.Error)
	}

	// calls up: the drain is refused, network.sh does not run, the job fails; force drains anyway
	e, tok = setup("differs: /etc/frr/frr.conf\n")
	e.run.answer["easycore-ha bucket drain -node a"] = `{"accepted":false,"reason":"calls are up on 203.0.113.14"}`
	j = apply(e, tok, applyIn{Network: true, ConfirmNetwork: boolp(false)})
	if j.State != JobFailed || !strings.Contains(j.Error, "calls are up") || e.ranCount("network.sh --site "+e.s.cfg.Site+" --ha") != 1 {
		t.Fatalf("refused drain: %s %s (network.sh runs %d)", j.State, j.Error, e.ranCount("network.sh --site "+e.s.cfg.Site+" --ha"))
	}
	e.run.answer["easycore-ha bucket drain -node a"] = okAnswer
	e.run.answer["easycore-ha bucket handback -json"] = okAnswer
	if j := apply(e, tok, applyIn{Network: true, Force: true, ConfirmNetwork: boolp(false)}); j.State != JobDone || !e.ran("bucket drain -node a -force -json") {
		t.Fatalf("force: %s %s", j.State, j.Error)
	}

	// active-standby: never drains
	e2 := newEnv(t)
	tok2 := e2.claim(t)
	e2.pairSite(t)
	e2.run.answer["easycore-ha status -json"] = `{"role":"active"}`
	if j := apply(e2, tok2, applyIn{Network: true, ConfirmNetwork: boolp(false)}); j.State != JobDone || e2.ran("--dry-run") || e2.ran("bucket drain") {
		t.Fatalf("active-standby: %s %s", j.State, j.Error)
	}
}

func TestUpgradeRestartsAStaleDaemonWhileDrained(t *testing.T) {
	e := newEnv(t)
	e.claim(t)
	e.pairSite(t, dualSite...)
	jc := &JobCtx{m: e.s.jobs, j: &Job{ID: "x"}}
	e.s.jobs.byID["x"] = jc.j
	if err := os.MkdirAll(e.s.cfg.Prefix, 0o755); err != nil {
		t.Fatal(err)
	}
	compose := filepath.Join(e.s.cfg.Prefix, "compose.yml")
	if err := os.WriteFile(compose, []byte("services:\n  epdg:\n    image: easycore-epdg:new000000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.run.answer["easycore-ha serve restart"] = okAnswer
	// the daemon runs the old image: the controller restarts it on this node
	e.run.answer["docker ps"] = `{"Names":"epdg-aaa-1","Image":"easycore-epdg-aaa:x","State":"running"}` + "\n" + `{"Names":"epdg-epdg-1","Image":"easycore-epdg:old000000000","State":"running"}`
	if err := e.s.restartStaleServing(context.Background(), jc, false); err != nil || !e.run.ran("easycore-ha serve restart -node a -json") {
		t.Fatalf("stale: %v", err)
	}
	// already on the new image, or active-standby: no restart
	n := e.ranCount("serve restart")
	e.run.answer["docker ps"] = `{"Names":"epdg-epdg-1","Image":"easycore-epdg:new000000000","State":"running"}`
	if err := e.s.restartStaleServing(context.Background(), jc, false); err != nil || e.ranCount("serve restart") != n {
		t.Fatalf("current: %v", err)
	}
	e2 := newEnv(t)
	e2.claim(t)
	e2.pairSite(t)
	e2.run.answer["docker ps"] = `{"Names":"epdg-epdg-1","Image":"easycore-epdg:old000000000","State":"running"}`
	if err := e2.s.restartStaleServing(context.Background(), jc, false); err != nil || e2.ranCount("serve restart") != 0 {
		t.Fatalf("active-standby: %v", err)
	}
	// a refused restart fails the upgrade (the node stays drained)
	e.run.answer["docker ps"] = `{"Names":"epdg-epdg-1","Image":"easycore-epdg:old000000000","State":"running"}`
	e.run.answer["easycore-ha serve restart"] = `{"accepted":false,"reason":"busy"}`
	if err := e.s.restartStaleServing(context.Background(), jc, false); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("refused: %v", err)
	}
}

func TestAnUpgradeInsideAnEarlierDrainLeavesTheNodeDrained(t *testing.T) {
	e := newEnv(t)
	e.claim(t)
	e.pairSite(t, dualSite...)
	jc := &JobCtx{m: e.s.jobs, j: &Job{ID: "x"}}
	e.s.jobs.byID["x"] = jc.j
	// EasyManager drained node a before it asked for the upgrade
	e.run.answer["easycore-ha buckets -json"] = `{"serving":{"a":{"draining":true},"b":{"draining":false}}}`
	ran := false
	if err := e.s.withDrain(context.Background(), jc, upgradeIn{}, true, func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("upgrade: %v %v", err, ran)
	}
	if e.ranCount("bucket drain") != 0 || e.ranCount("bucket undrain") != 0 {
		t.Fatalf("the job drained or undrained a node someone else drained: %v", e.run.calls)
	}
}
