package mgmt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls []Cmd
	// answer maps "name arg0 arg1.." prefixes to output
	answer map[string]string
	// queue: outputs given once each, in order, before answer (the same prefix match)
	queue map[string][]string
	fail  map[string]bool
}

func (f *fakeRunner) Run(ctx context.Context, c Cmd) (Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	key := c.Name + " " + strings.Join(c.Args, " ")
	f.mu.Lock()
	for p, q := range f.queue {
		if strings.HasPrefix(key, p) && len(q) > 0 {
			f.queue[p] = q[1:]
			f.mu.Unlock()
			if c.Out != nil {
				_, _ = io.WriteString(c.Out, q[0])
			}
			return Result{Output: q[0]}, nil
		}
	}
	var out string
	var found, failed bool
	for p, o := range f.answer {
		if strings.HasPrefix(key, p) {
			out, found, failed = o, true, f.fail[p]
			break
		}
	}
	f.mu.Unlock()
	if !found {
		return Result{}, nil
	}
	if c.Out != nil {
		_, _ = io.WriteString(c.Out, out)
	}
	if failed {
		return Result{Output: out, ExitCode: 1}, os.ErrInvalid
	}
	return Result{Output: out}, nil
}

// set changes an answer while jobs may be running.
func (f *fakeRunner) set(prefix, out string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer[prefix] = out
}

func (f *fakeRunner) ran(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c.Name+" "+strings.Join(c.Args, " "), sub) {
			return true
		}
	}
	return false
}

func selfSigned(t *testing.T, dir string) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "epdg-api"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kb, _ := x509.MarshalECPrivateKey(k)
	_ = os.MkdirAll(filepath.Join(dir, "tls"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "tls", "api.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "tls", "api.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	c, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls", "api.crt"), filepath.Join(dir, "tls", "api.key"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const siteText = `# site
EPDG_IP=203.0.113.10
AAA_IP=203.0.113.11
PGW_GTPC_IP=198.51.100.37
MCC=001
MNC=01
XDP_IF=ens19
NODE_NAME=epdg-a
TRANSIT_IF=ens19
TRANSIT_IP=192.0.2.11
TRANSIT_GW=192.0.2.1
`

type env struct {
	s   *Server
	ts  *httptest.Server
	run *fakeRunner
	dir string
	cl  *http.Client
}

func newEnv(t *testing.T) *env { return newEnvWith(t, nil) }

// newEnvWith is newEnv with a runner of the test's own (nil: the fake one). tweak changes the config before the server is made.
func newEnvWith(t *testing.T, real Runner, tweak ...func(*Config)) *env {
	t.Helper()
	dir := relTempDir(t)
	cert := selfSigned(t, filepath.Join(dir, "etc"))
	run := &fakeRunner{answer: map[string]string{}, fail: map[string]bool{}}
	cfg := Config{Kit: filepath.Join(dir, "kit"), Etc: filepath.Join(dir, "etc"), State: filepath.Join(dir, "state"), Prefix: filepath.Join(dir, "opt"),
		Site: filepath.Join(dir, "site.env"), AuditLog: filepath.Join(dir, "audit.jsonl"), ConfirmWindow: 300 * time.Millisecond,
		LocalSock: filepath.Join(dir, "run", "local.sock"), HAControl: filepath.Join(dir, "run", "control.sock"), HAPairKey: filepath.Join(dir, "ha", "pair.key")}
	for _, f := range tweak {
		f(&cfg)
	}
	if err := os.WriteFile(cfg.Site, []byte(siteText), 0o644); err != nil {
		t.Fatal(err)
	}
	var r Runner = run
	if real != nil {
		r = real
	}
	s := New(cfg, r, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	// jobs write their files under the state directory: let them finish before the directory is removed
	t.Cleanup(func() {
		s.netMu.Lock()
		if s.pend != nil && s.pend.timer != nil {
			s.pend.timer.Stop()
		}
		s.netMu.Unlock()
		for i := 0; i < 300; i++ {
			busy := false
			for _, j := range s.jobs.List() {
				busy = busy || j.State == JobQueued || j.State == JobRunning
			}
			if !busy {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	s.cfg.Listen = strings.TrimPrefix(ts.URL, "https://")
	return &env{s: s, ts: ts, run: run, dir: dir, cl: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}}
}

func (e *env) do(t *testing.T, method, path, token string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// claim runs the real owner claim (EasyCore-HA ownerclaim client) against the server.
func (e *env) claim(t *testing.T) string {
	t.Helper()
	code, _, err := e.s.MakeCode()
	if err != nil {
		t.Fatal(err)
	}
	cl, err := Spec.NewClient(code, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cl.Claim(context.Background(), coreInfo(), ownerIn())
	if err != nil {
		t.Fatal(err)
	}
	return res.Token
}

func TestClaimThenOwnerOnly(t *testing.T) {
	e := newEnv(t)
	if c, _ := e.do(t, "GET", "/api/v1/status", "", nil); c != 401 {
		t.Fatalf("status before a claim: %d", c)
	}
	tok := e.claim(t)
	if !strings.HasPrefix(tok, "eepdg_") {
		t.Fatalf("token %q", tok)
	}
	if c, _ := e.do(t, "GET", "/api/v1/status", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	if c, _ := e.do(t, "GET", "/api/v1/status", "eepdg_wrong", nil); c != 401 {
		t.Fatalf("wrong token: %d", c)
	}
	if c, b := e.do(t, "GET", "/api/v1/status", tok, nil); c != 200 || !strings.Contains(string(b), `"manager_name":"test-manager"`) {
		t.Fatalf("status: %d %s", c, b)
	}
	// owner.json holds the hash, never the token
	raw, _ := os.ReadFile(e.s.cfg.ownerFile())
	if strings.Contains(string(raw), tok) {
		t.Fatal("the token is stored in owner.json")
	}
	if st, _ := os.Stat(e.s.cfg.ownerFile()); st.Mode().Perm() != 0o600 {
		t.Fatalf("owner.json mode %v", st.Mode())
	}
	// a second claim is refused, and the code was one use
	if _, _, err := e.s.MakeCode(); err == nil {
		t.Fatal("a code was made for an owned node")
	}
	// the audit log never carries the token
	al, _ := os.ReadFile(e.s.cfg.AuditLog)
	if strings.Contains(string(al), tok) || !strings.Contains(string(al), "owner.claim") {
		t.Fatalf("audit: %s", al)
	}
}

func TestCodeFromLocalhostOnlyAndWrongCode(t *testing.T) {
	e := newEnv(t)
	// the test client is on loopback: the endpoint works, and a code of another product is refused
	if c, _ := e.do(t, "POST", "/api/v1/owner/code", "", nil); c != 200 {
		t.Fatalf("local code: %d", c)
	}
	code, _, _ := e.s.MakeCode()
	if _, err := Spec.NewClient("eims-owner1:"+strings.TrimPrefix(code, Spec.CodePrefix), time.Second); err == nil {
		t.Fatal("a code with another product's prefix was accepted")
	}
}

func TestReleaseAndRotate(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "POST", "/api/v1/owner/rotate", tok, nil)
	if c != 200 {
		t.Fatalf("rotate %d %s", c, b)
	}
	var r struct{ Token string }
	_ = json.Unmarshal(b, &r)
	if c, _ := e.do(t, "GET", "/api/v1/status", tok, nil); c != 401 {
		t.Fatal("the old token still works")
	}
	if c, _ := e.do(t, "GET", "/api/v1/status", r.Token, nil); c != 200 {
		t.Fatal("the new token does not work")
	}
	if c, _ := e.do(t, "POST", "/api/v1/owner/release", r.Token, nil); c != 200 {
		t.Fatal("release")
	}
	if _, err := os.Stat(e.s.cfg.ownerFile()); err == nil {
		t.Fatal("owner.json is still there")
	}
	al, _ := os.ReadFile(e.s.cfg.AuditLog)
	if !strings.Contains(string(al), "owner.release") || strings.Contains(string(al), r.Token) {
		t.Fatalf("audit: %s", al)
	}
}

func TestSettingsValidationAndHandEditRule(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "GET", "/api/v1/settings", tok, nil)
	if c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	var g struct{ Hash string }
	_ = json.Unmarshal(b, &g)
	// invalid values are refused
	if c, _ := e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: map[string]string{"EPDG_IP": "not-an-ip"}, Hash: g.Hash}); c != 422 {
		t.Fatalf("invalid: %d", c)
	}
	if c, _ := e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: map[string]string{"MNC": "1\nX=1"}, Hash: g.Hash}); c != 422 {
		t.Fatalf("newline: %d", c)
	}
	// a valid write changes the key in place and keeps the comment
	if c, b := e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: map[string]string{"PGW_GTPC_IP": "198.51.100.40"}, Hash: g.Hash}); c != 200 {
		t.Fatalf("write: %d %s", c, b)
	}
	raw, _ := os.ReadFile(e.s.cfg.Site)
	if !strings.Contains(string(raw), "# site") || !strings.Contains(string(raw), "PGW_GTPC_IP=198.51.100.40") {
		t.Fatalf("site file: %s", raw)
	}
	// a stale hash is refused
	if c, _ := e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: map[string]string{"MNC": "02"}, Hash: g.Hash}); c != 409 {
		t.Fatalf("stale hash: %d", c)
	}
	// somebody edits MNC by hand: the API does not change it silently
	hand := strings.Replace(string(raw), "MNC=01", "MNC=99", 1)
	_ = os.WriteFile(e.s.cfg.Site, []byte(hand), 0o644)
	_, b = e.do(t, "GET", "/api/v1/settings", tok, nil)
	_ = json.Unmarshal(b, &g)
	if c, b := e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: map[string]string{"MNC": "02"}, Hash: g.Hash}); c != 409 || !strings.Contains(string(b), "settings.hand_edited") {
		t.Fatalf("hand edit: %d %s", c, b)
	}
	if c, _ := e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: map[string]string{"MNC": "02"}, Hash: g.Hash, AcceptHandEdits: true}); c != 200 {
		t.Fatalf("accepted hand edit: %d", c)
	}
}

func waitJob(t *testing.T, e *env, tok, id string) Job {
	t.Helper()
	for i := 0; i < 100; i++ {
		_, b := e.do(t, "GET", "/api/v1/jobs/"+id, tok, nil)
		var j Job
		_ = json.Unmarshal(b, &j)
		if j.State == JobDone || j.State == JobFailed {
			return j
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("job did not finish")
	return Job{}
}

func TestApplyRunsKitScriptsManagedAndRevertsNetwork(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "POST", "/api/v1/settings/apply", tok, applyIn{})
	if c != 202 {
		t.Fatalf("apply %d %s", c, b)
	}
	var a struct {
		JobID        string `json:"job_id"`
		ConfirmArmed bool   `json:"confirm_armed"`
	}
	_ = json.Unmarshal(b, &a)
	j := waitJob(t, e, tok, a.JobID)
	if j.State != JobDone {
		t.Fatalf("job: %+v", j)
	}
	if !e.run.ran("install.sh --site") || !e.run.ran("network.sh --site") {
		t.Fatalf("calls: %+v", e.run.calls)
	}
	for _, c := range e.run.calls {
		if strings.HasSuffix(c.Name, ".sh") && !c.Managed {
			t.Fatalf("%s ran without the managed marker", c.Name)
		}
	}
	if !a.ConfirmArmed {
		t.Fatal("the confirm was not armed for a first network apply")
	}
	// no confirm: nothing to revert to on a first apply, but the pending state clears
	time.Sleep(500 * time.Millisecond)
	if c, _ := e.do(t, "POST", "/api/v1/settings/confirm", tok, nil); c != 404 {
		t.Fatalf("confirm after the window: %d", c)
	}
	// a second change: the previous applied file comes back when it is not confirmed
	_, _ = e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: map[string]string{"TRANSIT_IP": "192.0.2.50"}})
	_, b = e.do(t, "POST", "/api/v1/settings/apply", tok, applyIn{})
	_ = json.Unmarshal(b, &a)
	waitJob(t, e, tok, a.JobID)
	time.Sleep(700 * time.Millisecond)
	raw, _ := os.ReadFile(e.s.cfg.Site)
	if !strings.Contains(string(raw), "TRANSIT_IP=192.0.2.11") {
		t.Fatalf("the previous settings did not come back: %s", raw)
	}
}

func TestConfirmKeepsTheChange(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	_, b := e.do(t, "POST", "/api/v1/settings/apply", tok, applyIn{})
	var a struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal(b, &a)
	waitJob(t, e, tok, a.JobID)
	if c, _ := e.do(t, "POST", "/api/v1/settings/confirm", tok, nil); c != 200 {
		t.Fatal("confirm")
	}
}

func TestServicesAndLogsAreAllowlisted(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "POST", "/api/v1/services/sshd.service/restart", tok, nil); c != 404 {
		t.Fatalf("restart of a foreign unit: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/services/..%2Fetc/restart", tok, nil); c == 202 {
		t.Fatal("path trick accepted")
	}
	if c, _ := e.do(t, "GET", "/api/v1/logs?unit=sshd.service", tok, nil); c != 404 {
		t.Fatalf("logs of a foreign unit: %d", c)
	}
	if c, _ := e.do(t, "GET", "/api/v1/logs?unit=epdg-main.service&since=1h%3Brm", tok, nil); c != 422 {
		t.Fatalf("bad since: %d", c)
	}
	c, b := e.do(t, "POST", "/api/v1/services/epdg-main.service/restart", tok, nil)
	if c != 202 {
		t.Fatalf("restart: %d %s", c, b)
	}
	var a struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal(b, &a)
	waitJob(t, e, tok, a.JobID)
	if !e.run.ran("systemctl restart epdg-main.service") {
		t.Fatalf("calls: %+v", e.run.calls)
	}
}

func TestBackupNeedsPassphraseAndNeverEchoesIt(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "POST", "/api/v1/backups/full", tok, map[string]string{"passphrase": "short"}); c != 422 {
		t.Fatalf("short passphrase: %d", c)
	}
	e.run.answer[e.s.cfg.deploy("backup.sh")] = "boom correct-horse-battery\n"
	e.run.fail[e.s.cfg.deploy("backup.sh")] = true
	c, b := e.do(t, "POST", "/api/v1/backups/full", tok, map[string]string{"passphrase": "correct-horse-battery"})
	if c != 500 || strings.Contains(string(b), "correct-horse-battery") {
		t.Fatalf("failed backup: %d %s", c, b)
	}
	al, _ := os.ReadFile(e.s.cfg.AuditLog)
	if strings.Contains(string(al), "correct-horse-battery") {
		t.Fatal("the passphrase is in the audit log")
	}
}

func TestUpgradeRefusesUnpinnedRefAndWrongCommit(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "POST", "/api/v1/upgrade", tok, map[string]string{"ref": "main"}); c != 422 {
		t.Fatalf("unpinned: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/upgrade", tok, map[string]string{"ref": "--upload-pack=x", "expected_commit": strings.Repeat("a", 40)}); c != 422 {
		t.Fatalf("option-like ref: %d", c)
	}
	e.run.answer["git -c safe.directory="+e.s.cfg.Kit+" -C "+e.s.cfg.Kit+" remote get-url"] = KitRepo + ".git\n"
	e.run.answer["git -c safe.directory="+e.s.cfg.Kit+" -C "+e.s.cfg.Kit+" rev-parse FETCH_HEAD"] = strings.Repeat("b", 40) + "\n"
	c, b := e.do(t, "POST", "/api/v1/upgrade", tok, map[string]string{"ref": "v1.2.3", "expected_commit": strings.Repeat("a", 40)})
	if c != 202 {
		t.Fatalf("%d %s", c, b)
	}
	var a struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal(b, &a)
	j := waitJob(t, e, tok, a.JobID)
	if j.State != JobFailed || !strings.Contains(j.Error, "refusing") {
		t.Fatalf("job: %+v", j)
	}
	if e.run.ran("checkout") || e.run.ran("install.sh") {
		t.Fatal("the checkout moved or install ran after a commit mismatch")
	}
}

func TestHASwitchoverOnlyOnTheActiveNode(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.run.answer["easycore-ha status -json"] = `{"node":"b","role":"standby"}`
	if c, _ := e.do(t, "POST", "/api/v1/ha/switchover", tok, nil); c != 409 {
		t.Fatalf("standby: %d", c)
	}
	e.run.answer["easycore-ha status -json"] = `{"node":"a","role":"active"}`
	e.run.answer["easycore-ha switchover"] = "Switchover: accepted\n"
	if c, b := e.do(t, "POST", "/api/v1/ha/switchover", tok, nil); c != 200 {
		t.Fatalf("active: %d %s", c, b)
	}
}

func TestSettingsSecretsAreRedacted(t *testing.T) {
	vals := map[string]string{"X": "v"}
	fieldByKey["X"] = Field{Key: "X", Secret: true}
	defer delete(fieldByKey, "X")
	if redact(vals)["X"] == "v" {
		t.Fatal("a secret field was not redacted")
	}
}

// A standalone node (no NODE_ID) answers the role document the packet core
// reads for its cluster view: one node a, not paired, the service addresses;
// a pair node (NODE_ID set) does not.
func TestStandaloneRoleDocument(t *testing.T) {
	e := newEnv(t)
	site := "EPDG_IP=192.0.2.60\nAAA_IP=192.0.2.61\nNODE_NAME=epdg-00101\nMGMT_IP=192.0.2.62\nTRANSIT_IP=198.51.100.62\nNODE_LOOPBACK=203.0.113.62\n"
	if err := os.WriteFile(e.s.cfg.Site, []byte(site), 0o644); err != nil {
		t.Fatal(err)
	}
	e.run.answer["systemctl show easycore-epdg.service -p ActiveState"] = "ActiveState=active\n"
	rec := httptest.NewRecorder()
	e.s.roleHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/ha/role", nil))
	var d roleDoc
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &d) != nil {
		t.Fatalf("role: %d %s", rec.Code, rec.Body)
	}
	if d.Paired || d.Node != "a" || d.Role != "single" || d.Hostname != "epdg-00101" || d.Management != "192.0.2.62" || d.Transit != "198.51.100.62" ||
		len(d.Floating) != 2 || d.Floating[0] != "192.0.2.60" || d.Floating[1] != "192.0.2.61" {
		t.Fatalf("document %+v", d)
	}
	if err := os.WriteFile(e.s.cfg.Site, []byte(site+"NODE_ID=a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	e.s.roleHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/ha/role", nil))
	if rec.Code != 404 {
		t.Fatalf("a pair node answers the role itself: %d", rec.Code)
	}
}

func TestApplyNetworkRerendersWithoutConfirm(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	// a first apply records the applied settings
	_, b := e.do(t, "POST", "/api/v1/settings/apply", tok, applyIn{ConfirmNetwork: new(bool)})
	var a struct {
		JobID           string `json:"job_id"`
		NetworkChanged  bool   `json:"network_changed"`
		NetworkRerender bool   `json:"network_rerender"`
		ConfirmArmed    bool   `json:"confirm_armed"`
	}
	_ = json.Unmarshal(b, &a)
	if j := waitJob(t, e, tok, a.JobID); j.State != JobDone {
		t.Fatalf("first apply: %+v", j)
	}
	count := func() int {
		n := 0
		for _, c := range e.run.calls {
			if strings.HasSuffix(c.Name, "network.sh") {
				n++
			}
		}
		return n
	}
	// no key changed: network.sh is skipped
	before := count()
	_, b = e.do(t, "POST", "/api/v1/settings/apply", tok, applyIn{})
	_ = json.Unmarshal(b, &a)
	waitJob(t, e, tok, a.JobID)
	if count() != before || a.NetworkChanged || a.NetworkRerender || a.ConfirmArmed {
		t.Fatalf("an unchanged apply ran network.sh or armed a confirm: %+v (runs %d -> %d)", a, before, count())
	}
	// "network": true re-runs it, with nothing to confirm
	c, b := e.do(t, "POST", "/api/v1/settings/apply", tok, applyIn{Network: true})
	if c != 202 {
		t.Fatalf("apply network: %d %s", c, b)
	}
	_ = json.Unmarshal(b, &a)
	if j := waitJob(t, e, tok, a.JobID); j.State != JobDone {
		t.Fatalf("network apply: %+v", j)
	}
	if count() != before+1 || a.NetworkChanged || !a.NetworkRerender || a.ConfirmArmed {
		t.Fatalf("network re-render: %+v (runs %d -> %d)", a, before, count())
	}
	if c, _ := e.do(t, "POST", "/api/v1/settings/confirm", tok, nil); c != 404 {
		t.Fatalf("a re-render armed a confirm: %d", c)
	}
}
