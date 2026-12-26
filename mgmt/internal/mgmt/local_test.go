package mgmt

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ownerclaim"
)

func TestRootSocketMakesTheCodeAndNothingElse(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.s.serveLocal(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(e.s.cfg.LocalSock); err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st, err := os.Stat(e.s.cfg.LocalSock)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v %v", st, err)
	}
	if d, _ := os.Stat(filepath.Dir(e.s.cfg.LocalSock)); d.Mode().Perm() != 0o700 {
		t.Fatalf("the socket's directory is %v", d.Mode().Perm())
	}
	ci, err := LocalOwnerCode(ctx, e.s.cfg.LocalSock)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := e.s.Fingerprint()
	if !strings.HasPrefix(ci.Code, Spec.CodePrefix) || ci.Fingerprint != fp || ci.Address != e.s.cfg.Listen || ci.Expires.Before(time.Now()) {
		t.Fatalf("code info: %+v (want fingerprint %s, address %s)", ci, fp, e.s.cfg.Listen)
	}
	// the code it made is the node's open one: a claim with it works, then the node is owned
	cl, err := Spec.NewClient(ci.Code, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Claim(ctx, coreInfo(), ownerIn()); err != nil {
		t.Fatal(err)
	}
	if _, err := LocalOwnerCode(ctx, e.s.cfg.LocalSock); !errors.Is(err, ErrOwnedAlready) {
		t.Fatalf("an owned node made a code: %v", err)
	}
	// only the owner-code and health routes are on the socket
	for _, p := range []string{"/api/v1/status", "/api/v1/owner", "/api/v1/settings"} {
		rec := &statusRecorder{}
		e.s.localHandler().ServeHTTP(rec, mustReq("GET", p))
		if rec.code != 404 && rec.code != 405 {
			t.Fatalf("%s is served on the root socket: %d", p, rec.code)
		}
	}
}

type statusRecorder struct {
	code int
	h    http.Header
}

func (r *statusRecorder) Header() http.Header {
	if r.h == nil {
		r.h = http.Header{}
	}
	return r.h
}
func (r *statusRecorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *statusRecorder) WriteHeader(c int)           { r.code = c }

func mustReq(method, path string) *http.Request {
	r, _ := http.NewRequest(method, "http://local"+path, nil)
	return r
}

func TestOwnerCodeJSONHasTheAddressAndFingerprint(t *testing.T) {
	e := newEnv(t)
	c, b := e.do(t, "POST", "/api/v1/owner/code", "", nil)
	var ci CodeInfo
	_ = json.Unmarshal(b, &ci)
	fp, _ := e.s.Fingerprint()
	if c != 200 || ci.Code == "" || ci.Address != e.s.cfg.Listen || ci.Fingerprint != fp {
		t.Fatalf("%d %s", c, b)
	}
	if _, err := Spec.ParseCode(ci.Code); err != nil {
		t.Fatal(err)
	}
}

// preseed writes the owner preseed a manager would put in the node's seed and returns the secret it keeps.
func preseed(t *testing.T, e *env, callers ...string) []byte {
	t.Helper()
	secret := ownerclaim.NewSecret()
	p, err := Spec.NewPreseed(secret, ownerclaim.PreseedInfo{Manager: ownerclaim.PreseedManager{Name: "test-manager", URL: "https://203.0.113.5:8443"}, CallerAddresses: callers}, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := p.Marshal()
	if err := os.WriteFile(e.s.cfg.preseedFile(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return secret
}

func TestClaimAtBirthWithAPreseed(t *testing.T) {
	e := newEnv(t)
	extra := filepath.Join(e.dir, "user-data.txt.i")
	_ = os.WriteFile(extra, []byte("#cloud-config with the preseed"), 0o600)
	e.s.cfg.PreseedExtra = []string{filepath.Join(e.dir, "user-data.txt*")}
	secret := preseed(t, e, "127.0.0.0/8")
	e.s.takePreseed()
	// the preseed and cloud-init's copy are gone, and there is no code
	for _, f := range []string{e.s.cfg.preseedFile(), extra} {
		if _, err := os.Stat(f); err == nil {
			t.Fatalf("%s was not shredded", f)
		}
	}
	_, b := e.do(t, "GET", "/api/v1/owner", "", nil)
	if !strings.Contains(string(b), `"state":"open"`) && !strings.Contains(string(b), `"code"`) {
		t.Fatalf("owner view: %s", b)
	}
	// the manager claims with the secret alone: it learns the node's pin from the authenticated hello reply
	cl, err := Spec.NewPreseedClient(secret, "https://"+e.s.cfg.Listen, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cl.Claim(context.Background(), coreInfo(), ownerIn())
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := e.s.Fingerprint()
	if res.Node.Fingerprint != fp || !strings.HasPrefix(res.Token, "eepdg_") {
		t.Fatalf("claim result: %+v (want pin %s)", res, fp)
	}
	if c, _ := e.do(t, "GET", "/api/v1/status", res.Token, nil); c != 200 {
		t.Fatalf("the token does not work: %d", c)
	}
	// the secret was never on the node: not in the offer, not in the audit log
	off, _ := os.ReadFile(e.s.cfg.offerFile())
	al, _ := os.ReadFile(e.s.cfg.AuditLog)
	for _, f := range [][]byte{off, al} {
		if strings.Contains(string(f), string(secret)) || strings.Contains(string(f), res.Token) {
			t.Fatalf("a secret is on the node: %s", f)
		}
	}
	if !strings.Contains(string(al), "owner.preseed") {
		t.Fatalf("audit: %s", al)
	}
}

func TestPreseedRefusesACallerItDoesNotAllow(t *testing.T) {
	e := newEnv(t)
	secret := preseed(t, e, "192.0.2.0/24") // the test client is on 127.0.0.1
	e.s.takePreseed()
	cl, _ := Spec.NewPreseedClient(secret, "https://"+e.s.cfg.Listen, 5*time.Second)
	if _, err := cl.Claim(context.Background(), coreInfo(), ownerIn()); err == nil || !strings.Contains(err.Error(), "does not allow") {
		t.Fatalf("a claim from another address: %v", err)
	}
	if o, _ := e.s.loadOwner(); o != nil {
		t.Fatal("the node was claimed from an address the preseed does not allow")
	}
	al, _ := os.ReadFile(e.s.cfg.AuditLog)
	if !strings.Contains(string(al), `"result":"denied"`) {
		t.Fatalf("audit: %s", al)
	}
}

func TestPreseedThatIsExpiredOrWrongIsShreddedAndUnusable(t *testing.T) {
	e := newEnv(t)
	secret := ownerclaim.NewSecret()
	p, _ := Spec.NewPreseed(secret, ownerclaim.PreseedInfo{}, time.Now().Add(-3*time.Hour), time.Hour)
	b, _ := p.Marshal()
	_ = os.WriteFile(e.s.cfg.preseedFile(), b, 0o600)
	e.s.takePreseed()
	if _, err := os.Stat(e.s.cfg.preseedFile()); err == nil {
		t.Fatal("an expired preseed was kept")
	}
	if of, _ := e.s.loadOffer(); of != nil {
		t.Fatal("an expired preseed became an offer")
	}
	// a preseed of another product
	other := ownerclaim.Spec{Product: "easyims", CodePrefix: "eims-owner1:", Name: "EasyIMS", PathHello: "/h", PathClaim: "/c"}
	op, err := other.NewPreseed(secret, ownerclaim.PreseedInfo{}, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = op.Marshal()
	_ = os.WriteFile(e.s.cfg.preseedFile(), b, 0o600)
	e.s.takePreseed()
	if of, _ := e.s.loadOffer(); of != nil {
		t.Fatal("another product's preseed became an offer")
	}
	// an owned node only shreds
	e.claim(t)
	preseed(t, e)
	e.s.takePreseed()
	if _, err := os.Stat(e.s.cfg.preseedFile()); err == nil {
		t.Fatal("an owned node kept a preseed")
	}
}

func TestOwnerNodesCarriesThePeerFingerprint(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	pair := siteText + "NODE_ID=a\nMGMT_IP=192.0.2.101\nPEER_NODE_NAME=epdg-b\nPEER_MGMT_IP=192.0.2.102\n"
	_ = os.WriteFile(e.s.cfg.Site, []byte(pair), 0o644)
	var asked string
	e.s.probe = func(_ context.Context, addr string) (string, error) { asked = addr; return "AB:CD:EF", nil }
	c, b := e.do(t, "GET", "/api/v1/owner/nodes", tok, nil)
	var out struct {
		Nodes []struct {
			Letter            string
			Fingerprint       string
			FingerprintSource string `json:"fingerprint_source"`
			Self              bool
		}
	}
	_ = json.Unmarshal(b, &out)
	if c != 200 || len(out.Nodes) != 2 || !strings.HasSuffix(asked, ":"+portOf(e.s.cfg.Listen)) || !strings.HasPrefix(asked, "192.0.2.102") {
		t.Fatalf("%d %s (asked %q)", c, b, asked)
	}
	fp, _ := e.s.Fingerprint()
	for _, n := range out.Nodes {
		switch {
		case n.Self && (n.Fingerprint != fp || n.FingerprintSource != "own"):
			t.Fatalf("self: %+v", n)
		case !n.Self && (n.Fingerprint != "AB:CD:EF" || n.FingerprintSource != "probe" || n.Letter != "b"):
			t.Fatalf("peer: %+v", n)
		}
	}
	// an unreachable peer says why instead of failing the call
	e.s.probe = func(context.Context, string) (string, error) { return "", errors.New("connection refused") }
	_, b = e.do(t, "GET", "/api/v1/owner/nodes", tok, nil)
	if !strings.Contains(string(b), "connection refused") {
		t.Fatalf("%s", b)
	}
}

func portOf(addr string) string { return addr[strings.LastIndex(addr, ":")+1:] }

func TestEPDGAndAAAAddressesAreNetworkSettings(t *testing.T) {
	for _, k := range []string{"EPDG_IP", "AAA_IP"} {
		if !fieldByKey[k].Network {
			t.Fatalf("%s is not a network setting: changing it gets no confirm window", k)
		}
	}
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "PUT", "/api/v1/settings", tok, putSettingsIn{Values: map[string]string{"AAA_IP": "203.0.113.30"}})
	if c != 200 || !strings.Contains(string(b), `"network":true`) {
		t.Fatalf("%d %s", c, b)
	}
	_ = os.WriteFile(e.s.appliedFile(), []byte(siteText), 0o600)
	_, b = e.do(t, "POST", "/api/v1/settings/apply", tok, applyIn{})
	if !strings.Contains(string(b), `"network_changed":true`) || !strings.Contains(string(b), `"confirm_armed":true`) {
		t.Fatalf("apply: %s", b)
	}
}

func TestRevertOfAPairNodeRendersHa0Again(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	prev := siteText + "NODE_ID=a\nMGMT_IP=192.0.2.101\n"
	e.s.netMu.Lock()
	e.s.pend = &pendingNet{Deadline: time.Now().Add(time.Hour), Prev: prev, HA: true}
	e.s.netMu.Unlock()
	c, _ := e.do(t, "POST", "/api/v1/settings/revert", tok, nil)
	if c != 202 {
		t.Fatalf("revert: %d", c)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !e.run.ran("pair.sh --site") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	var order []string
	e.run.mu.Lock()
	for _, c := range e.run.calls {
		order = append(order, filepath.Base(c.Name)+" "+strings.Join(c.Args, " "))
	}
	e.run.mu.Unlock()
	joined := strings.Join(order, "\n")
	if !strings.Contains(joined, "network.sh --site "+e.s.cfg.Site+" --ha") || !strings.Contains(joined, "install.sh --site "+e.s.cfg.Site+" --ha") ||
		!strings.Contains(joined, "pair.sh --site "+e.s.cfg.Site+" render") ||
		strings.Index(joined, "install.sh") > strings.Index(joined, "pair.sh") {
		t.Fatalf("the revert ran:\n%s", joined)
	}
	// a single node's revert does not render a pair link
	e.run.mu.Lock()
	e.run.calls = nil
	e.run.mu.Unlock()
	e.s.netMu.Lock()
	e.s.pend = &pendingNet{Deadline: time.Now().Add(time.Hour), Prev: siteText}
	e.s.netMu.Unlock()
	_, _ = e.do(t, "POST", "/api/v1/settings/revert", tok, nil)
	time.Sleep(300 * time.Millisecond)
	if e.run.ran("pair.sh") {
		t.Fatal("a single node's revert rendered the pair")
	}
}
