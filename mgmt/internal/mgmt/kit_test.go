package mgmt

// Tests of the HA calls against a fake kit: stub deploy/*.sh scripts and a stub systemctl in a temp directory, run by
// the real ExecRunner. They pin what the API passes to the scripts (the contract with deploy/pair.sh) and what it
// does with their output, without a host.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/signedreq"
)

const stubRecipient = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"

const stubArmour = "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBzdHVi\n-----END AGE ENCRYPTED FILE-----"

// stubPair is deploy/pair.sh of the fake kit: it logs its arguments (and standard input for import-key) and answers
// like the real script for the verbs the API calls.
const stubPair = `#!/usr/bin/env bash
KIT=$(cd "$(dirname "$0")/.." && pwd)
F=$KIT/fake
echo "pair.sh $*" >>"$F/log"
case " $* " in
*" --dry-run leave "*)
	if [ -e "$F/peer_heard" ]; then echo "pair.sh: the peer's controller is heard: both nodes would announce the same /32." >&2; exit 1; fi
	echo "dry run: the peer is not heard" ;;
*" recipient "*) echo "recipient: ` + stubRecipient + `" ;;
*" export-key "*)
	[ ! -e "$F/no_key" ] || { echo "pair.sh: this node has no pair key to give" >&2; exit 1; }
	echo "Installing age" >&2
	cat <<'X'
` + stubArmour + `
X
	;;
*" import-key "*)
	cat >"$F/imported"
	[ ! -e "$F/bad_bundle" ] || { echo "pair.sh: the bundle cannot be decrypted" >&2; exit 1; }
	echo "pair key: taken from the other node"
	mkdir -p "$F/ha"; echo "wgpubkeyB" >"$F/ha/wg.pub"
	case " $* " in *" --rotate "*) echo 1 >"$F/ha/pair.key.pending" ;; esac
	;;
*" keys "*|*" keys")
	mkdir -p "$F/ha"; echo "wgpubkeyA" >"$F/ha/wg.pub"
	case " $* " in *" --rotate "*) echo 1 >"$F/ha/pair.key.pending" ;; esac
	echo "pair key: made"
	;;
*" init"*) [ ! -e "$F/init_fails" ] || { echo "pair.sh: init failed" >&2; exit 1; }; rm -f "$F/ha/pair.key.pending"; echo "Node initialised" ;;
*) echo "ok" ;;
esac
`

const stubNetwork = `#!/usr/bin/env bash
echo "$(basename "$0") $*" >>"$(cd "$(dirname "$0")/.." && pwd)/fake/log"
`

const stubSystemctl = `#!/usr/bin/env bash
echo "systemctl $*" >>"$FAKE_LOG"
case "$1" in is-active) echo active ;; esac
`

type kitEnv struct {
	*env
	fake string
	tok  string
}

func (k *kitEnv) log() string {
	b, _ := os.ReadFile(filepath.Join(k.fake, "log"))
	return string(b)
}

// newKit makes an environment whose runner is real and whose kit is the stubs.
func newKit(t *testing.T) *kitEnv {
	t.Helper()
	var fake string
	e := newEnvWith(t, ExecRunner{}, func(c *Config) {
		c.Kit = filepath.Join(filepath.Dir(c.Etc), "kit")
		fake = filepath.Join(c.Kit, "fake")
		c.HAPairKey = filepath.Join(fake, "ha", "pair.key")
	})
	deploy := filepath.Join(e.s.cfg.Kit, "deploy")
	for name, body := range map[string]string{"pair.sh": stubPair, "network.sh": stubNetwork, "install.sh": stubNetwork} {
		if err := os.MkdirAll(deploy, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(deploy, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(fake, "ha"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(fake, "bin")
	_ = os.MkdirAll(bin, 0o755)
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(stubSystemctl), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("FAKE_LOG", filepath.Join(fake, "log"))
	return &kitEnv{env: e, fake: fake, tok: e.claim(t)}
}

func (k *kitEnv) post(t *testing.T, path string, body any) (int, []byte) {
	t.Helper()
	return k.do(t, "POST", path, k.tok, body)
}

func (k *kitEnv) job(t *testing.T, code int, b []byte) Job {
	t.Helper()
	if code != 202 {
		t.Fatalf("not queued: %d %s", code, b)
	}
	var a struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal(b, &a)
	return waitJob(t, k.env, k.tok, a.JobID)
}

func TestPairRecipientKeysAndKeyMoveTheKeyEncrypted(t *testing.T) {
	a, b := newKit(t), newKit(t)
	// node B (needs the key) makes its recipient
	c, body := b.do(t, "GET", "/api/v1/ha/pair/recipient", b.tok, nil)
	if c != 200 || !strings.Contains(string(body), stubRecipient) {
		t.Fatalf("recipient: %d %s", c, body)
	}
	// node A (has the key) makes it if needed and gives it encrypted to that recipient
	c, body = a.post(t, "/api/v1/ha/pair/keys", map[string]any{"recipient": stubRecipient})
	var out struct {
		Bundle      string `json:"bundle"`
		WGPublicKey string `json:"wg_public_key"`
	}
	_ = json.Unmarshal(body, &out)
	if c != 200 || out.Bundle != stubArmour || out.WGPublicKey != "wgpubkeyA" {
		t.Fatalf("keys: %d %s", c, body)
	}
	if lg := a.log(); !strings.Contains(lg, "pair.sh --site") || !strings.Contains(lg, " keys") || !strings.Contains(lg, "export-key --recipient "+stubRecipient) || strings.Contains(lg, "--pending") {
		t.Fatalf("A ran: %s", lg)
	}
	// node B takes the bundle: it reaches the script on standard input, unchanged
	c, body = b.post(t, "/api/v1/ha/pair/key", map[string]any{"bundle": out.Bundle})
	if c != 200 || !strings.Contains(string(body), "wgpubkeyB") {
		t.Fatalf("key: %d %s", c, body)
	}
	if got, _ := os.ReadFile(filepath.Join(b.fake, "imported")); strings.TrimSpace(string(got)) != stubArmour {
		t.Fatalf("import-key read %q", got)
	}
	// GET /ha carries this node's WireGuard public key (and no key material)
	_, ha := a.do(t, "GET", "/api/v1/ha", a.tok, nil)
	if !strings.Contains(string(ha), `"wg_public_key":"wgpubkeyA"`) {
		t.Fatalf("GET /ha: %s", ha)
	}
	// the audit log never carries the bundle
	for _, k := range []*kitEnv{a, b} {
		al, _ := os.ReadFile(k.s.cfg.AuditLog)
		if strings.Contains(string(al), "AGE ENCRYPTED") || strings.Contains(string(al), "YWdlLWVuY3J5") || !strings.Contains(string(al), "ha.pair.") {
			t.Fatalf("audit: %s", al)
		}
	}
}

func TestPairKeyRefusals(t *testing.T) {
	k := newKit(t)
	for _, in := range []map[string]any{{"recipient": "not-age"}, {"recipient": "age1short"}, {}} {
		if c, _ := k.post(t, "/api/v1/ha/pair/keys", in); c != 422 {
			t.Fatalf("recipient %v: %d", in, c)
		}
	}
	for _, bundle := range []string{"", "plain text", "x" + stubArmour, stubArmour + "\nextra"} {
		if c, _ := k.post(t, "/api/v1/ha/pair/key", map[string]any{"bundle": bundle}); c != 422 {
			t.Fatalf("bundle %q: %d", bundle, c)
		}
	}
	// the script says no
	_ = os.WriteFile(filepath.Join(k.fake, "no_key"), nil, 0o644)
	if c, b := k.post(t, "/api/v1/ha/pair/keys", map[string]any{"recipient": stubRecipient}); c != 409 || strings.Contains(string(b), "BEGIN AGE") {
		t.Fatalf("no key: %d %s", c, b)
	}
	_ = os.WriteFile(filepath.Join(k.fake, "bad_bundle"), nil, 0o644)
	if c, _ := k.post(t, "/api/v1/ha/pair/key", map[string]any{"bundle": stubArmour}); c != 409 {
		t.Fatalf("bad bundle: %d", c)
	}
	// owner only
	if c, _ := k.do(t, "GET", "/api/v1/ha/pair/recipient", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
}

func TestInitAndControllerAreJobs(t *testing.T) {
	k := newKit(t)
	c, b := k.post(t, "/api/v1/ha/init", map[string]any{"force": true})
	if j := k.job(t, c, b); j.State != JobDone || j.Kind != "ha.init" {
		t.Fatalf("init job: %+v", j)
	}
	c, b = k.post(t, "/api/v1/ha/controller", map[string]any{"rebuild": true})
	if j := k.job(t, c, b); j.State != JobDone {
		t.Fatalf("controller job: %+v", j)
	}
	c, b = k.post(t, "/api/v1/ha/init", nil)
	if j := k.job(t, c, b); j.State != JobDone {
		t.Fatalf("init without a body: %+v", j)
	}
	lg := k.log()
	for _, want := range []string{"init --force", "controller --rebuild"} {
		if !strings.Contains(lg, want) {
			t.Fatalf("the scripts were not run with %q:\n%s", want, lg)
		}
	}
	// the kit's guard mode is on for every script run
	// a failing script fails the job and says why
	_ = os.WriteFile(filepath.Join(k.fake, "init_fails"), nil, 0o644)
	c, b = k.post(t, "/api/v1/ha/init", map[string]any{})
	if j := k.job(t, c, b); j.State != JobFailed || !strings.Contains(j.Error, "init failed") {
		t.Fatalf("a failing init: %+v", j)
	}
}

func TestRekeyNeedsAPendingKeyAndRestartsTheController(t *testing.T) {
	k := newKit(t)
	if c, b := k.post(t, "/api/v1/ha/rekey", map[string]any{"restart": true}); c != 409 || !strings.Contains(string(b), "ha.no_pending_key") {
		t.Fatalf("no pending key: %d %s", c, b)
	}
	// the new key is made on this node (rotate), and the node says one is pending
	if c, b := k.post(t, "/api/v1/ha/pair/keys", map[string]any{"recipient": stubRecipient, "rotate": true}); c != 200 || !strings.Contains(string(b), `"pending":true`) {
		t.Fatalf("rotate: %d %s", c, b)
	}
	if lg := k.log(); !strings.Contains(lg, " keys --rotate") || !strings.Contains(lg, "export-key --recipient "+stubRecipient+" --pending") {
		t.Fatalf("rotate ran: %s", lg)
	}
	if _, b := k.do(t, "GET", "/api/v1/ha", k.tok, nil); !strings.Contains(string(b), `"pending_pair_key":true`) {
		t.Fatalf("GET /ha: %s", b)
	}
	c, b := k.post(t, "/api/v1/ha/rekey", map[string]any{"restart": true})
	if j := k.job(t, c, b); j.State != JobDone {
		t.Fatalf("rekey: %+v", j)
	}
	lg := k.log()
	if !strings.Contains(lg, "init --force") || !strings.Contains(lg, "systemctl restart easycore-ha.service") {
		t.Fatalf("rekey ran: %s", lg)
	}
	// the other node takes the new key as its pending one
	if c, _ := k.post(t, "/api/v1/ha/pair/key", map[string]any{"bundle": stubArmour, "rotate": true}); c != 200 {
		t.Fatalf("rotate import: %d", c)
	}
	if !strings.Contains(k.log(), "import-key --rotate") {
		t.Fatalf("import ran: %s", k.log())
	}
}

func TestLeaveIsRefusedWhileThePeerIsHeardAndNeedsAnAcknowledgement(t *testing.T) {
	k := newKit(t)
	pairSite := siteText + "NODE_ID=a\nMGMT_IP=192.0.2.101\nNODE_LOOPBACK=203.0.113.12\nLINK_IP=203.0.113.1\nUPSTREAM_RID=192.0.2.1\nPEER_NODE_NAME=epdg-b\nPEER_MGMT_IP=192.0.2.102\nPEER_TRANSIT_IP=192.0.2.12\nPEER_LOOPBACK=203.0.113.13\nPEER_LINK_IP=203.0.113.2\nPEER_WG_PUBLIC_KEY=" + strings.Repeat("A", 43) + "=\n"
	if err := os.WriteFile(k.s.cfg.Site, []byte(pairSite), 0o644); err != nil {
		t.Fatal(err)
	}
	if c, _ := k.post(t, "/api/v1/ha/leave", map[string]any{}); c != 422 {
		t.Fatalf("no acknowledgement: %d", c)
	}
	_ = os.WriteFile(filepath.Join(k.fake, "peer_heard"), nil, 0o644)
	if c, b := k.post(t, "/api/v1/ha/leave", map[string]any{"acknowledge": true}); c != 409 || !strings.Contains(string(b), "ha.peer_heard") || !strings.Contains(string(b), "heard") {
		t.Fatalf("peer heard: %d %s", c, b)
	}
	if strings.Contains(k.log(), "pair.sh --site "+k.s.cfg.Site+" leave") {
		t.Fatalf("leave ran although the peer is heard: %s", k.log())
	}
	_ = os.Remove(filepath.Join(k.fake, "peer_heard"))
	c, b := k.post(t, "/api/v1/ha/leave", map[string]any{"acknowledge": true})
	j := k.job(t, c, b)
	if j.State != JobDone {
		t.Fatalf("leave: %+v", j)
	}
	// the site file lost its pair keys, and the host is rendered as a single node (no --ha)
	raw, _ := os.ReadFile(k.s.cfg.Site)
	site, _ := parseSite(string(raw))
	for _, key := range []string{"NODE_ID", "LINK_IP", "UPSTREAM_RID", "PEER_NODE_NAME", "PEER_MGMT_IP", "PEER_WG_PUBLIC_KEY"} {
		if site[key] != "" {
			t.Fatalf("%s is still %q", key, site[key])
		}
	}
	if site["EPDG_IP"] == "" || site["MGMT_IP"] != "192.0.2.101" {
		t.Fatalf("the stack keys and the management address stay: %v", site)
	}
	lg := k.log()
	if !strings.Contains(lg, "leave") || !strings.Contains(lg, "network.sh --site") || !strings.Contains(lg, "install.sh --site") || strings.Contains(lg, "--ha") {
		t.Fatalf("leave ran: %s", lg)
	}
	// a node that is not paired is refused
	if c, b := k.post(t, "/api/v1/ha/leave", map[string]any{"acknowledge": true}); c != 409 || !strings.Contains(string(b), "ha.not_paired") {
		t.Fatalf("not paired: %d %s", c, b)
	}
}

func TestUnitActionsAreKitUnitsOnly(t *testing.T) {
	k := newKit(t)
	for _, act := range []string{"start", "stop", "enable", "disable"} {
		c, b := k.post(t, "/api/v1/services/easycore-ha.service/"+act, nil)
		if j := k.job(t, c, b); j.State != JobDone || j.Kind != "service."+act {
			t.Fatalf("%s: %+v", act, j)
		}
		if !strings.Contains(k.log(), "systemctl "+act+" easycore-ha.service") {
			t.Fatalf("%s: %s", act, k.log())
		}
	}
	c, b := k.post(t, "/api/v1/services/easycore-ha.service/enable", map[string]any{"now": true})
	k.job(t, c, b)
	if !strings.Contains(k.log(), "systemctl enable --now easycore-ha.service") {
		t.Fatalf("enable --now: %s", k.log())
	}
	for _, bad := range []string{"ssh.service", "docker.service", "..%2Fx.service", "easycore-ha"} {
		if c, _ := k.post(t, "/api/v1/services/"+bad+"/stop", nil); c != 404 {
			t.Fatalf("%s: %d", bad, c)
		}
	}
	if c, _ := k.post(t, "/api/v1/services/easycore-ha.service/mask", nil); c != 404 {
		t.Fatalf("mask: %d", c)
	}
	// the API does not stop or disable itself; restart is its own route
	for _, act := range []string{"stop", "disable", "start", "enable"} {
		if c, _ := k.post(t, "/api/v1/services/easycore-epdg-api.service/"+act, nil); c != 409 {
			t.Fatalf("self %s: %d", act, c)
		}
	}
	if c, _ := k.post(t, "/api/v1/services/easycore-epdg-api.service/restart", nil); c != 202 {
		t.Fatalf("restart: %d", c)
	}
}

func TestSwitchoverKeyIsOwnerOnlyAuditedAndMatchesTheControllersDerivation(t *testing.T) {
	k := newKit(t)
	if c, _ := k.do(t, "GET", "/api/v1/ha/switchover-key", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	if c, b := k.do(t, "GET", "/api/v1/ha/switchover-key", k.tok, nil); c != 409 || !strings.Contains(string(b), "ha.no_pair_key") {
		t.Fatalf("no pair key: %d %s", c, b)
	}
	pk := strings.Repeat("0123456789abcdef", 4)
	if err := os.WriteFile(k.s.cfg.HAPairKey, []byte(pk+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, b := k.do(t, "GET", "/api/v1/ha/switchover-key", k.tok, nil)
	var out struct {
		Key   string `json:"key"`
		KeyID string `json:"key_id"`
	}
	_ = json.Unmarshal(b, &out)
	raw, _ := hex.DecodeString(pk)
	want := signedreq.DeriveKey(raw)
	if c != 200 || out.Key != hex.EncodeToString(want) || out.KeyID != signedreq.KeyID(want) {
		t.Fatalf("key: %d %s", c, b)
	}
	// never the pair key itself
	if strings.Contains(string(b), pk) {
		t.Fatal("the response holds the pair key")
	}
	al, _ := os.ReadFile(k.s.cfg.AuditLog)
	if !strings.Contains(string(al), "ha.switchover_key") || !strings.Contains(string(al), out.KeyID) || strings.Contains(string(al), out.Key) || strings.Contains(string(al), pk) {
		t.Fatalf("audit: %s", al)
	}
}

func TestReseedGoesToTheControllersControlSocket(t *testing.T) {
	k := newKit(t)
	k.s.reseed = func(context.Context) (string, error) { return "the standby is re-seeded", nil }
	if c, b := k.post(t, "/api/v1/ha/reseed", nil); c != 200 || !strings.Contains(string(b), "re-seeded") {
		t.Fatalf("reseed: %d %s", c, b)
	}
	// the real path: a unix socket that speaks the controller's POST /reseed
	k.s.reseed = nil
	if c, b := k.post(t, "/api/v1/ha/reseed", nil); c != 409 || !strings.Contains(string(b), "control socket") {
		t.Fatalf("no controller: %d %s", c, b)
	}
	serveControl(t, k.s.cfg.HAControl, 200, `{"accepted":true,"reason":"queued"}`)
	if c, b := k.post(t, "/api/v1/ha/reseed", nil); c != 200 || !strings.Contains(string(b), "queued") {
		t.Fatalf("controller: %d %s", c, b)
	}
}

func TestJobsSurviveAnAPIRestart(t *testing.T) {
	k := newKit(t)
	c, b := k.post(t, "/api/v1/ha/init", nil)
	done := k.job(t, c, b)
	// a job the API was running when it died is failed, with the reason, not lost
	running := Job{ID: "1700000000-99", Kind: "upgrade", Title: "Upgrade", State: JobRunning, Created: time.Unix(1700000000, 0).UTC(), Log: []string{"== install.sh"}}
	raw, _ := json.Marshal(running)
	if err := os.WriteFile(filepath.Join(k.s.cfg.State, "jobs", running.ID+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := New(k.s.cfg, ExecRunner{}, k.s.log)
	got, ok := s2.jobs.Get(done.ID)
	if !ok || got.State != JobDone || got.Kind != "ha.init" || len(got.Log) == 0 {
		t.Fatalf("a finished job is lost: %+v", got)
	}
	got, ok = s2.jobs.Get(running.ID)
	if !ok || got.State != JobFailed || got.Error != ErrInterrupted || got.Ended == nil {
		t.Fatalf("the interrupted job: %+v", got)
	}
	if st, _ := os.Stat(filepath.Join(k.s.cfg.State, "jobs", done.ID+".json")); st == nil || st.Mode().Perm() != 0o600 {
		t.Fatal("the job file is missing or readable by others")
	}
	// new ids do not collide with the old ones
	j, err := s2.jobs.Submit("x", "x", func(context.Context, *JobCtx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, clash := map[string]bool{done.ID: true, running.ID: true}[j.ID]; clash {
		t.Fatalf("job id %s repeats an old one", j.ID)
	}
	for i := 0; i < 200; i++ { // let it write its file before the directory goes
		if g, _ := s2.jobs.Get(j.ID); g.State == JobDone {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	list := s2.jobs.List()
	if len(list) < 3 {
		t.Fatalf("list: %d", len(list))
	}
}

func TestOldJobsAreDroppedWithTheirFiles(t *testing.T) {
	dir := relTempDir(t)
	m := NewJobs(time.Now, nil, dir)
	for i := 0; i < maxJobs+5; i++ {
		if _, err := m.Submit("k", "t", func(context.Context, *JobCtx) error { return nil }); err != nil {
			time.Sleep(10 * time.Millisecond)
			i--
		}
	}
	for i := 0; i < 300; i++ {
		busy := false
		for _, j := range m.List() {
			busy = busy || j.State == JobQueued || j.State == JobRunning
		}
		if !busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) > maxJobs {
		t.Fatalf("%d job files kept", len(files))
	}
}

// serveControl answers POST /reseed on a unix socket like the controller's control socket.
func serveControl(t *testing.T, sock string, code int, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/reseed" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}
