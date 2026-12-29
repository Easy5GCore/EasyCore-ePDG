package mgmt

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const bundleCommit = "0123456789abcdef0123456789abcdef01234567"

// bundleTree writes the files of a release bundle and its manifest into dir.
func bundleTree(t *testing.T, dir, version, commit string, drop ...string) {
	t.Helper()
	files := map[string]string{"kit.bundle": "git bundle", "images/epdg.tar": "epdg image", "images/aaa.tar": "aaa image", "bin/easycore-epdg-api": "api", "ha/easycore-ha": "ha", "ha/easycore-ha.service": "unit"}
	for _, d := range drop {
		delete(files, d)
	}
	for n, c := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeBundleManifest(dir, version, commit, "", len(drop) == 0); err != nil {
		t.Fatalf("manifest: %v", err)
	}
}

func tarGz(t *testing.T, dir string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		_ = tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel), Mode: 0o755, Size: int64(len(b))})
		_, _ = tw.Write(b)
		return nil
	})
	tw.Close()
	zw.Close()
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func (e *env) upload(t *testing.T, tok string, tgz []byte, sha string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/releases", bytes.NewReader(tgz))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/gzip")
	if sha != "" {
		req.Header.Set("X-Release-SHA256", sha)
	}
	resp, err := e.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func jobOf(t *testing.T, b []byte) string {
	t.Helper()
	var a struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(b, &a); err != nil || a.JobID == "" {
		t.Fatalf("no job in %s", b)
	}
	return a.JobID
}

func TestReleaseUploadIsVerifiedListedAndDeleted(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	tree := relTempDir(t)
	bundleTree(t, tree, "1.5.0+easycore.0123456789ab", bundleCommit)
	tgz, sha := tarGz(t, tree)
	if c, _ := e.do(t, "GET", "/api/v1/releases", "", nil); c != 401 {
		t.Fatalf("anonymous list: %d", c)
	}
	if c, b := e.upload(t, tok, tgz, ""); c != 422 {
		t.Fatalf("unsigned without a pin: %d %s", c, b)
	}
	if c, b := e.upload(t, tok, tgz, strings.Repeat("0", 64)); c != 422 {
		t.Fatalf("a wrong pin: %d %s", c, b)
	}
	c, b := e.upload(t, tok, tgz, sha)
	if c != 201 || !strings.Contains(string(b), `"version":"1.5.0+easycore.0123456789ab"`) {
		t.Fatalf("upload: %d %s", c, b)
	}
	if c, _ := e.upload(t, tok, tgz, sha); c != 409 {
		t.Fatalf("again: %d", c)
	}
	if c, b := e.do(t, "GET", "/api/v1/releases", tok, nil); c != 200 || !strings.Contains(string(b), "0123456789abcdef0123456789abcdef01234567") {
		t.Fatalf("list: %d %s", c, b)
	}
	if c, _ := e.do(t, "DELETE", "/api/v1/releases/9.9.9", tok, nil); c != 404 {
		t.Fatalf("delete unknown: %d", c)
	}
	if c, b := e.do(t, "DELETE", "/api/v1/releases/1.5.0+easycore.0123456789ab", tok, nil); c != 204 {
		t.Fatalf("delete: %d %s", c, b)
	}
	if es, _ := os.ReadDir(e.s.cfg.Releases); len(es) != 1 { // only .incoming is left
		t.Fatalf("left behind: %v", es)
	}
}

func TestReleaseRefusals(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	// not a kit bundle: no kit.bundle in it
	tree := relTempDir(t)
	bundleTree(t, tree, "1.5.0+easycore.aaaaaaaaaaaa", bundleCommit, "kit.bundle")
	tgz, sha := tarGz(t, tree)
	if c, b := e.upload(t, tok, tgz, sha); c != 422 || !strings.Contains(string(b), "kit.bundle") {
		t.Fatalf("no kit: %d %s", c, b)
	}
	if es, _ := os.ReadDir(e.s.cfg.Releases); len(es) != 1 {
		t.Fatalf("a refused bundle stayed staged: %v", es)
	}
	// garbage and a tampered file
	if c, _ := e.upload(t, tok, []byte("not a tarball"), ""); c != 422 {
		t.Fatalf("garbage: %d", c)
	}
	tree = relTempDir(t)
	bundleTree(t, tree, "1.5.0+easycore.bbbbbbbbbbbb", bundleCommit)
	if err := os.WriteFile(filepath.Join(tree, "bin/easycore-epdg-api"), []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	tgz, sha = tarGz(t, tree)
	if c, b := e.upload(t, tok, tgz, sha); c != 422 {
		t.Fatalf("tampered: %d %s", c, b)
	}
	if err := WriteBundleManifest(relTempDir(t), "1.0.0", "abc", ""); err == nil {
		t.Fatal("a manifest without a full commit")
	}
}

// stage uploads a bundle and returns its version.
func (e *env) stage(t *testing.T, tok string, drop ...string) string {
	t.Helper()
	const v = "1.5.0+easycore.0123456789ab"
	tree := relTempDir(t)
	bundleTree(t, tree, v, bundleCommit, drop...)
	tgz, sha := tarGz(t, tree)
	if c, b := e.upload(t, tok, tgz, sha); c != 201 {
		t.Fatalf("stage: %d %s", c, b)
	}
	return v
}

func (e *env) haSite(t *testing.T) {
	t.Helper()
	b, _ := os.ReadFile(e.s.cfg.Site)
	if err := os.WriteFile(e.s.cfg.Site, append(b, []byte("\nNODE_ID=a\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.s.cfg.Kit, "deploy"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"api.sh", "install.sh", "pair.sh"} { // the kit's scripts (the runner is a fake)
		if err := os.WriteFile(e.s.cfg.deploy(f), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func gitKey(e *env, rest string) string {
	return "git -c safe.directory=" + e.s.cfg.Kit + " -C " + e.s.cfg.Kit + " " + rest
}

func TestUpgradeFromAReleaseLoadsTheImagesAndInstallsTheBundlesBinaries(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.haSite(t)
	v := e.stage(t, tok)
	e.run.answer[gitKey(e, "rev-parse HEAD")] = strings.Repeat("a", 40) + "\n"
	e.run.answer[gitKey(e, "rev-parse FETCH_HEAD")] = bundleCommit + "\n"
	c, b := e.do(t, "POST", "/api/v1/upgrade", tok, map[string]any{"release": v, "restart_controller": true})
	if c != 202 {
		t.Fatalf("%d %s", c, b)
	}
	j := waitJob(t, e, tok, jobOf(t, b))
	if j.State != JobDone {
		t.Fatalf("job: %+v", j)
	}
	dir := e.s.releaseDir(v)
	order := []string{"fetch --quiet " + filepath.Join(dir, "kit.bundle") + " HEAD", "docker load -i " + filepath.Join(dir, "images/aaa.tar"), "docker load -i " + filepath.Join(dir, "images/epdg.tar"),
		"checkout --quiet --detach " + bundleCommit, "install.sh", "pair.sh --site " + e.s.cfg.Site + " controller --from " + filepath.Join(dir, "ha"), "pair.sh --site " + e.s.cfg.Site + " render",
		"api.sh install --binary " + filepath.Join(dir, "bin/easycore-epdg-api")}
	last := -1
	for _, want := range order {
		at := -1
		for i, c := range e.run.calls {
			if strings.Contains(c.Name+" "+strings.Join(c.Args, " "), want) {
				at = i
				break
			}
		}
		if at < 0 || at < last {
			t.Fatalf("%q ran at %d after %d; calls: %+v", want, at, last, e.run.calls)
		}
		if at > last {
			last = at
		}
	}
	for _, c := range e.run.calls {
		if (c.Name == "git" && (strings.Contains(strings.Join(c.Args, " "), "origin") || strings.Contains(strings.Join(c.Args, " "), "github"))) || strings.Contains(c.Name, "curl") {
			t.Fatalf("a bundle upgrade reached out: %+v", c)
		}
	}
}

func TestUpgradeFromAReleaseStopsAtEachFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		setup    func(e *env, dir string)
		want     string
		notAfter []string
	}{
		{"commit is not the manifest's", func(e *env, _ string) {
			e.run.answer[gitKey(e, "rev-parse FETCH_HEAD")] = strings.Repeat("b", 40) + "\n"
		}, "refusing", []string{"docker load", "checkout", "install.sh"}},
		{"local changes", func(e *env, _ string) { e.run.answer[gitKey(e, "status --porcelain")] = " M deploy/x\n" }, "local changes", []string{"docker load", "checkout"}},
		{"image load", func(e *env, _ string) { e.run.answer["docker load"] = "no space"; e.run.fail["docker load"] = true }, "docker load", []string{"checkout", "install.sh"}},
		{"tampered staged file", func(_ *env, dir string) {
			f := filepath.Join(dir, "images/aaa.tar")
			_ = os.Chmod(filepath.Dir(f), 0o755)
			_ = os.Chmod(f, 0o644)
			_ = os.WriteFile(f, []byte("x"), 0o644)
		}, "no longer matches", []string{"fetch", "docker load", "install.sh"}},
		{"install", func(e *env, _ string) {
			e.run.fail[e.s.cfg.deploy("install.sh")] = true
			e.run.answer[e.s.cfg.deploy("install.sh")] = "boom"
		}, "install.sh", []string{"pair.sh", "api.sh"}},
		{"controller", func(e *env, _ string) {
			e.run.fail[e.s.cfg.deploy("pair.sh")] = true
			e.run.answer[e.s.cfg.deploy("pair.sh")] = "boom"
		}, "pair.sh", []string{"api.sh"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			tok := e.claim(t)
			e.haSite(t)
			v := e.stage(t, tok)
			e.run.answer[gitKey(e, "rev-parse HEAD")] = strings.Repeat("a", 40) + "\n"
			e.run.answer[gitKey(e, "rev-parse FETCH_HEAD")] = bundleCommit + "\n"
			tc.setup(e, e.s.releaseDir(v))
			c, b := e.do(t, "POST", "/api/v1/upgrade", tok, map[string]any{"release": v})
			if c != 202 {
				t.Fatalf("%d %s", c, b)
			}
			j := waitJob(t, e, tok, jobOf(t, b))
			if j.State != JobFailed || !strings.Contains(j.Error, tc.want) {
				t.Fatalf("job: %+v", j)
			}
			for _, bad := range tc.notAfter {
				if e.run.ran(bad) {
					t.Fatalf("%q ran after the failure; calls: %+v", bad, e.run.calls)
				}
			}
		})
	}
}

func TestUpgradeReleaseArgumentChecks(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "POST", "/api/v1/upgrade", tok, map[string]any{"release": "9.9.9"}); c != 404 {
		t.Fatalf("unknown release: %d", c)
	}
	v := e.stage(t, tok)
	if c, _ := e.do(t, "POST", "/api/v1/upgrade", tok, map[string]any{"release": v, "ref": "main"}); c != 422 {
		t.Fatalf("release and ref: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/upgrade", tok, map[string]any{"release": "../../etc"}); c != 404 {
		t.Fatalf("path in the version: %d", c)
	}
}

func TestRestartControllerRefusesTheActiveNode(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "POST", "/api/v1/ha/restart-controller", tok, nil); c != 409 {
		t.Fatalf("no controller: %d", c)
	}
	e.run.answer["easycore-ha status -json"] = `{"node":"a","role":"active"}`
	if c, _ := e.do(t, "POST", "/api/v1/ha/restart-controller", tok, nil); c != 409 {
		t.Fatalf("active: %d", c)
	}
	e.run.answer["easycore-ha status -json"] = `{"node":"b","role":"standby"}`
	e.run.answer["easycore-ha version"] = "easycore-ha v0.6.0-aa.2\n"
	e.run.answer["systemctl show -p MainPID"] = "4242\n"
	e.run.answer["readlink /proc/4242/exe"] = "/usr/local/bin/easycore-ha\n"
	c, b := e.do(t, "POST", "/api/v1/ha/controller/restart", tok, map[string]any{"confirm": true})
	if c != 202 {
		t.Fatalf("standby: %d %s", c, b)
	}
	if j := waitJob(t, e, tok, jobOf(t, b)); j.State != JobDone || !e.run.ran("systemctl restart easycore-ha.service") || j.Result["running_version"] != "v0.6.0-aa.2" {
		t.Fatalf("job %+v calls %+v", j, e.run.calls)
	}
	// still stale after the restart: the job fails once the wait is over
	old := controllerSettle
	controllerSettle = 50 * time.Millisecond
	defer func() { controllerSettle = old }()
	e.run.answer["readlink /proc/4242/exe"] = "/usr/local/bin/easycore-ha (deleted)\n"
	c, b = e.do(t, "POST", "/api/v1/ha/restart-controller", tok, nil)
	if j := waitJob(t, e, tok, jobOf(t, b)); c != 202 || j.State != JobFailed || !strings.Contains(j.Error, "still not current") {
		t.Fatalf("stale: %d %+v", c, j)
	}
	// dual-active: refused while this node holds buckets
	e.pairSite(t, dualSite...)
	e.run.answer["easycore-ha buckets -json"] = bucketsJSON
	if c, b := e.do(t, "POST", "/api/v1/ha/controller/restart", tok, nil); c != 409 || !strings.Contains(string(b), "buckets.held") {
		t.Fatalf("holder: %d %s", c, b)
	}
}

// make bundle, end to end in a temp directory: a throw-away git repo with the files the script reads, a stub docker
// (save writes the tag into the file; run puts the API binary the test built into the output mount), the real
// manifest generator, then the real upload and upgrade.
func TestMakeBundleRoundTrip(t *testing.T) {
	for _, c := range []string{"bash", "git", "go", "tar"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skipf("%s is not installed", c)
		}
	}
	repo := relTempDir(t)
	kit, _ := filepath.Abs("../../..")
	for _, f := range []string{"Makefile", "deploy/pair.pin", "deploy/aaa/upstream/UPSTREAM", "tools/make-bundle.sh"} {
		b, err := os.ReadFile(filepath.Join(kit, f))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(repo, f)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "kit")
	headOut, _ := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	head := strings.TrimSpace(string(headOut))

	api := filepath.Join(relTempDir(t), "easycore-epdg-api")
	build := exec.Command("go", "build", "-o", api, "./cmd/easycore-epdg-api")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v %s", err, out)
	}
	bin := relTempDir(t)
	stub := `#!/bin/sh
case "$1" in
image) exit 1 ;;
build) exit 0 ;;
save) out=$3; shift 3; echo "image $*" > "$out" ;;
run) for a in "$@"; do case "$a" in *:/out) cp "$STUB_API" "${a%:/out}/easycore-epdg-api" ;; esac; done ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	ha := relTempDir(t)
	_ = os.WriteFile(filepath.Join(ha, "easycore-ha"), []byte("ha"), 0o755)
	_ = os.WriteFile(filepath.Join(ha, "easycore-ha.service"), []byte("unit"), 0o644)
	out := relTempDir(t)
	cmd := exec.Command("bash", filepath.Join(repo, "tools/make-bundle.sh"), "--out", out, "--ha-dist", ha)
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "STUB_API="+api)
	res, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make-bundle: %v\n%s", err, res)
	}
	lines := strings.Split(strings.TrimSpace(string(res)), "\n")
	tgzPath, shaLine := lines[len(lines)-2], lines[len(lines)-1]
	sha := strings.TrimPrefix(shaLine, "sha256 ")
	wantName := "easycore-epdg-1.5.0+easycore." + head[:12] + ".tar.gz"
	if filepath.Base(tgzPath) != wantName {
		t.Fatalf("bundle %s, want %s", tgzPath, wantName)
	}
	// the git bundle in it is a real one of HEAD
	un := relTempDir(t)
	if o, err := exec.Command("tar", "-xzf", tgzPath, "-C", un).CombinedOutput(); err != nil {
		t.Fatalf("tar: %v %s", err, o)
	}
	if o, err := exec.Command("git", "-C", repo, "bundle", "verify", filepath.Join(un, "kit.bundle")).CombinedOutput(); err != nil {
		t.Fatalf("git bundle verify: %v %s", err, o)
	}
	if b, _ := os.ReadFile(filepath.Join(un, "images/epdg.tar")); !strings.Contains(string(b), "easycore-epdg:"+head[:12]) {
		t.Fatalf("docker save was not given the install.sh tag: %s", b)
	}

	// upload it and upgrade from it
	e := newEnv(t)
	tok := e.claim(t)
	e.haSite(t)
	tgz, _ := os.ReadFile(tgzPath)
	if c, b := e.upload(t, tok, tgz, sha); c != 201 {
		t.Fatalf("upload: %d %s", c, b)
	}
	e.run.answer[gitKey(e, "rev-parse HEAD")] = strings.Repeat("a", 40) + "\n"
	e.run.answer[gitKey(e, "rev-parse FETCH_HEAD")] = head + "\n"
	c, b := e.do(t, "POST", "/api/v1/upgrade", tok, map[string]any{"release": "1.5.0+easycore." + head[:12]})
	if c != 202 {
		t.Fatalf("upgrade: %d %s", c, b)
	}
	if j := waitJob(t, e, tok, jobOf(t, b)); j.State != JobDone {
		t.Fatalf("job: %+v", j)
	}
	if !e.run.ran("docker load") || !e.run.ran("api.sh install --binary") || !e.run.ran("controller --from") {
		t.Fatalf("calls: %+v", e.run.calls)
	}
}

func (f *fakeRunner) count(sub string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c.Name+" "+strings.Join(c.Args, " "), sub) {
			n++
		}
	}
	return n
}

func staleController(e *env, role string, stale bool) {
	e.run.answer["easycore-ha status -json"] = `{"node":"b","role":"` + role + `"}`
	e.run.answer["easycore-ha version"] = "easycore-ha v0.5.6\n"
	e.run.answer["systemctl show -p MainPID"] = "4242\n"
	exe := "/usr/local/bin/easycore-ha"
	if stale {
		exe += " (deleted)"
	}
	e.run.answer["readlink /proc/4242/exe"] = exe + "\n"
}

func TestControllerStateIsReported(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	for _, c := range []struct {
		stale   bool
		running string
	}{{true, ""}, {false, "v0.5.6"}} {
		staleController(e, "standby", c.stale)
		code, b := e.do(t, "GET", "/api/v1/ha", tok, nil)
		var got struct {
			Controller ControllerState `json:"controller"`
		}
		if code != 200 || json.Unmarshal(b, &got) != nil {
			t.Fatalf("%d %s", code, b)
		}
		if got.Controller.Stale != c.stale || got.Controller.InstalledVersion != "v0.5.6" || got.Controller.RunningVersion != c.running || !got.Controller.Running {
			t.Fatalf("stale=%v: %+v", c.stale, got.Controller)
		}
	}
	if code, b := e.do(t, "GET", "/api/v1/status", tok, nil); code != 200 || !strings.Contains(string(b), `"controller"`) {
		t.Fatalf("status has the controller: %d %s", code, b)
	}
}

func TestStaleControllerRestartsOnlyOnAStandby(t *testing.T) {
	old := controllerSettle
	controllerSettle = 50 * time.Millisecond // the fake never becomes current
	defer func() { controllerSettle = old }()
	e := newEnv(t)
	ctx := context.Background()
	// the active node is never restarted, however often the check runs
	staleController(e, "active", true)
	e.s.reconcileController(ctx)
	e.s.reconcileController(ctx)
	// a controller that is not stale is left alone, on a standby too
	staleController(e, "standby", false)
	e.s.reconcileController(ctx)
	// an unpaired node (no controller answer) is left alone
	e.run.answer["easycore-ha status -json"] = ""
	staleController(e, "standby", true)
	e.run.answer["easycore-ha status -json"] = ""
	e.s.reconcileController(ctx)
	time.Sleep(100 * time.Millisecond)
	if n := e.run.count("systemctl restart easycore-ha.service"); n != 0 {
		t.Fatalf("restarted %d times where it must not", n)
	}
	// stale on a standby: restarted once, audited, and not again for the same process
	staleController(e, "standby", true)
	e.s.reconcileController(ctx)
	e.s.reconcileController(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for e.run.count("systemctl restart easycore-ha.service") == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := e.run.count("systemctl restart easycore-ha.service"); n != 1 {
		t.Fatalf("restarts: %d, want 1", n)
	}
	al, _ := os.ReadFile(e.s.cfg.AuditLog)
	if !strings.Contains(string(al), "restart_controller.auto") {
		t.Fatalf("audit: %s", al)
	}
	// the active node's controller is refreshed once it is a standby (a new process shows as a new key)
	staleController(e, "active", true)
	e.s.reconcileController(ctx)
	staleController(e, "standby", true)
	e.run.answer["systemctl show -p MainPID"] = "5151\n"
	e.run.answer["readlink /proc/5151/exe"] = "/usr/local/bin/easycore-ha (deleted)\n"
	e.s.reconcileController(ctx)
	deadline = time.Now().Add(3 * time.Second)
	for e.run.count("systemctl restart easycore-ha.service") < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := e.run.count("systemctl restart easycore-ha.service"); n != 2 {
		t.Fatalf("restarts after the standby change: %d, want 2", n)
	}
}
