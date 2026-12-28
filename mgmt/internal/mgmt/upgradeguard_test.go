package mgmt

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pairOld = "#!/bin/bash\nx=1\ngen_epdg_yaml() {\n\techo status_url: http://192.0.2.10:8080/api/v1/status\n}\ncmd_render() { :; }\n"

func TestControllerConfigDiffers(t *testing.T) {
	same := strings.Replace(pairOld, "cmd_render() { :; }", "cmd_render() { echo other; }", 1)
	if controllerConfigDiffers(pairOld, same) {
		t.Fatal("a change outside the generator must not count")
	}
	if !controllerConfigDiffers(pairOld, strings.Replace(pairOld, "192.0.2.10", "127.0.0.1", 1)) {
		t.Fatal("a changed status_url must count")
	}
	if !controllerConfigDiffers("#!/bin/bash\n", pairOld) {
		t.Fatal("a script without the generator differs from one with it")
	}
}

func TestControllerConfigStaleness(t *testing.T) {
	e := newEnv(t)
	cfgFile := e.s.haConfigPath()
	if err := os.MkdirAll(filepath.Dir(cfgFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, []byte("status_url: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	staleController(e, "standby", false)
	// process older than the file: config stale
	e.run.answer["ps -o etimes= -p 4242"] = "3600\n"
	c := e.s.controllerState(context.Background())
	if !c.Stale || c.StaleReason != "config" || c.RunningVersion == "" {
		t.Fatalf("old process, new file: %+v", c)
	}
	// process started after the file was written: not stale
	_ = os.Chtimes(cfgFile, time.Now().Add(-2*time.Hour), time.Now().Add(-2*time.Hour))
	if c = e.s.controllerState(context.Background()); c.Stale || c.StaleReason != "" {
		t.Fatalf("new process: %+v", c)
	}
	// the binary reason wins, and an unreadable age is not stale
	staleController(e, "standby", true)
	_ = os.Chtimes(cfgFile, time.Now(), time.Now())
	if c = e.s.controllerState(context.Background()); c.StaleReason != "binary" {
		t.Fatalf("binary: %+v", c)
	}
	staleController(e, "standby", false)
	e.run.answer["ps -o etimes= -p 4242"] = "n/a\n"
	if c = e.s.controllerState(context.Background()); c.Stale {
		t.Fatalf("unreadable age: %+v", c)
	}
}

func TestConfigStaleControllerRestartsOnStandbyOnly(t *testing.T) {
	e := newEnv(t)
	if err := os.MkdirAll(filepath.Dir(e.s.haConfigPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(e.s.haConfigPath(), []byte("x\n"), 0o644)
	e.run.answer["ps -o etimes= -p 4242"] = "3600\n"
	staleController(e, "active", false)
	e.s.reconcileController(context.Background())
	time.Sleep(100 * time.Millisecond)
	if n := e.run.count("systemctl restart easycore-ha.service"); n != 0 {
		t.Fatalf("restarted the active node's controller %d times", n)
	}
	staleController(e, "standby", false)
	e.s.reconcileController(context.Background())
	deadline := time.Now().Add(3 * time.Second)
	for e.run.count("systemctl restart easycore-ha.service") == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := e.run.count("systemctl restart easycore-ha.service"); n != 1 {
		t.Fatalf("restarts: %d, want 1", n)
	}
}

func TestUpgradeRefusedOnActiveNodeWhenControllerConfigChanges(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	_ = os.WriteFile(e.s.cfg.Site, []byte(siteText+"NODE_ID=a\n"), 0o644)
	sum := strings.Repeat("a", 40)
	git := "git -c safe.directory=" + e.s.cfg.Kit + " -C " + e.s.cfg.Kit + " "
	e.run.answer[git+"fetch"] = ""
	e.run.answer[git+"rev-parse FETCH_HEAD"] = sum + "\n"
	e.run.answer[git+"show HEAD:deploy/pair.sh"] = pairOld
	e.run.answer[git+"show "+sum+":deploy/pair.sh"] = strings.Replace(pairOld, "192.0.2.10", "127.0.0.1", 1)
	body := map[string]any{"ref": "v9", "expected_commit": sum}

	e.run.answer["easycore-ha status -json"] = `{"node":"a","role":"active"}`
	if c, b := e.do(t, "POST", "/api/v1/upgrade", tok, body); c != 409 || !strings.Contains(string(b), "Upgrade the standby") {
		t.Fatalf("active node: %d %s", c, b)
	}
	// the standby is upgraded as usual, the active node with force too
	e.run.answer["easycore-ha status -json"] = `{"node":"a","role":"standby"}`
	if c, b := e.do(t, "POST", "/api/v1/upgrade", tok, body); c != 202 {
		t.Fatalf("standby: %d %s", c, b)
	}
	waitJobs(e)
	e.run.answer["easycore-ha status -json"] = `{"node":"a","role":"active"}`
	body["force"] = true
	if c, b := e.do(t, "POST", "/api/v1/upgrade", tok, body); c != 202 {
		t.Fatalf("force: %d %s", c, b)
	}
	waitJobs(e)
	// an upgrade that leaves the controller's configuration alone is not refused on the active node
	delete(body, "force")
	e.run.answer[git+"show "+sum+":deploy/pair.sh"] = pairOld + "# newer\n"
	if c, b := e.do(t, "POST", "/api/v1/upgrade", tok, body); c != 202 {
		t.Fatalf("unchanged config: %d %s", c, b)
	}
	waitJobs(e)
}

func waitJobs(e *env) {
	for i := 0; i < 300; i++ {
		busy := false
		for _, j := range e.s.jobs.List() {
			busy = busy || j.State == JobQueued || j.State == JobRunning
		}
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
