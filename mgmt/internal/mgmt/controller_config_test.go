package mgmt

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
