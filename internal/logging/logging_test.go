package logging

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vectorcore-epdg/internal/config"
)

func capture(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	old := stderr
	stderr = &b
	t.Cleanup(func() { stderr = old })
	return &b
}

func TestConsoleOnlyNoFile(t *testing.T) {
	b := capture(t)
	l, err := New(config.LoggingConfig{Level: "info", Console: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	l.Debug("hidden")
	l.Info("shown")
	if strings.Contains(b.String(), "hidden") || !strings.Contains(b.String(), "shown") {
		t.Fatalf("console output = %q", b.String())
	}
}

func TestNoSinkIsAnError(t *testing.T) {
	capture(t)
	if _, err := New(config.LoggingConfig{Level: "info"}, false); err == nil {
		t.Fatal("want no logging sink error")
	}
}

func TestDebugConsoleSingleHandler(t *testing.T) {
	b := capture(t)
	l, err := New(config.LoggingConfig{Level: "info", Console: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	l.Debug("dbg")
	if n := strings.Count(b.String(), "dbg"); n != 1 {
		t.Fatalf("debug line written %d times: %q", n, b.String())
	}
}

func TestFileAndConsole(t *testing.T) {
	b := capture(t)
	f := filepath.Join(t.TempDir(), "sub", "epdg.log")
	l, err := New(config.LoggingConfig{Level: "info", File: f, Console: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	l.Info("both")
	l.Close()
	if !strings.Contains(b.String(), "both") {
		t.Fatalf("console = %q", b.String())
	}
	data, err := readFile(f)
	if err != nil || !strings.Contains(data, "both") {
		t.Fatalf("file = %q %v", data, err)
	}
}

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}
