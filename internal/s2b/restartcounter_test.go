package s2b

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNextRestartCounter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "restart-counter")

	// Missing file counts as 0.
	if got, err := NextRestartCounter(path); err != nil || got != 1 {
		t.Fatalf("first start = %d, %v; want 1", got, err)
	}
	if b, _ := os.ReadFile(path); strings.TrimSpace(string(b)) != "1" {
		t.Fatalf("file = %q", b)
	}
	if got, _ := NextRestartCounter(path); got != 2 {
		t.Fatalf("second start = %d, want 2", got)
	}

	// A controller wrote a higher value: +1 applies to it.
	if err := os.WriteFile(path, []byte("200\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := NextRestartCounter(path); got != 201 {
		t.Fatalf("after external write = %d, want 201", got)
	}

	// Wraps modulo 256.
	_ = os.WriteFile(path, []byte("255"), 0o644)
	if got, _ := NextRestartCounter(path); got != 0 {
		t.Fatalf("wrap = %d, want 0", got)
	}

	// Garbage and out-of-range values count as 0.
	for _, junk := range []string{"abc", "256", "-1", ""} {
		_ = os.WriteFile(path, []byte(junk), 0o644)
		if got, _ := NextRestartCounter(path); got != 1 {
			t.Fatalf("junk %q = %d, want 1", junk, got)
		}
	}

	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("directory has %d entries, want 1", len(entries))
	}
}

func TestNextRestartCounterEmptyPath(t *testing.T) {
	if got, err := NextRestartCounter(""); got != 0 || err != nil {
		t.Fatalf("got %d, %v", got, err)
	}
}

func TestNextRestartCounterWriteFailureStillIncrements(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-dir", "restart-counter")
	got, err := NextRestartCounter(path)
	if got != 1 || err == nil {
		t.Fatalf("got %d, %v; want 1 and an error", got, err)
	}
}

func TestClientSendsRestartCounterInRecovery(t *testing.T) {
	c := NewClient(testConfig(), slog.Default())
	c.SetRestartCounter(9)
	p := c.createSessionPayload(CreateSessionRequest{}, 0, 0, 1, 2)
	ies, err := decodeIEs(p)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := parseRecoveryPresent(ies); !ok || r != 9 {
		t.Fatalf("Create Session Recovery = %d, %v; want 9", r, ok)
	}
}
