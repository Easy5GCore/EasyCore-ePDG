package mgmt

// The operating-system settings (see oskinds.go, oshttp.go): every change to a root file goes through a hostjob kind
// that runs inside this API (it runs as root), and every kind touches the host only through osHost, so the tests run
// the kinds against an in-memory host.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// osHost is the part of the host the OS-settings kinds use.
type osHost interface {
	ReadFile(path string) ([]byte, error)
	// Stat returns the permission bits of an existing file.
	Stat(path string) (os.FileMode, error)
	// WriteFile replaces the file atomically (parent directories are made).
	WriteFile(path string, data []byte, mode os.FileMode) error
	// Remove deletes a file; a file that does not exist is not an error.
	Remove(path string) error
	Rename(from, to string) error
	// Run runs argv (never a shell) as root and returns stdout and stderr together.
	Run(ctx context.Context, argv []string, stdin string) (string, error)
}

// realHost is the host this process runs on.
type realHost struct{}

func (realHost) ReadFile(p string) ([]byte, error) { return os.ReadFile(p) }
func (realHost) Stat(p string) (os.FileMode, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return 0, err
	}
	return fi.Mode().Perm(), nil
}
func (realHost) WriteFile(p string, data []byte, mode os.FileMode) error {
	return writeFile(p, data, mode)
}
func (realHost) Remove(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
func (realHost) Rename(a, b string) error { return os.Rename(a, b) }
func (realHost) Run(ctx context.Context, argv []string, stdin string) (string, error) {
	if len(argv) == 0 {
		return "", errors.New("no command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	out := buf.String()
	if len(out) > 1<<20 {
		out = out[len(out)-1<<20:]
	}
	if err != nil {
		return out, errors.New(argv[0] + ": " + err.Error() + ": " + tail(out, 4))
	}
	return out, nil
}

// ---- snapshots: what a confirmable change must put back

type snapEntry struct {
	Path    string `json:"path"`
	Existed bool   `json:"existed"`
	Mode    uint32 `json:"mode"`
	Content []byte `json:"content,omitempty"`
}

type snapshot struct {
	Entries []snapEntry       `json:"entries"`
	Extra   map[string]string `json:"extra,omitempty"`
}

func (c Config) snapFile(id string) string { return filepath.Join(c.State, "os-snap", id+".json") }

// take records the files (and their absence) before a change.
func takeSnapshot(h osHost, cfg Config, id string, extra map[string]string, paths ...string) error {
	sn := snapshot{Extra: extra}
	for _, p := range paths {
		e := snapEntry{Path: p}
		if b, err := h.ReadFile(p); err == nil {
			e.Existed, e.Content = true, b
			if m, err := h.Stat(p); err == nil {
				e.Mode = uint32(m)
			} else {
				e.Mode = 0o644
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		sn.Entries = append(sn.Entries, e)
	}
	b, err := json.Marshal(sn)
	if err != nil {
		return err
	}
	return h.WriteFile(cfg.snapFile(id), b, 0o600)
}

// loadSnapshot reads it back; (nil, nil) when there is none.
func loadSnapshot(h osHost, cfg Config, id string) (*snapshot, error) {
	b, err := h.ReadFile(cfg.snapFile(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sn snapshot
	if err := json.Unmarshal(b, &sn); err != nil {
		return nil, err
	}
	return &sn, nil
}

// restoreSnapshot puts the files back and returns the snapshot (nil when there was none: nothing to undo).
func restoreSnapshot(h osHost, cfg Config, id string) (*snapshot, error) {
	sn, err := loadSnapshot(h, cfg, id)
	if err != nil || sn == nil {
		return nil, err
	}
	var errs []error
	for _, e := range sn.Entries {
		if e.Existed {
			errs = append(errs, h.WriteFile(e.Path, e.Content, os.FileMode(e.Mode)))
		} else {
			errs = append(errs, h.Remove(e.Path))
		}
	}
	return sn, errors.Join(errs...)
}

func dropSnapshot(h osHost, cfg Config, id string) { _ = h.Remove(cfg.snapFile(id)) }
