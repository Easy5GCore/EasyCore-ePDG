package s2b

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// NextRestartCounter reads the Restart Counter in the state file at path
// (decimal 0-255; a missing, unreadable or invalid file counts as 0), adds 1
// modulo 256 and writes the result back durably. It returns the new value
// even when the write fails, together with the write error, so the ePDG still
// runs with the incremented counter. An empty path returns 0 and no error:
// the counter is not kept. TS 29.274 §7.1.2, §8.5: the counter increases at
// every restart of the node so a peer can drop sessions of the old instance.
func NextRestartCounter(path string) (uint8, error) {
	if path == "" {
		return 0, nil
	}
	var prev uint8
	if b, err := os.ReadFile(path); err == nil {
		if v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 8); err == nil {
			prev = uint8(v)
		}
	}
	next := prev + 1 // wraps at 256
	return next, writeFileDurable(path, []byte(strconv.Itoa(int(next))+"\n"))
}

// writeFileDurable replaces path with data: write a temporary file in the
// same directory, fsync it, rename it over path, fsync the directory.
func writeFileDurable(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("rename temp file: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open directory: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("fsync directory: %w", err)
	}
	return nil
}
