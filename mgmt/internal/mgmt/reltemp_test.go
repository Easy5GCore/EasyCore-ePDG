package mgmt

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// relTempDir is t.TempDir for tests that stage releases: staging makes a release tree read-only, which a
// non-root test run (CI) cannot remove, so open its directories again before the temp dir is cleaned up.
func relTempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	return d
}
