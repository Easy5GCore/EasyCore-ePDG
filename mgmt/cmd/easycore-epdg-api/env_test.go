package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstalledEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), "api.env")
	body := "# Written by deploy/api.sh.\nEPDG_API_LISTEN=192.0.2.101:8443\nEPDG_KIT=\"/usr/local/src/EasyCore-ePDG\"\n\nnot a pair\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EPDG_API_LISTEN", "")
	t.Setenv("EPDG_KIT", "/opt/override")
	env := installedEnv(p)
	if got := env("EPDG_API_LISTEN"); got != "192.0.2.101:8443" {
		t.Errorf("listen from the file: %q", got)
	}
	if got := env("EPDG_KIT"); got != "/opt/override" {
		t.Errorf("the environment wins: %q", got)
	}
	if got := installedEnv(filepath.Join(t.TempDir(), "missing"))("EPDG_API_LISTEN"); got != "" {
		t.Errorf("no file: %q", got)
	}
}
