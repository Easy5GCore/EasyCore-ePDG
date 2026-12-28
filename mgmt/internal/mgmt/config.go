// Package mgmt is the ePDG kit's management API: the daemon easycore-epdg-api.
// It is owned by one EasyManager (the same owner claim the packet core and
// EasyIMS use, EasyCore-HA's ownerclaim) and drives the kit's own scripts
// (deploy/*.sh) as serialised, audited jobs. It has no web UI and no users:
// the owner token is the only credential, and the one-use owner code is made
// on the node by root.
package mgmt

import (
	"os"
	"path/filepath"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/diag"
)

// Version is set at build time (-ldflags -X).
var Version = "dev"

// Config is where the daemon finds the kit and keeps its state. The zero
// value of each field takes the default (Defaults).
type Config struct {
	Listen string // management address and port ("192.0.2.101:8443")
	Kit    string // the checkout of EasyCore-ePDG whose deploy/*.sh are run
	Etc    string // /etc/easycore-epdg: owner.json, offer.json, tls
	State  string // /var/lib/easycore-epdg-api: jobs scratch, settings bases, pending revert
	Prefix string // /opt/epdg
	Site   string // /etc/epdg/site.env
	// NodeExporter is the URL of the host's node-exporter (default http://127.0.0.1:9100/metrics); tests point it at a stub.
	NodeExporter string
	AuditLog     string // /var/log/easycore-epdg/api-audit.jsonl
	// ConfirmWindow is how long a network change waits for a confirm.
	ConfirmWindow time.Duration
	// LocalSock is the root-only unix socket that makes owner codes (default /run/easycore-epdg-api/local.sock).
	LocalSock string
	// Preseed is the owner preseed the manager put in the node's seed (default <Etc>/owner-preseed.json), and
	// PreseedExtra the copies of it to shred with it (cloud-init's user data).
	Preseed      string
	PreseedExtra []string
	// HAControl is the controller's control socket (default /run/epdg/ha/control.sock), HAPairKey its pair key.
	HAControl string
	HAPairKey string
	// AdminBase is the ePDG admin API's base URL (tests set it); empty: http://127.0.0.1:<api.listen_port> (the loopback address the daemon binds).
	AdminBase string
	Now       func() time.Time
	// Bin is this binary's installed path: the revert timer and the detached jobs run "<Bin> hostjob ..." (default
	// /usr/local/bin/easycore-epdg-api).
	Bin string
	// OSConfirmWindow is how long a management NIC, firewall or SSH access change waits for its confirm (default 120 s;
	// at least 5 s).
	OSConfirmWindow time.Duration
	// Releases is where verified release bundles are staged (default <State>/releases), ReleaseKeys the trusted
	// release public keys (default <Etc>/release-keys.d).
	Releases    string
	ReleaseKeys string
	// DiagExec runs the diagnostics' programs; nil is the real runner (tests set a fake).
	DiagExec diag.Exec
	// InspectDir is where mock-restore stages are unpacked (default /run/easycore-epdg-api/inspect, which is tmpfs;
	// <State>/inspect when that is missing or too small). HostRoot is put in front of every live path the inspect reads (tests).
	InspectDir string
	HostRoot   string
}

// Defaults fills what is empty.
func (c Config) Defaults() Config {
	d := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	d(&c.Etc, "/etc/easycore-epdg")
	d(&c.State, "/var/lib/easycore-epdg-api")
	d(&c.Prefix, "/opt/epdg")
	d(&c.Site, "/etc/epdg/site.env")
	d(&c.AuditLog, "/var/log/easycore-epdg/api-audit.jsonl")
	d(&c.LocalSock, "/run/easycore-epdg-api/local.sock")
	d(&c.Preseed, filepath.Join(c.Etc, "owner-preseed.json"))
	d(&c.Releases, filepath.Join(c.State, "releases"))
	d(&c.ReleaseKeys, filepath.Join(c.Etc, "release-keys.d"))
	d(&c.HAControl, "/run/epdg/ha/control.sock")
	d(&c.HAPairKey, "/etc/epdg/ha/pair.key")
	if c.PreseedExtra == nil {
		c.PreseedExtra = []string{"/var/lib/cloud/instance/user-data.txt*", "/var/lib/cloud/instances/*/user-data.txt*"}
	}
	if c.OSConfirmWindow == 0 {
		c.OSConfirmWindow = 120 * time.Second
	}
	if c.ConfirmWindow == 0 {
		c.ConfirmWindow = 120 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

func (c Config) deploy(script string) string { return filepath.Join(c.Kit, "deploy", script) }
func (c Config) ownerFile() string           { return filepath.Join(c.Etc, "owner.json") }
func (c Config) offerFile() string           { return filepath.Join(c.Etc, "offer.json") }
func (c Config) certFile() string            { return filepath.Join(c.Etc, "tls", "api.crt") }
func (c Config) keyFile() string             { return filepath.Join(c.Etc, "tls", "api.key") }

// writeFile writes atomically with the mode.
func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
