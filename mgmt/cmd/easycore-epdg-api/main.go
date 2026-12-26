// easycore-epdg-api is the ePDG kit's management API (see internal/mgmt).
//
//	easycore-epdg-api serve [-listen ADDR:PORT] [-kit DIR]   run the API (the systemd service)
//	easycore-epdg-api owner-code [-json]                      make the one-use owner code (root, 1 h); -json: code, expires, address, fingerprint
//	easycore-epdg-api owner-show                              who owns this node
//	easycore-epdg-api owner-release                           take the node back (root, audited)
//	easycore-epdg-api fingerprint                             the API certificate's SHA-256 fingerprint
//	easycore-epdg-api merge-overrides KIND RENDERED OVERRIDES  merge the stack settings overrides into a rendered file (install.sh)
//	easycore-epdg-api bundle-manifest DIR VERSION COMMIT [MIN_UPGRADE_FROM]  write DIR/release.json (make bundle)
//	easycore-epdg-api bundle-sign DIR KEY_FILE                write DIR/release.sig, the signature of release.json
//	easycore-epdg-api hostjob run|revert|confirm ID | process | guard | reconcile   the OS-settings jobs (revert timer, detached units, boot guard)
//	easycore-epdg-api version
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Easy5GCore/EasyCore-ePDG/mgmt/internal/mgmt"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: easycore-epdg-api serve|owner-code|owner-show|owner-release|fingerprint|version")
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "bundle-manifest": // bundle-manifest DIR VERSION COMMIT [MIN_UPGRADE_FROM]
		if len(os.Args) < 5 || len(os.Args) > 6 {
			fatal("usage: bundle-manifest DIR VERSION COMMIT [MIN_UPGRADE_FROM]")
		}
		minFrom := ""
		if len(os.Args) == 6 {
			minFrom = os.Args[5]
		}
		if err := mgmt.WriteBundleManifest(os.Args[2], os.Args[3], os.Args[4], minFrom); err != nil {
			fatal(err.Error())
		}
		return
	case "bundle-sign": // bundle-sign DIR KEY_FILE
		if len(os.Args) != 4 {
			fatal("usage: bundle-sign DIR KEY_FILE")
		}
		if err := mgmt.SignBundleManifest(os.Args[2], os.Args[3]); err != nil {
			fatal(err.Error())
		}
		return
	}
	if cmd == "merge-overrides" {
		if len(os.Args) != 5 {
			fatal("usage: merge-overrides epdg|aaa RENDERED_FILE OVERRIDES_FILE")
		}
		if err := mgmt.MergeFiles(os.Args[2], os.Args[3], os.Args[4]); err != nil {
			fatal(err.Error())
		}
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var cfg mgmt.Config
	env := installedEnv(envFile)
	fs.StringVar(&cfg.Listen, "listen", env("EPDG_API_LISTEN"), "management address and port (192.0.2.101:8443)")
	fs.StringVar(&cfg.Kit, "kit", env("EPDG_KIT"), "the EasyCore-ePDG checkout")
	fs.StringVar(&cfg.Etc, "etc", "", "state directory of the owner record (default /etc/easycore-epdg)")
	fs.StringVar(&cfg.Site, "site", "", "the site file (default /etc/epdg/site.env)")
	fs.StringVar(&cfg.LocalSock, "socket", "", "the root socket (default /run/easycore-epdg-api/local.sock)")
	asJSON := fs.Bool("json", false, "owner-code: print the code, its expiry, the node's address and its certificate fingerprint as JSON")
	_ = fs.Parse(os.Args[2:])
	if cmd == "version" {
		fmt.Println(mgmt.Version)
		return
	}
	if cmd == "hostjob" { // hostjob run|revert|confirm ID | process | guard | reconcile (the revert timer, detached jobs, boot guard)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(mgmt.HostJobCLI(ctx, cfg, fs.Args(), os.Stdout))
	}
	s := mgmt.New(cfg, nil, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	switch cmd {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if cfg.Listen == "" || cfg.Kit == "" {
			fatal("serve needs -listen and -kit (or EPDG_API_LISTEN and EPDG_KIT)")
		}
		if err := s.Serve(ctx); err != nil {
			fatal(err.Error())
		}
	case "owner-code":
		if os.Geteuid() != 0 {
			fatal("run as root")
		}
		ci, err := ownerCode(s, cfg)
		if err != nil {
			fatal(err.Error())
		}
		if *asJSON {
			b, _ := json.Marshal(ci)
			fmt.Println(string(b))
			return
		}
		fmt.Printf("%s\n\nOne use, valid until %s. Give it to EasyManager (Cluster, Adopt and Own, ePDG).\n", ci.Code, ci.Expires.Local().Format("2006-01-02 15:04:05 MST"))
	case "owner-show":
		fmt.Println(s.OwnerSummary())
	case "owner-release":
		if os.Geteuid() != 0 {
			fatal("run as root")
		}
		if err := s.ReleaseOwner("root (easycore-epdg-api owner-release)"); err != nil {
			fatal(err.Error())
		}
		fmt.Println("released: the kit's scripts are free again")
	case "fingerprint":
		fp, err := s.Fingerprint()
		if err != nil {
			fatal(err.Error())
		}
		fmt.Println(fp)
	default:
		fatal("unknown command " + cmd)
	}
}

// ownerCode asks the running API through the root socket (one writer of the offer), and makes the code itself when
// the API is not running.
func ownerCode(s *mgmt.Server, cfg mgmt.Config) (mgmt.CodeInfo, error) {
	sock := cfg.LocalSock
	if sock == "" {
		sock = mgmt.Config{}.Defaults().LocalSock
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ci, err := mgmt.LocalOwnerCode(ctx, sock)
	if err == nil || errors.Is(err, mgmt.ErrOwnedAlready) {
		return ci, err
	}
	return s.MakeCodeInfo()
}

func fatal(m string) { fmt.Fprintln(os.Stderr, "easycore-epdg-api:", m); os.Exit(1) }

// envFile is the environment deploy/api.sh writes for the service.
var envFile = "/etc/easycore-epdg/api.env"

// installedEnv returns a lookup that prefers the process environment and
// falls back to the installed api.env, so the root commands run by hand
// (owner-code, owner-show, owner-release, fingerprint) know the listen
// address and kit the service uses without repeating them as flags.
func installedEnv(path string) func(string) string {
	file := map[string]string{}
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			file[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return func(key string) string {
		if v := os.Getenv(key); v != "" {
			return v
		}
		return file[key]
	}
}
