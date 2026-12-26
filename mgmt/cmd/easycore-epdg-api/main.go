// easycore-epdg-api is the ePDG kit's management API (see internal/mgmt).
//
//	easycore-epdg-api serve [-listen ADDR:PORT] [-kit DIR]   run the API (the systemd service)
//	easycore-epdg-api owner-code                              make the one-use owner code (root, 1 h)
//	easycore-epdg-api owner-show                              who owns this node
//	easycore-epdg-api owner-release                           take the node back (root, audited)
//	easycore-epdg-api fingerprint                             the API certificate's SHA-256 fingerprint
//	easycore-epdg-api merge-overrides KIND RENDERED OVERRIDES  merge the stack settings overrides into a rendered file (install.sh)
//	easycore-epdg-api version
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Easy5GCore/EasyCore-ePDG/mgmt/internal/mgmt"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: easycore-epdg-api serve|owner-code|owner-show|owner-release|fingerprint|version")
		os.Exit(2)
	}
	cmd := os.Args[1]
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
	fs.StringVar(&cfg.Listen, "listen", os.Getenv("EPDG_API_LISTEN"), "management address and port (192.0.2.101:8443)")
	fs.StringVar(&cfg.Kit, "kit", os.Getenv("EPDG_KIT"), "the EasyCore-ePDG checkout")
	fs.StringVar(&cfg.Etc, "etc", "", "state directory of the owner record (default /etc/easycore-epdg)")
	fs.StringVar(&cfg.Site, "site", "", "the site file (default /etc/epdg/site.env)")
	_ = fs.Parse(os.Args[2:])
	if cmd == "version" {
		fmt.Println(mgmt.Version)
		return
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
		code, exp, err := s.MakeCode()
		if err != nil {
			fatal(err.Error())
		}
		fmt.Printf("%s\n\nOne use, valid until %s. Give it to EasyManager (Cluster, Adopt and Own, ePDG).\n", code, exp.Local().Format("2006-01-02 15:04:05 MST"))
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

func fatal(m string) { fmt.Fprintln(os.Stderr, "easycore-epdg-api:", m); os.Exit(1) }
