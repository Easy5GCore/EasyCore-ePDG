package mgmt

// The node's own doors: the root socket that makes owner codes, and the owner preseed taken at the first start.
//
// POST /api/v1/owner/code answers only the node itself, and the API listens on the management address, never on
// loopback, so that route could not be reached. The root socket (/run/easycore-epdg-api/local.sock, 0600, a unix
// socket in a 0700 directory) is the node itself: `easycore-epdg-api owner-code` and the hypervisor's guest agent
// (which runs as root) reach it, nobody else on the host does. Only the owner-code route and the health route are on it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ownerclaim"
)

func (c Config) preseedFile() string { return c.Preseed }

// localHandler is what the root socket serves.
func (s *Server) localHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		s.json(w, 200, map[string]any{"ok": true, "product": Spec.Product, "version": Version, "local": true})
	})
	m.HandleFunc("POST /api/v1/owner/code", func(w http.ResponseWriter, r *http.Request) { s.mintCode(w) })
	return s.recoverer(m)
}

// serveLocal listens on the root socket until ctx ends. A socket that cannot be made is logged: the API itself
// still serves, and `easycore-epdg-api owner-code` falls back to making the code directly.
func (s *Server) serveLocal(ctx context.Context) {
	p := s.cfg.LocalSock
	if p == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		s.log.Warn("the root socket's directory cannot be made", "path", p, "err", err)
		return
	}
	_ = os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		s.log.Warn("the root socket cannot be opened", "path", p, "err", err)
		return
	}
	if err := os.Chmod(p, 0o600); err != nil {
		_ = ln.Close()
		s.log.Warn("the root socket's mode cannot be set", "path", p, "err", err)
		return
	}
	srv := &http.Server{Handler: s.localHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
		_ = os.Remove(p)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.log.Warn("the root socket stopped", "err", err)
	}
}

// LocalOwnerCode asks the running API, through the root socket sock, to make the owner code.
func LocalOwnerCode(ctx context.Context, sock string) (CodeInfo, error) {
	cl := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
	defer cl.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://local/api/v1/owner/code", nil)
	if err != nil {
		return CodeInfo{}, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return CodeInfo{}, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusConflict {
		return CodeInfo{}, ErrOwnedAlready
	}
	if resp.StatusCode != 200 {
		var p struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(b, &p)
		return CodeInfo{}, fmt.Errorf("the API answered %d: %s", resp.StatusCode, p.Detail)
	}
	var ci CodeInfo
	if err := json.Unmarshal(b, &ci); err != nil {
		return CodeInfo{}, err
	}
	return ci, nil
}

// takePreseed is the first-start step of a node whose manager preseeded it: the preseed file becomes the node's
// offer (no code: only the manager, which holds the secret, can claim), bound to the certificate that exists now, and
// the file and its copies are shredded whatever the outcome. A node that is owned already only shreds.
func (s *Server) takePreseed() {
	path := s.cfg.preseedFile()
	if _, err := os.Stat(path); err != nil {
		return
	}
	if o, _ := s.loadOwner(); o != nil {
		_ = ownerclaim.Shred(append([]string{path}, s.cfg.PreseedExtra...)...)
		s.audit.Write(AuditEntry{Actor: "root", Action: "owner.preseed", Result: "ignored: the node is owned already"})
		return
	}
	ap, err := netip.ParseAddrPort(s.cfg.Listen)
	var fp string
	if err == nil {
		fp, err = s.certFingerprint()
	}
	if err != nil {
		_ = ownerclaim.Shred(append([]string{path}, s.cfg.PreseedExtra...)...)
		s.audit.Write(AuditEntry{Actor: "root", Action: "owner.preseed", Result: "failed: " + err.Error()})
		s.log.Error("the owner preseed was shredded without being used", "err", err)
		return
	}
	of, err := Spec.TakePreseed(path, s.cfg.PreseedExtra, ap, fp, s.cfg.Now())
	if err == nil && of != nil {
		err = s.saveOffer(of)
	}
	if err != nil {
		s.audit.Write(AuditEntry{Actor: "root", Action: "owner.preseed", Result: "failed: " + err.Error()})
		s.log.Error("the owner preseed was not taken", "err", err)
		return
	}
	s.audit.Write(AuditEntry{Actor: "root", Action: "owner.preseed", Target: of.ID, Result: "ok", Detail: map[string]any{"expires": of.Expires}})
	s.log.Info("the node is preseeded: its manager can claim it until the preseed expires", "expires", of.Expires)
}
