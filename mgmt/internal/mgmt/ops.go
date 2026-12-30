package mgmt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request, _ *Owner) {
	jobs := make([]any, 0)
	for _, j := range s.jobs.List() {
		jobs = append(jobs, j)
	}
	for _, v := range s.os.views() {
		jobs = append(jobs, v)
	}
	s.json(w, 200, map[string]any{"jobs": jobs})
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request, _ *Owner) {
	j, ok := s.jobs.Get(r.PathValue("id"))
	if !ok {
		if hj, err := s.os.store.Job(r.PathValue("id")); err == nil {
			s.json(w, 200, jobView(*hj))
			return
		}
		s.problem(w, 404, "job.none", "no such job (the last 100 are kept)")
		return
	}
	s.json(w, 200, j)
}

func (s *Server) sh(ctx context.Context, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r, err := s.run.Run(cctx, Cmd{Name: name, Args: args})
	return r.Output, err
}

// kitRevision is the checkout's commit, whether it is modified, and the commit's subject.
func (s *Server) kitRevision(ctx context.Context) map[string]any {
	out := map[string]any{"path": s.cfg.Kit}
	git := func(a ...string) string {
		o, err := s.sh(ctx, "git", append([]string{"-c", "safe.directory=" + s.cfg.Kit, "-C", s.cfg.Kit}, a...)...)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(o)
	}
	out["commit"] = git("rev-parse", "HEAD")
	out["dirty"] = git("status", "--porcelain", "--untracked-files=no") != ""
	out["describe"] = git("describe", "--tags", "--always")
	return out
}

func (s *Server) version(w http.ResponseWriter, r *http.Request, _ *Owner) {
	pin, _ := os.ReadFile(s.cfg.deploy("pair.pin"))
	haTag := ""
	for _, l := range strings.Split(string(pin), "\n") {
		if v, ok := strings.CutPrefix(l, "EASYCORE_HA_TAG="); ok {
			haTag = v
		}
	}
	hv, _ := s.sh(r.Context(), "easycore-ha", "version")
	s.json(w, 200, map[string]any{"api": Version, "kit": s.kitRevision(r.Context()), "easycore_ha_pinned": haTag, "easycore_ha_installed": strings.TrimSpace(hv)})
}

var unitRe = regexp.MustCompile(`^[a-z0-9@._-]+\.(service|target)$`)

// kitUnits are the systemd units this API shows and may restart.
var kitUnits = []string{"easycore-ha.service", "epdg-main.service", "epdg-serve.service", "epdg-aaa.service", "easycore-epdg.service", "epdg-ha-active.target", "frr.service", "easycore-epdg-api.service"}

func parseKV(s string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m
}

type unitView struct {
	Name    string `json:"name"`
	Active  string `json:"active"`
	Sub     string `json:"sub"`
	Enabled string `json:"enabled"`
	Since   string `json:"since,omitempty"`
}

type containerView struct {
	Name    string `json:"name"`
	Image   string `json:"image"`
	State   string `json:"state"`
	Status  string `json:"status"`
	Created string `json:"created,omitempty"`
}

func (s *Server) unitStates(ctx context.Context) []unitView {
	out := []unitView{}
	for _, u := range kitUnits {
		o, _ := s.sh(ctx, "systemctl", "show", u, "-p", "ActiveState,SubState,UnitFileState,ActiveEnterTimestamp")
		m := parseKV(o)
		if m["ActiveState"] == "" {
			continue
		}
		out = append(out, unitView{Name: u, Active: m["ActiveState"], Sub: m["SubState"], Enabled: m["UnitFileState"], Since: m["ActiveEnterTimestamp"]})
	}
	return out
}

func (s *Server) containers(ctx context.Context) []containerView {
	o, err := s.sh(ctx, "docker", "ps", "-a", "--filter", "label=com.docker.compose.project=epdg", "--format", "{{json .}}")
	out := []containerView{}
	if err != nil {
		return out
	}
	for _, l := range strings.Split(o, "\n") {
		var c struct{ Names, Image, State, Status, CreatedAt string }
		if json.Unmarshal([]byte(l), &c) == nil && c.Names != "" {
			out = append(out, containerView{Name: c.Names, Image: c.Image, State: c.State, Status: c.Status, Created: c.CreatedAt})
		}
	}
	return out
}

func (s *Server) services(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.json(w, 200, map[string]any{"units": s.unitStates(r.Context()), "containers": s.containers(r.Context())})
}

func (s *Server) restartService(w http.ResponseWriter, r *http.Request, _ *Owner) {
	name := r.PathValue("name")
	var c Cmd
	switch {
	case unitRe.MatchString(name) && contains(kitUnits, name):
		c = Cmd{Name: "systemctl", Args: []string{"restart", name}}
	default:
		found := false
		for _, ct := range s.containers(r.Context()) {
			found = found || ct.Name == name
		}
		if !found {
			s.problem(w, 404, "service.none", "not one of the kit's units or containers (GET /api/v1/services lists them)")
			return
		}
		c = Cmd{Name: "docker", Args: []string{"restart", name}}
	}
	if name == "easycore-epdg-api.service" {
		// the API restarts itself: detached, so the answer reaches the caller first
		c = Cmd{Name: "systemd-run", Args: []string{"--on-active=2", "--unit=easycore-epdg-api-restart", "systemctl", "restart", name}}
	}
	j, err := s.jobs.Submit("service.restart", "Restart "+name, func(ctx context.Context, jc *JobCtx) error {
		return s.step(ctx, jc, "restart "+name, c)
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "service.restart", Target: name, Result: "queued", Remote: clientIP(r)})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

var sinceRe = regexp.MustCompile(`^([0-9]{1,6}[smhd]|[0-9]{4}-[0-9]{2}-[0-9]{2}( [0-9:]{5,8})?T?[0-9:.Z+-]*)$`)

func (s *Server) logs(w http.ResponseWriter, r *http.Request, _ *Owner) {
	q := r.URL.Query()
	lines := 200
	if v := q.Get("lines"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 2000 {
			s.problem(w, 422, "logs.lines", "lines is 1 to 2000")
			return
		}
		lines = n
	}
	since := q.Get("since")
	if since != "" && !sinceRe.MatchString(since) {
		s.problem(w, 422, "logs.since", "since is a duration (15m, 2h, 1d) or a timestamp (2026-12-26T10:00:00Z)")
		return
	}
	var c Cmd
	if u := q.Get("unit"); u != "" {
		if !contains(kitUnits, u) {
			s.problem(w, 404, "logs.unit", "not one of the kit's units")
			return
		}
		c = Cmd{Name: "journalctl", Args: []string{"-u", u, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso"}}
		if since != "" {
			c.Args = append(c.Args, "--since", normSince(since))
		}
	} else if ct := q.Get("container"); ct != "" {
		ok := false
		for _, x := range s.containers(r.Context()) {
			ok = ok || x.Name == ct
		}
		if !ok {
			s.problem(w, 404, "logs.container", "not one of the kit's containers")
			return
		}
		c = Cmd{Name: "docker", Args: []string{"logs", "--tail", strconv.Itoa(lines), "--timestamps"}}
		if since != "" {
			c.Args = append(c.Args, "--since", since)
		}
		c.Args = append(c.Args, ct)
	} else {
		s.problem(w, 422, "logs.which", "give unit= or container=")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, _ := s.run.Run(ctx, c)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, res.Output)
}

// normSince turns "15m" into journalctl's "-15m".
func normSince(s string) string {
	if regexp.MustCompile(`^[0-9]+[smhd]$`).MatchString(s) {
		return "-" + s
	}
	return s
}

// ---- backup and restore

func (s *Server) scratch() (string, error) {
	if err := os.MkdirAll(filepath.Join(s.cfg.State, "tmp"), 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(filepath.Join(s.cfg.State, "tmp"), "op-")
}

func (s *Server) backup(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Passphrase string `json:"passphrase"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if len(in.Passphrase) < 12 {
		s.problem(w, 422, "backup.passphrase", "the passphrase needs at least 12 characters (the backup holds private keys; there is no unencrypted backup)")
		return
	}
	dir, err := s.scratch()
	if err != nil {
		s.fail(w, err)
		return
	}
	defer os.RemoveAll(dir)
	pf, out := filepath.Join(dir, "pass"), filepath.Join(dir, "backup.age")
	if err := os.WriteFile(pf, []byte(in.Passphrase+"\n"), 0o600); err != nil {
		s.fail(w, err)
		return
	}
	var res Result
	var rerr error
	_ = s.jobs.RunSync(func() error {
		res, rerr = s.run.Run(r.Context(), Cmd{Name: s.cfg.deploy("backup.sh"), Args: []string{"--site", s.cfg.Site, "--passphrase-file", pf, out}})
		return nil
	})
	if rerr != nil {
		s.audit.Write(AuditEntry{Action: "backup.full", Result: "failed", Remote: clientIP(r)})
		s.problem(w, 500, "backup.failed", "backup.sh failed: "+tail(strings.ReplaceAll(res.Output, in.Passphrase, "***"), 6))
		return
	}
	f, err := os.Open(out)
	if err != nil {
		s.fail(w, err)
		return
	}
	defer f.Close()
	h := sha256.New()
	st, _ := f.Stat()
	_, _ = io.Copy(h, f)
	_, _ = f.Seek(0, io.SeekStart)
	name := fmt.Sprintf("epdg-%s-%s.age", orStr(s.siteVal("NODE_NAME"), "node"), s.cfg.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Backup-SHA256", hex.EncodeToString(h.Sum(nil)))
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	s.audit.Write(AuditEntry{Action: "backup.full", Target: name, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"bytes": st.Size()}})
	_, _ = io.Copy(w, f)
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (s *Server) siteVal(k string) string { v, _ := s.readSite(); return v[k] }

const maxUpload = 512 << 20

func (s *Server) restore(w http.ResponseWriter, r *http.Request, _ *Owner) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		s.problem(w, 400, "restore.form", "send multipart/form-data with file and passphrase: "+err.Error())
		return
	}
	pass := r.FormValue("passphrase")
	if pass == "" {
		s.problem(w, 422, "restore.passphrase", "the backup's passphrase is required")
		return
	}
	node := r.FormValue("node")
	if node != "" && node != "a" && node != "b" {
		s.problem(w, 422, "restore.node", "node is a or b")
		return
	}
	src, _, err := r.FormFile("file")
	if err != nil {
		s.problem(w, 422, "restore.file", "the backup file is required (field file)")
		return
	}
	defer src.Close()
	dir, err := s.scratch()
	if err != nil {
		s.fail(w, err)
		return
	}
	bf := filepath.Join(dir, "backup.age")
	dst, err := os.OpenFile(bf, os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = io.Copy(dst, src)
		dst.Close()
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "pass"), []byte(pass+"\n"), 0o600)
	}
	if err != nil {
		os.RemoveAll(dir)
		s.fail(w, err)
		return
	}
	ha := r.FormValue("ha") == "true" || (r.FormValue("ha") == "" && s.siteVal("NODE_ID") != "")
	dry, force := r.FormValue("dry_run") == "true", r.FormValue("force") == "true"
	j, err := s.jobs.Submit("restore", "Restore a backup", func(ctx context.Context, jc *JobCtx) error {
		defer os.RemoveAll(dir)
		args := []string{"--site", s.cfg.Site}
		if ha {
			args = append(args, "--ha")
		}
		args = append(args, "--restore", bf, "--passphrase-file", filepath.Join(dir, "pass"))
		if node != "" {
			args = append(args, "--node", node)
		}
		if force {
			args = append(args, "--force")
		}
		if dry {
			args = append(args, "--dry-run")
		}
		return s.step(ctx, jc, "install.sh --restore", Cmd{Name: s.cfg.deploy("install.sh"), Args: args, Managed: true})
	})
	if err != nil {
		os.RemoveAll(dir)
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "restore", Target: j.ID, Result: "queued", Remote: clientIP(r), Detail: map[string]any{"dry_run": dry, "force": force, "node": node}})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}

// ---- HA

func (s *Server) haStatus(ctx context.Context) (map[string]any, bool) {
	o, err := s.sh(ctx, "easycore-ha", "status", "-json")
	if err != nil {
		return nil, false
	}
	var m map[string]any
	if json.Unmarshal([]byte(o), &m) != nil {
		return nil, false
	}
	return m, true
}

func (s *Server) haGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st, ok := s.haStatus(r.Context())
	chk, cerr := s.sh(r.Context(), "easycore-ha", "check")
	link, _ := s.sh(r.Context(), "ip", "-br", "addr", "show", "dev", "ha0")
	ps, _ := s.sh(r.Context(), s.cfg.deploy("pair.sh"), "--site", s.cfg.Site, "status")
	site, _ := s.readSite()
	s.json(w, 200, map[string]any{
		"paired": ok, "node": site["NODE_ID"], "mode": orStr(site["EPDG_MODE"], "active-standby"), "status": st,
		"check": map[string]any{"ok": cerr == nil, "output": tail(chk, 40)},
		"link":  strings.TrimSpace(link), "pair_status": ps,
		// the public key of this node's WireGuard key (public by nature), and whether a pair key and a new one wait here
		"controller": s.controllerState(r.Context()), "wg_public_key": s.wgPublic(), "pair_key_present": s.fileExists("pair.key") || s.fileExists("pair.key.pending"), "pending_pair_key": s.fileExists("pair.key.pending"),
	})
}

func (s *Server) haSwitchover(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st, ok := s.haStatus(r.Context())
	if !ok {
		s.problem(w, 409, "ha.none", "the HA controller does not answer on this node")
		return
	}
	if st["role"] != "active" {
		s.problem(w, 409, "ha.standby", "this node is the standby: ask the active node to hand over")
		return
	}
	var out string
	var err error
	_ = s.jobs.RunSync(func() error {
		out, err = s.sh(r.Context(), "easycore-ha", "switchover")
		return nil
	})
	res := "ok"
	if err != nil {
		res = "refused"
	}
	s.audit.Write(AuditEntry{Action: "ha.switchover", Result: res, Remote: clientIP(r), Detail: map[string]any{"output": tail(out, 4)}})
	if err != nil {
		s.problem(w, 409, "ha.refused", strings.TrimSpace(tail(out, 4)))
		return
	}
	s.json(w, 200, map[string]any{"accepted": true, "reason": strings.TrimSpace(tail(out, 4))})
}

func (s *Server) haMaintenance(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		On bool `json:"on"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	arg := map[bool]string{true: "on", false: "off"}[in.On]
	var out string
	var err error
	_ = s.jobs.RunSync(func() error { out, err = s.sh(r.Context(), "easycore-ha", "maintenance", arg); return nil })
	s.audit.Write(AuditEntry{Action: "ha.maintenance", Target: arg, Result: map[bool]string{true: "ok", false: "failed"}[err == nil], Remote: clientIP(r)})
	if err != nil {
		s.problem(w, 409, "ha.refused", strings.TrimSpace(tail(out, 4)))
		return
	}
	s.json(w, 200, map[string]any{"maintenance": in.On})
}

// ---- status

func (s *Server) status(w http.ResponseWriter, r *http.Request, o *Owner) {
	ctx := r.Context()
	site, siteErr := s.readSite()
	ha, paired := s.haStatus(ctx)
	out := map[string]any{
		"node":       map[string]any{"letter": site["NODE_ID"], "name": site["NODE_NAME"], "management": site["MGMT_IP"], "installed": siteErr == nil},
		"kit":        s.kitRevision(ctx),
		"api":        Version,
		"paired":     paired,
		"ha":         ha,
		"controller": s.controllerState(ctx),
		"units":      s.unitStates(ctx),
		"owner":      map[string]any{"manager_name": o.ManagerName, "manager_url": o.ManagerURL, "claimed_at": o.ClaimedAt},
		"pending":    nil,
	}
	out["mode"] = orStr(site["EPDG_MODE"], "active-standby")
	if site["EPDG_MODE"] == "dual-active" {
		// live like the HA status: the controller's bucket view rides along, so the UI's poll shows who holds what
		if b, err := s.bucketsView(ctx); err == nil {
			out["buckets"] = b
		}
	}
	if paired {
		out["role"] = ha["role"]
	} else {
		out["role"] = "standalone"
	}
	if ip := site["EPDG_IP"]; ip != "" {
		hp := s.adminResolve(ctx, ip)
		if body, err := s.httpGet(ctx, "http://"+hp+"/api/v1/status"); err == nil {
			var m any
			if json.Unmarshal(body, &m) == nil {
				out["stack"] = m
			}
		} else {
			out["stack_error"] = "the ePDG's admin API does not answer on " + hp + " (normal on a standby node)"
		}
	}
	s.netMu.Lock()
	out["pending"] = s.pend.view(s.cfg.Now())
	s.netMu.Unlock()
	s.json(w, 200, out)
}

func (s *Server) httpGet(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

// ---- certificates

type certView struct {
	File       string    `json:"file"`
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	DaysLeft   int       `json:"days_left"`
	DNSNames   []string  `json:"dns_names,omitempty"`
	IsCA       bool      `json:"is_ca"`
	SigUsage   bool      `json:"digital_signature"`
	SHA256     string    `json:"sha256"`
	Expiring   bool      `json:"expiring"`
	SelfSigned bool      `json:"self_signed"`
}

func (s *Server) readCerts() []certView {
	out := []certView{}
	now := s.cfg.Now()
	for _, d := range []string{filepath.Join(s.cfg.Prefix, "certs"), filepath.Join(s.cfg.Prefix, "aaa")} {
		files, _ := filepath.Glob(filepath.Join(d, "*.crt"))
		pems, _ := filepath.Glob(filepath.Join(d, "*.pem"))
		files = append(files, pems...)
		sort.Strings(files)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			blk, _ := pem.Decode(b)
			if blk == nil || blk.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				continue
			}
			h := sha256.Sum256(c.Raw)
			days := int(c.NotAfter.Sub(now).Hours() / 24)
			out = append(out, certView{File: f, Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore, NotAfter: c.NotAfter, DaysLeft: days,
				DNSNames: c.DNSNames, IsCA: c.IsCA, SigUsage: c.KeyUsage&x509.KeyUsageDigitalSignature != 0, SHA256: hex.EncodeToString(h[:]), Expiring: days < 30,
				SelfSigned: c.Subject.String() == c.Issuer.String()})
		}
	}
	return out
}

func (s *Server) certs(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.json(w, 200, map[string]any{"certificates": s.readCerts(), "fqdn": s.fqdn()})
}

func (s *Server) fqdn() string {
	site, _ := s.readSite()
	if site["MCC"] == "" || site["MNC"] == "" {
		return ""
	}
	mnc, _ := strconv.Atoi(site["MNC"])
	return fmt.Sprintf("epdg.epc.mnc%03d.mcc%s.pub.3gppnetwork.org", mnc, site["MCC"])
}

func (s *Server) certsRegenerate(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Confirm bool `json:"confirm"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	fqdn := s.fqdn()
	if !in.Confirm || fqdn == "" {
		s.problem(w, 422, "certs.confirm", "send {\"confirm\":true}: the ePDG restarts with a new certificate (the site file must name the PLMN)")
		return
	}
	dir := filepath.Join(s.cfg.Prefix, "certs")
	j, err := s.jobs.Submit("certs.regenerate", "Make new ePDG certificates", func(ctx context.Context, jc *JobCtx) error {
		bak := dir + ".bak-" + s.cfg.Now().UTC().Format("20060102-150405")
		jc.Logf("keeping the old certificates in %s", bak)
		if err := os.Rename(dir, bak); err != nil {
			return err
		}
		if err := s.step(ctx, jc, "gen-certs.sh "+fqdn, Cmd{Name: s.cfg.deploy("gen-certs.sh"), Args: []string{dir, fqdn}, Managed: true}); err != nil {
			_ = os.RemoveAll(dir)
			_ = os.Rename(bak, dir)
			return err
		}
		return s.restartEpdg(ctx, jc)
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "certs.regenerate", Target: j.ID, Result: "queued", Remote: clientIP(r)})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}

// restartEpdg restarts the ePDG's unit when it runs here (the standby gets the files with the file sync).
func (s *Server) restartEpdg(ctx context.Context, jc *JobCtx) error {
	if s.siteVal("EPDG_MODE") == "dual-active" && s.siteVal("NODE_ID") != "" {
		return s.serveRestart(ctx, jc, "both", false) // dual-active: the ePDG serves on both nodes
	}
	unit := "easycore-epdg.service"
	if s.siteVal("NODE_ID") != "" {
		unit = "epdg-main.service"
	}
	if o, _ := s.sh(ctx, "systemctl", "is-active", unit); strings.TrimSpace(o) == "active" {
		return s.step(ctx, jc, "restart "+unit, Cmd{Name: "systemctl", Args: []string{"restart", unit}})
	}
	jc.Logf("%s is not running here (the standby gets the files with the file sync)", unit)
	return nil
}

type certsPutIn struct {
	CA          string `json:"ca"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	Confirm     bool   `json:"confirm"`
}

// checkIKECerts checks the ePDG's own IKEv2 certificate: the pair, the validity, the digital-signature key usage
// TS 33.402 8.2.4.3 needs, and the chain to the CA given (a self-signed certificate is its own CA).
func checkIKECerts(in certsPutIn, now time.Time) (ca, chain, key []byte, warnings []string, err error) {
	chain, key, err = checkTLSPair([]byte(in.Certificate), []byte(in.Key), now)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	pair, _ := tls.X509KeyPair(chain, key)
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, nil, nil, nil, errors.New("the certificate has no digitalSignature key usage (TS 33.402 8.2.4.3 needs it)")
	}
	inter := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		if c, e := x509.ParseCertificate(der); e == nil {
			inter.AddCert(c)
		}
	}
	roots := x509.NewCertPool()
	switch {
	case strings.TrimSpace(in.CA) != "":
		if !roots.AppendCertsFromPEM([]byte(in.CA)) {
			return nil, nil, nil, nil, errors.New("ca is not a PEM certificate")
		}
		ca = []byte(in.CA)
	case bytes.Equal(leaf.RawIssuer, leaf.RawSubject):
		roots.AddCert(leaf)
		ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	default:
		return nil, nil, nil, nil, errors.New("give the CA certificate (ca) the certificate chains to")
	}
	if _, e := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); e != nil {
		return nil, nil, nil, nil, fmt.Errorf("the certificate does not chain to the CA: %w", e)
	}
	if days := int(leaf.NotAfter.Sub(now).Hours() / 24); days < 30 {
		warnings = append(warnings, fmt.Sprintf("the certificate expires in %d days", days))
	}
	return ca, chain, key, warnings, nil
}

// certsPut installs the ePDG's own IKEv2 certificate, its key and its CA (a private PKI's, say), replacing the ones
// gen-certs.sh made. The old ones are kept next to them; the ePDG restarts.
func (s *Server) certsPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in certsPutIn
	if !s.decode(w, r, &in) {
		return
	}
	ca, chain, key, warns, err := checkIKECerts(in, s.cfg.Now())
	if err != nil {
		s.problem(w, 422, "certs.invalid", err.Error())
		return
	}
	if !in.Confirm {
		s.problem(w, 422, "certs.confirm", "send confirm:true: the ePDG restarts with this certificate")
		return
	}
	if fq := s.fqdn(); fq != "" {
		pair, _ := tls.X509KeyPair(chain, key)
		leaf, _ := x509.ParseCertificate(pair.Certificate[0])
		if leaf.VerifyHostname(fq) != nil {
			warns = append(warns, "the certificate does not name the ePDG's FQDN "+fq+" (phones do not check it, other peers may)")
		}
	}
	dir := filepath.Join(s.cfg.Prefix, "certs")
	j, err := s.jobs.Submit("certs.put", "Install the ePDG's own certificates", func(ctx context.Context, jc *JobCtx) error {
		bak := dir + ".bak-" + s.cfg.Now().UTC().Format("20060102-150405")
		jc.Logf("keeping the old certificates in %s", bak)
		if err := os.Rename(dir, bak); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		put := func() error {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			for _, f := range []struct {
				n    string
				b    []byte
				mode os.FileMode
			}{{"ca.crt", ca, 0o644}, {"epdg.crt", chain, 0o644}, {"epdg.key", key, 0o600}} {
				if err := writeFile(filepath.Join(dir, f.n), f.b, f.mode); err != nil {
					return err
				}
			}
			return nil
		}
		if err := put(); err != nil {
			_ = os.RemoveAll(dir)
			_ = os.Rename(bak, dir)
			return err
		}
		return s.restartEpdg(ctx, jc)
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "certs.put", Target: j.ID, Result: "queued", Remote: clientIP(r)})
	s.json(w, 202, map[string]any{"job_id": j.ID, "warnings": append([]string{}, warns...)})
}

// ---- upgrade

var (
	reCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
	reRef    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}$`)
	// KitRepo is the only place a ref is fetched from.
	KitRepo = "https://github.com/Easy5GCore/EasyCore-ePDG"
)

type upgradeIn struct {
	Ref string `json:"ref"`
	// ExpectedCommit pins the ref: the upgrade refuses when the ref resolves to another commit.
	ExpectedCommit string `json:"expected_commit"`
	DryRun         bool   `json:"dry_run"`
	// Release: the version of a staged release bundle (POST /releases) to upgrade to, instead of a ref.
	Release string `json:"release"`
	// RestartController says the caller restarts the controller afterwards (POST /ha/restart-controller); it is only
	// noted in the job log.
	RestartController bool `json:"restart_controller"`
	// Force: in dual-active the upgrade first drains this node's buckets; Force drains although calls are up on them.
	Force bool `json:"force"`
	// Bundle: the path of an uploaded git bundle and its sha256 (multipart form).
	bundle, bundleSHA string
}

func (s *Server) upgrade(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in upgradeIn
	cleanup := func() {}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			s.problem(w, 400, "upgrade.form", err.Error())
			return
		}
		in.Ref, in.ExpectedCommit, in.DryRun = r.FormValue("ref"), r.FormValue("expected_commit"), r.FormValue("dry_run") == "true"
		in.bundleSHA = strings.ToLower(r.FormValue("sha256"))
		src, _, err := r.FormFile("bundle")
		if err != nil {
			s.problem(w, 422, "upgrade.bundle", "the git bundle is required (field bundle)")
			return
		}
		defer src.Close()
		dir, err := s.scratch()
		if err != nil {
			s.fail(w, err)
			return
		}
		cleanup = func() { os.RemoveAll(dir) }
		in.bundle = filepath.Join(dir, "kit.bundle")
		dst, err := os.OpenFile(in.bundle, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			cleanup()
			s.fail(w, err)
			return
		}
		h := sha256.New()
		_, err = io.Copy(io.MultiWriter(dst, h), src)
		dst.Close()
		if err != nil {
			cleanup()
			s.fail(w, err)
			return
		}
		if len(in.bundleSHA) != 64 || hex.EncodeToString(h.Sum(nil)) != in.bundleSHA {
			cleanup()
			s.problem(w, 422, "upgrade.sha256", "the bundle's sha256 does not match the one you gave: refusing")
			return
		}
	} else if !s.decode(w, r, &in) {
		return
	}
	if in.Release != "" {
		if in.Ref != "" || in.ExpectedCommit != "" || in.bundle != "" {
			cleanup()
			s.problem(w, 422, "upgrade.release", "give a release, or a ref with expected_commit, not both")
			return
		}
		if _, err := s.readStaged(in.Release); err != nil {
			s.problem(w, 404, "release.none", "no such staged release (POST /api/v1/releases first)")
			return
		}
		ha := s.siteVal("NODE_ID") != ""
		j, err := s.jobs.Submit("upgrade", "Upgrade the kit to release "+in.Release, func(ctx context.Context, jc *JobCtx) error {
			return s.withDrain(ctx, jc, in, ha, func() error { return s.doUpgradeRelease(ctx, jc, in, ha) })
		})
		if err != nil {
			s.problem(w, 429, "busy", err.Error())
			return
		}
		s.audit.Write(AuditEntry{Action: "upgrade", Target: j.ID, Result: "queued", Remote: clientIP(r), Detail: map[string]any{"release": in.Release, "dry_run": in.DryRun}})
		s.json(w, 202, map[string]any{"job_id": j.ID})
		return
	}
	if !reRef.MatchString(in.Ref) || strings.Contains(in.Ref, "..") {
		cleanup()
		s.problem(w, 422, "upgrade.ref", "ref is a tag, a branch or a commit of EasyCore-ePDG")
		return
	}
	if in.ExpectedCommit != "" && !reCommit.MatchString(in.ExpectedCommit) {
		cleanup()
		s.problem(w, 422, "upgrade.commit", "expected_commit is a full 40-character commit")
		return
	}
	if in.bundle == "" && in.ExpectedCommit == "" && !reCommit.MatchString(in.Ref) {
		cleanup()
		s.problem(w, 422, "upgrade.commit", "pin the ref: give expected_commit (the full commit the ref must resolve to), or a full commit as the ref")
		return
	}
	ha := s.siteVal("NODE_ID") != ""
	j, err := s.jobs.Submit("upgrade", "Upgrade the kit to "+in.Ref, func(ctx context.Context, jc *JobCtx) error {
		defer cleanup()
		return s.withDrain(ctx, jc, in, ha, func() error { return s.doUpgrade(ctx, jc, in, ha) })
	})
	if err != nil {
		cleanup()
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "upgrade", Target: j.ID, Result: "queued", Remote: clientIP(r), Detail: map[string]any{"ref": in.Ref, "bundle": in.bundle != "", "dry_run": in.DryRun}})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}

func (s *Server) git(ctx context.Context, jc *JobCtx, args ...string) (string, error) {
	c := Cmd{Name: "git", Args: append([]string{"-c", "safe.directory=" + s.cfg.Kit, "-C", s.cfg.Kit}, args...)}
	r, err := s.run.Run(ctx, c)
	if err != nil {
		return r.Output, fmt.Errorf("git %s: %s", args[0], tail(r.Output, 4))
	}
	return strings.TrimSpace(r.Output), nil
}

func (s *Server) doUpgrade(ctx context.Context, jc *JobCtx, in upgradeIn, ha bool) error {
	if st, _ := s.git(ctx, jc, "status", "--porcelain", "--untracked-files=no"); st != "" {
		return errors.New("the kit checkout has local changes: refusing to move it (commit, stash or restore them)")
	}
	prev, _ := s.git(ctx, jc, "rev-parse", "HEAD")
	jc.SetResult("previous_commit", prev)
	if in.bundle != "" {
		jc.Logf("== fetching %s from the uploaded bundle (sha256 checked)", in.Ref)
		if _, err := s.git(ctx, jc, "fetch", "--quiet", in.bundle, in.Ref); err != nil {
			return err
		}
	} else {
		url, err := s.git(ctx, jc, "remote", "get-url", "origin")
		if err != nil || strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git") != KitRepo {
			return fmt.Errorf("the checkout's origin is %q, not %s: refusing to fetch from it", url, KitRepo)
		}
		jc.Logf("== fetching %s from %s", in.Ref, KitRepo)
		if _, err := s.git(ctx, jc, "fetch", "--quiet", "origin", in.Ref); err != nil {
			return err
		}
	}
	sum, err := s.git(ctx, jc, "rev-parse", "FETCH_HEAD^{commit}")
	if err != nil {
		return err
	}
	if in.ExpectedCommit != "" && sum != in.ExpectedCommit {
		return fmt.Errorf("%s resolves to %s, not the expected %s: refusing", in.Ref, sum, in.ExpectedCommit)
	}
	if in.bundle == "" && reCommit.MatchString(in.Ref) && sum != in.Ref {
		return fmt.Errorf("%s resolved to %s: refusing", in.Ref, sum)
	}
	jc.SetResult("target_commit", sum)
	if stat, _ := s.git(ctx, jc, "diff", "--stat", prev, sum); stat != "" {
		jc.Logf("%s", tail(stat, 30))
	}
	if in.DryRun {
		jc.Logf("dry run: the checkout stays at %s", prev)
		return nil
	}
	if _, err := s.git(ctx, jc, "checkout", "--quiet", "--detach", sum); err != nil {
		return err
	}
	jc.Logf("== the checkout is at %s", sum)
	// the kit's documented path (deploy/README.md, Upgrade): install.sh builds the new images and writes the files,
	// and on a pair node nothing is started or stopped here. A pair is upgraded active first, then Make Active.
	if err := s.step(ctx, jc, "install.sh: build and write", s.kitCmd("install.sh", ha)); err != nil {
		jc.Logf("the checkout stays at the new commit; to go back POST /upgrade with ref %s", prev)
		return err
	}
	if ha {
		if err := s.step(ctx, jc, "pair.sh controller: the pinned easycore-ha", s.kitCmd("pair.sh", false, "controller")); err != nil {
			return err
		}
		if err := s.step(ctx, jc, "pair.sh render", s.kitCmd("pair.sh", false, "render")); err != nil {
			return err
		}
	}
	if !in.DryRun && ha {
		if err := s.restartStaleServing(ctx, jc, in.Force); err != nil {
			return err
		}
	}
	kept := s.keptAfterUpgrade(jc, sum)
	// the API itself: reinstalled detached, because installing restarts this process
	if _, err := os.Stat(s.cfg.deploy("api.sh")); err == nil {
		jc.Logf("== api.sh install (detached: this API restarts)")
		_, _ = s.run.Run(ctx, Cmd{Name: "systemd-run", Args: []string{"--on-active=3", "--unit=easycore-epdg-api-upgrade", s.cfg.deploy("api.sh"), "install"}, Managed: true})
	}
	return kept
}

var reComposeImage = regexp.MustCompile(`(?m)^\s*image:\s*easycore-epdg:(\S+)\s*$`)

// keptAfterUpgrade fails an upgrade that wrote the kit but left the ePDG on another image: compose.yml was kept as a
// hand edit (its new version waits as compose.yml.new), so the node would report the new kit and run the old ePDG.
// Other kept files are listed in the job's log.
func (s *Server) keptAfterUpgrade(jc *JobCtx, commit string) error {
	if kept := s.renderedConflicts(); len(kept) > 0 {
		jc.Logf("kept as hand edits (the new versions wait next to them as .new; adopt or discard them under Files): %s", strings.Join(kept, ", "))
	}
	compose := filepath.Join(s.cfg.Prefix, "compose.yml")
	b, err := os.ReadFile(compose)
	if err != nil || len(commit) < 12 {
		return nil
	}
	m := reComposeImage.FindSubmatch(b)
	if m == nil || string(m[1]) == commit[:12] {
		return nil
	}
	return fmt.Errorf("the kit is at %s, but %s still names easycore-epdg:%s, not easycore-epdg:%s: it was kept as a hand edit and the new version is %s.new. Adopt or discard it under Files (POST /api/v1/settings/kept%s), then restart the ePDG (POST /api/v1/epdg/restart)",
		commit[:12], compose, m[1], commit[:12], compose, compose)
}
