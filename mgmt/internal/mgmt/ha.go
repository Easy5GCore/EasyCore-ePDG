package mgmt

// The HA pair by API: everything the kit's pairing order (deploy/README.md, HA pair) needs, so that a pair can be
// set up, kept and dissolved without a shell. Each call wraps a verb of deploy/pair.sh; the scripts stay the
// implementation and nothing here repeats their logic. The pair key moves between the nodes age-encrypted to a
// one-use recipient, so whoever carries it (EasyManager) never holds it in the clear.
//
//	GET  /ha/pair/recipient   this node (the one that needs the key) makes a one-use age identity and returns its public key
//	POST /ha/pair/keys        the node that has the key: make it if needed, return it encrypted to a recipient
//	POST /ha/pair/key         the node that needs the key: take the encrypted bundle as its pair key
//	POST /ha/init             pair.sh init (job)
//	POST /ha/controller       pair.sh controller (job)
//	POST /ha/rekey            init --force with the pending key, and restart the controller (job)
//	POST /ha/leave            dissolve the pair on this node (job)
//	POST /ha/reseed           ask the controller for the standby's re-seed
//	GET  /ha/switchover-key   the key the packet core signs Make Active with (owner only, audited)
//	POST /services/{name}/{start|stop|enable|disable}   the kit's units

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/signedreq"
)

func (c Config) haDir() string { return filepath.Dir(c.HAPairKey) }

// wgPublic is this node's WireGuard public key (public by nature), as `pair.sh keys` wrote it.
func (s *Server) wgPublic() string {
	b, err := os.ReadFile(filepath.Join(s.cfg.haDir(), "wg.pub"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (s *Server) fileExists(name string) bool {
	st, err := os.Stat(filepath.Join(s.cfg.haDir(), name))
	return err == nil && st.Size() > 0
}

var (
	reRecipient = regexp.MustCompile(`^age1[a-z0-9]{50,}$`)
	reRecipOut  = regexp.MustCompile(`(?m)^recipient: (age1[a-z0-9]{50,})\s*$`)
	reArmour    = regexp.MustCompile(`(?s)-----BEGIN AGE ENCRYPTED FILE-----.*?-----END AGE ENCRYPTED FILE-----`)
)

const maxBundle = 8 << 10

// pairSh runs a pair.sh verb now (one write at a time with the jobs) and returns its output.
func (s *Server) pairSh(ctx context.Context, stdin string, args ...string) (Result, error) {
	var res Result
	var err error
	_ = s.jobs.RunSync(func() error {
		c := s.kitCmd("pair.sh", false, args...)
		if stdin != "" {
			c.Stdin = strings.NewReader(stdin)
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		res, err = s.run.Run(cctx, c)
		return nil
	})
	return res, err
}

func (s *Server) haRecipient(w http.ResponseWriter, r *http.Request, _ *Owner) {
	res, err := s.pairSh(r.Context(), "", "recipient")
	m := reRecipOut.FindStringSubmatch(res.Output)
	if err != nil || m == nil {
		s.audit.Write(AuditEntry{Action: "ha.pair.recipient", Result: "failed", Remote: clientIP(r)})
		s.problem(w, 500, "ha.recipient", "pair.sh recipient failed: "+tail(res.Output, 4))
		return
	}
	s.audit.Write(AuditEntry{Action: "ha.pair.recipient", Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]any{"recipient": m[1], "valid_s": 3600})
}

func (s *Server) haPairKeys(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Recipient string `json:"recipient"`
		// Rotate makes a new pending pair key (the rekey) and gives that one.
		Rotate bool `json:"rotate"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if !reRecipient.MatchString(in.Recipient) {
		s.problem(w, 422, "ha.recipient", "recipient is an age public key (age1...): the other node's GET /api/v1/ha/pair/recipient returns it")
		return
	}
	keysArgs, expArgs := []string{"keys"}, []string{"export-key", "--recipient", in.Recipient}
	if in.Rotate {
		keysArgs, expArgs = []string{"keys", "--rotate"}, append(expArgs, "--pending")
	}
	res, err := s.pairSh(r.Context(), "", keysArgs...)
	if err != nil {
		s.audit.Write(AuditEntry{Action: "ha.pair.keys", Result: "failed", Remote: clientIP(r), Detail: map[string]any{"rotate": in.Rotate}})
		s.problem(w, 409, "ha.keys", "pair.sh keys failed: "+tail(res.Output, 4))
		return
	}
	res, err = s.pairSh(r.Context(), "", expArgs...)
	bundle := reArmour.FindString(res.Output)
	if err != nil || bundle == "" {
		s.audit.Write(AuditEntry{Action: "ha.pair.keys", Result: "failed", Remote: clientIP(r), Detail: map[string]any{"rotate": in.Rotate}})
		s.problem(w, 409, "ha.keys", "pair.sh export-key failed: "+tail(strings.ReplaceAll(res.Output, bundle, ""), 4))
		return
	}
	s.audit.Write(AuditEntry{Action: "ha.pair.keys", Result: "ok", Remote: clientIP(r), Detail: map[string]any{"rotate": in.Rotate}})
	w.Header().Set("Cache-Control", "no-store")
	s.json(w, 200, map[string]any{"bundle": bundle, "wg_public_key": s.wgPublic(), "pending": in.Rotate})
}

func (s *Server) haPairKey(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Bundle string `json:"bundle"`
		Rotate bool   `json:"rotate"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	b := strings.TrimSpace(in.Bundle)
	if len(b) > maxBundle || reArmour.FindString(b) != b || b == "" {
		s.problem(w, 422, "ha.bundle", "bundle is what POST /api/v1/ha/pair/keys returned on the other node, unchanged")
		return
	}
	args := []string{"import-key"}
	if in.Rotate {
		args = append(args, "--rotate")
	}
	res, err := s.pairSh(r.Context(), b+"\n", args...)
	if err != nil {
		s.audit.Write(AuditEntry{Action: "ha.pair.key", Result: "failed", Remote: clientIP(r), Detail: map[string]any{"rotate": in.Rotate}})
		s.problem(w, 409, "ha.key", "pair.sh import-key failed: "+tail(res.Output, 3))
		return
	}
	s.audit.Write(AuditEntry{Action: "ha.pair.key", Result: "ok", Remote: clientIP(r), Detail: map[string]any{"rotate": in.Rotate}})
	s.json(w, 200, map[string]any{"ok": true, "wg_public_key": s.wgPublic(), "pending": in.Rotate})
}

// kitJob queues one kit script step as an audited job.
func (s *Server) kitJob(w http.ResponseWriter, r *http.Request, kind, title string, steps ...func(ctx context.Context, jc *JobCtx) error) {
	j, err := s.jobs.Submit(kind, title, func(ctx context.Context, jc *JobCtx) error {
		for _, f := range steps {
			if err := f(ctx, jc); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: kind, Target: j.ID, Result: "queued", Remote: clientIP(r)})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}

func (s *Server) haInit(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Force bool `json:"force"`
	}
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	args := []string{"init"}
	if in.Force {
		args = append(args, "--force")
	}
	s.kitJob(w, r, "ha.init", "pair.sh init", func(ctx context.Context, jc *JobCtx) error {
		return s.step(ctx, jc, "pair.sh "+strings.Join(args, " "), s.kitCmd("pair.sh", false, args...))
	})
}

func (s *Server) haController(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Rebuild bool `json:"rebuild"`
	}
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	args := []string{"controller"}
	if in.Rebuild {
		args = append(args, "--rebuild")
	}
	s.kitJob(w, r, "ha.controller", "pair.sh controller", func(ctx context.Context, jc *JobCtx) error {
		return s.step(ctx, jc, "pair.sh "+strings.Join(args, " "), s.kitCmd("pair.sh", false, args...))
	})
}

// haRekey is the apply step of a rekey on this node. The new pair key is already pending here: made by POST
// /ha/pair/keys with rotate, or taken by POST /ha/pair/key with rotate.
func (s *Server) haRekey(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Restart bool `json:"restart"`
	}
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	if !s.fileExists("pair.key.pending") {
		s.problem(w, 409, "ha.no_pending_key", "no new pair key is pending on this node: make it with POST /api/v1/ha/pair/keys {rotate:true} on one node and give it to the other with POST /api/v1/ha/pair/key {rotate:true}")
		return
	}
	steps := []func(ctx context.Context, jc *JobCtx) error{func(ctx context.Context, jc *JobCtx) error {
		return s.step(ctx, jc, "pair.sh init --force: the pending pair key becomes the pair key", s.kitCmd("pair.sh", false, "init", "--force"))
	}}
	if in.Restart {
		steps = append(steps, func(ctx context.Context, jc *JobCtx) error {
			if o, _ := s.sh(ctx, "systemctl", "is-active", "easycore-ha.service"); strings.TrimSpace(o) != "active" {
				jc.Logf("easycore-ha is not running here: it reads the new pair key when it starts")
				return nil
			}
			return s.step(ctx, jc, "restart easycore-ha.service (it reads the pair key at start)", Cmd{Name: "systemctl", Args: []string{"restart", "easycore-ha.service"}})
		})
	}
	s.kitJob(w, r, "ha.rekey", "Take the new pair key", steps...)
}

// haLeave dissolves the pair on this node: the controller and the stack's units stop, ha0 goes, and the node becomes a
// single ePDG again (the site file loses its pair keys; network.sh and install.sh run without --ha).
func (s *Server) haLeave(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Acknowledge bool `json:"acknowledge"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if !in.Acknowledge {
		s.problem(w, 422, "ha.leave_ack", "send {\"acknowledge\":true}: this node stops serving until it is a single ePDG again, and the pair on this side is gone")
		return
	}
	site, err := s.readSite()
	if err != nil || site["NODE_ID"] == "" {
		s.problem(w, 409, "ha.not_paired", "this node is not a pair node (NODE_ID is not set)")
		return
	}
	// the check: refused while the peer is heard
	res, cerr := s.pairSh(r.Context(), "", "--dry-run", "leave")
	if cerr != nil {
		s.audit.Write(AuditEntry{Action: "ha.leave", Result: "refused", Remote: clientIP(r)})
		s.problem(w, 409, "ha.peer_heard", strings.TrimSpace(tail(res.Output, 3)))
		return
	}
	s.kitJob(w, r, "ha.leave", "Leave the pair",
		func(ctx context.Context, jc *JobCtx) error {
			return s.step(ctx, jc, "pair.sh leave", s.kitCmd("pair.sh", false, "leave"))
		},
		func(ctx context.Context, jc *JobCtx) error {
			jc.Logf("== the site file loses its pair keys")
			clear := map[string]string{}
			for _, k := range []string{"NODE_ID", "LINK_IP", "UPSTREAM_RID", "WG_PORT", "PEER_NODE_NAME", "PEER_MGMT_IP", "PEER_TRANSIT_IP", "PEER_LOOPBACK", "PEER_LINK_IP", "PEER_WG_PUBLIC_KEY"} {
				clear[k] = ""
			}
			prev, _ := os.ReadFile(s.appliedFile())
			_, status, _, detail := s.writeSettings(putSettingsIn{Values: clear, AcceptHandEdits: true})
			if status != 200 {
				return fmt.Errorf("the site file could not be changed: %s", detail)
			}
			raw, err := os.ReadFile(s.cfg.Site)
			if err != nil {
				return err
			}
			return s.doApply(ctx, jc, raw, prev, false, true, false, false, false, false, false, nil)
		})
}

func (s *Server) haReseed(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var reason string
	var err error
	_ = s.jobs.RunSync(func() error {
		cctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
		defer cancel()
		reason, err = s.doReseed(cctx)
		return nil
	})
	res := "ok"
	if err != nil {
		res = "refused"
	}
	s.audit.Write(AuditEntry{Action: "ha.reseed", Result: res, Remote: clientIP(r)})
	if err != nil {
		s.problem(w, 409, "ha.refused", err.Error())
		return
	}
	s.json(w, 200, map[string]any{"accepted": true, "reason": reason})
}

func (s *Server) doReseed(ctx context.Context) (string, error) {
	if s.reseed != nil {
		return s.reseed(ctx)
	}
	// the controller's control socket (HTTP over a unix socket): POST /reseed, as hactl.Control.Reseed does
	cl := &http.Client{Timeout: 35 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", s.cfg.HAControl)
	}}}
	defer cl.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://ha/reseed", nil)
	if err != nil {
		return "", err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return "", fmt.Errorf("the HA controller does not answer on its control socket: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("the HA controller answered %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var out struct {
		Accepted bool   `json:"accepted"`
		Reason   string `json:"reason"`
	}
	_ = json.Unmarshal(b, &out)
	if !out.Accepted {
		return "", errors.New(strings.TrimSpace(out.Reason))
	}
	return out.Reason, nil
}

// loadPairKey reads the pair key file: 64 hex characters (what pair.sh makes).
func loadPairKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		return nil, errors.New("the pair key file is not 64 hex characters")
	}
	return k, nil
}

// haSwitchoverKey gives the owner the key the packet core signs Make Active with (the switchover key: derived from
// the pair key, it opens the signed switchover and nothing else). It is a secret: it is audited (never logged with its
// value) and never cached.
func (s *Server) haSwitchoverKey(w http.ResponseWriter, r *http.Request, _ *Owner) {
	pk, err := loadPairKey(s.cfg.HAPairKey)
	if err != nil {
		s.audit.Write(AuditEntry{Action: "ha.switchover_key", Result: "failed", Remote: clientIP(r)})
		s.problem(w, 409, "ha.no_pair_key", "this node has no pair key (it is not paired): "+err.Error())
		return
	}
	k := signedreq.DeriveKey(pk)
	id := signedreq.KeyID(k)
	s.audit.Write(AuditEntry{Action: "ha.switchover_key", Result: "ok", Remote: clientIP(r), Detail: map[string]any{"key_id": id}})
	w.Header().Set("Cache-Control", "no-store")
	s.json(w, 200, map[string]any{"key": fmt.Sprintf("%x", k), "key_id": id})
}

// ---- services: start, stop, enable, disable

func (s *Server) unitAction(w http.ResponseWriter, r *http.Request, _ *Owner) {
	name, action := r.PathValue("name"), r.PathValue("action")
	switch action {
	case "start", "stop", "enable", "disable":
	default:
		s.problem(w, 404, "service.action", "the actions are start, stop, enable, disable and restart")
		return
	}
	if !unitRe.MatchString(name) || !contains(kitUnits, name) {
		s.problem(w, 404, "service.none", "not one of the kit's units (GET /api/v1/services lists them)")
		return
	}
	if name == "easycore-epdg-api.service" {
		s.problem(w, 409, "service.self", "this API does not stop or disable itself: use restart")
		return
	}
	var in struct {
		// Now: enable also starts, disable also stops (systemctl --now).
		Now bool `json:"now"`
	}
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	args := []string{action}
	if in.Now && (action == "enable" || action == "disable") {
		args = append(args, "--now")
	}
	args = append(args, name)
	s.kitJob(w, r, "service."+action, strings.ToUpper(action[:1])+action[1:]+" "+name, func(ctx context.Context, jc *JobCtx) error {
		return s.step(ctx, jc, "systemctl "+strings.Join(args, " "), Cmd{Name: "systemctl", Args: args})
	})
}
