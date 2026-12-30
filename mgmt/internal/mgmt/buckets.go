package mgmt

// Dual-active (SWu address buckets): the kit's door to the controller's bucket manager and to the daemon's per-address API.
// Every call here shells out to `easycore-ha` (the CLI of EasyCore-HA, contract section 4) or forwards to the ePDG's
// admin API on this node's loopback address (contract section 5); nothing repeats their logic.
//
//	GET  /buckets                            easycore-ha buckets -json
//	POST /buckets/move {address,to,force}    easycore-ha bucket move
//	POST /buckets/drain {node,force}         easycore-ha bucket drain
//	POST /buckets/undrain {node}             easycore-ha bucket undrain
//	POST /buckets/handback, /rebalance       easycore-ha bucket handback, rebalance
//	POST /epdg/restart {node,force}          a job: the drained restart (dual-active) or today's restart (active-standby)
//	POST /ha/mode {mode,confirm,...}         a job: this node's step of the mode switch (deploy/README.md "Dual-active (buckets)")
//	GET  /epdg/swu-addresses                 the daemon's per-address view
//	POST /epdg/swu-addresses/{addr}/accept   the daemon's accept switch
//	POST /epdg/swu-addresses/{addr}/release  the daemon's release of the tunnels of one address
//	GET  /certs/{file}/pem                   the PEM of a public certificate the kit manages (never a key)

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ctl runs `easycore-ha ARGS... -json` and returns the controller's answer. out is the parsed JSON object when there
// was one (the CLI prints {"accepted":...} also when it refuses, with a non-zero exit).
func (s *Server) ctl(ctx context.Context, timeout time.Duration, w io.Writer, args ...string) (map[string]any, Result, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := s.run.Run(cctx, Cmd{Name: "easycore-ha", Args: args, Out: w})
	var m map[string]any
	if i := strings.Index(res.Output, "{"); i >= 0 {
		dec := json.NewDecoder(strings.NewReader(res.Output[i:]))
		if dec.Decode(&m) != nil {
			m = nil
		}
	}
	return m, res, err
}

// bucketsView is `easycore-ha buckets -json`, unchanged.
func (s *Server) bucketsView(ctx context.Context) (map[string]any, error) {
	m, res, err := s.ctl(ctx, 15*time.Second, nil, "buckets", "-json")
	if m == nil {
		if err == nil {
			err = errors.New("the controller's answer is not JSON")
		}
		return nil, fmt.Errorf("%w: %s", err, tail(res.Output, 2))
	}
	return m, nil
}

func (s *Server) bucketsGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	m, err := s.bucketsView(r.Context())
	if err != nil && s.siteVal("EPDG_MODE") != "dual-active" {
		// active-standby: there are no buckets; the controller prints this too (an older controller does not know the command)
		m, err = map[string]any{"mode": "active-standby"}, nil
	}
	if err != nil {
		s.problem(w, 503, "buckets.down", "the HA controller does not answer on this node: "+err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.json(w, 200, m)
}

// ctlWrite runs one bucket command as a write (one at a time with the jobs), audits it and answers with the controller's
// {"accepted","reason","moved","skipped_calls"}: 200 when accepted, 409 buckets.refused when not (the body still carries the
// controller's answer under "result").
func (s *Server) ctlWrite(w http.ResponseWriter, r *http.Request, action string, detail map[string]any, args ...string) {
	var m map[string]any
	var res Result
	var err error
	_ = s.jobs.RunSync(func() error {
		m, res, err = s.ctl(r.Context(), 90*time.Second, nil, append(args, "-json")...)
		return nil
	})
	if m == nil {
		s.audit.Write(AuditEntry{Action: action, Result: "failed", Remote: clientIP(r), Detail: detail})
		s.problem(w, 503, "buckets.down", "the HA controller did not answer: "+strings.TrimSpace(tail(res.Output, 3)))
		return
	}
	acc, _ := m["accepted"].(bool)
	result := "ok"
	if !acc {
		result = "refused"
	}
	_ = err // a refusal exits non-zero too: the answer's "accepted" decides
	s.audit.Write(AuditEntry{Action: action, Result: result, Remote: clientIP(r), Detail: detail})
	if !acc {
		reason, _ := m["reason"].(string)
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(409)
		_ = json.NewEncoder(w).Encode(map[string]any{"title": "Conflict", "status": 409, "code": "buckets.refused", "detail": reason, "result": m})
		return
	}
	s.json(w, 200, m)
}

func okNode(n string) bool { return n == "a" || n == "b" }

func (s *Server) bucketsMove(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Address string `json:"address"`
		To      string `json:"to"`
		Force   bool   `json:"force"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if a, err := netip.ParseAddr(in.Address); err != nil || !a.Is4() {
		s.problem(w, 422, "buckets.address", "address is the bucket's IPv4 address (GET /api/v1/buckets lists them)")
		return
	}
	if !okNode(in.To) {
		s.problem(w, 422, "buckets.node", "to is a or b")
		return
	}
	args := []string{"bucket", "move", "-addr", in.Address, "-to", in.To}
	if in.Force {
		args = append(args, "-force")
	}
	s.ctlWrite(w, r, "buckets.move", map[string]any{"address": in.Address, "to": in.To, "force": in.Force}, args...)
}

func (s *Server) bucketsDrain(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Node  string `json:"node"`
		Force bool   `json:"force"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if !okNode(in.Node) {
		s.problem(w, 422, "buckets.node", "node is a or b")
		return
	}
	args := []string{"bucket", "drain", "-node", in.Node}
	if in.Force {
		args = append(args, "-force")
	}
	s.ctlWrite(w, r, "buckets.drain", map[string]any{"node": in.Node, "force": in.Force}, args...)
}

func (s *Server) bucketsUndrain(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Node string `json:"node"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if !okNode(in.Node) {
		s.problem(w, 422, "buckets.node", "node is a or b")
		return
	}
	s.ctlWrite(w, r, "buckets.undrain", map[string]any{"node": in.Node}, "bucket", "undrain", "-node", in.Node)
}

func (s *Server) bucketsHandback(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.ctlWrite(w, r, "buckets.handback", nil, "bucket", "handback")
}

func (s *Server) bucketsRebalance(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.ctlWrite(w, r, "buckets.rebalance", nil, "bucket", "rebalance")
}

// serveRestart is the controller's drained restart of the ePDG serving unit on a node, or both, as a step of a job.
func (s *Server) serveRestart(ctx context.Context, jc *JobCtx, node string, force bool) error {
	args := []string{"serve", "restart", "-node", node}
	if force {
		args = append(args, "-force")
	}
	args = append(args, "-json")
	jc.Logf("== easycore-ha %s (drained: the buckets move to the other node, the daemon restarts, the preferred buckets come back)", strings.Join(args, " "))
	m, res, err := s.ctl(ctx, 30*time.Minute, nil, args...)
	if m != nil {
		if acc, _ := m["accepted"].(bool); acc {
			if b, e := json.Marshal(m); e == nil {
				jc.Logf("%s", b)
			}
			return nil
		}
		reason, _ := m["reason"].(string)
		return fmt.Errorf("the controller refused the drained restart: %s", reason)
	}
	return fmt.Errorf("easycore-ha serve restart failed: %v: %s", err, tail(res.Output, 4))
}

// epdgRestart: POST /epdg/restart {node, force}. Dual-active: the drained restart of the serving daemon on a, b or both.
// Active-standby: today's restart of the ePDG unit, on this node only (only the active node runs it).
func (s *Server) epdgRestart(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Node  string `json:"node"`
		Force bool   `json:"force"`
	}
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	site, _ := s.readSite()
	dual := site["EPDG_MODE"] == "dual-active"
	if in.Node == "" {
		in.Node = map[bool]string{true: "both", false: site["NODE_ID"]}[dual]
	}
	if in.Node != "both" && !okNode(in.Node) {
		s.problem(w, 422, "epdg.node", "node is a, b or both")
		return
	}
	if !dual && in.Node != "" && in.Node != site["NODE_ID"] {
		s.problem(w, 422, "epdg.node", "active-standby restarts the ePDG on this node only: ask the node itself (node "+site["NODE_ID"]+")")
		return
	}
	title := "Restart the ePDG"
	if dual {
		title = "Restart the ePDG (drained, node " + in.Node + ")"
	}
	j, err := s.jobs.Submit("epdg.restart", title, func(ctx context.Context, jc *JobCtx) error {
		if dual {
			return s.serveRestart(ctx, jc, in.Node, in.Force)
		}
		return s.restartEpdg(ctx, jc)
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "epdg.restart", Target: j.ID, Result: "queued", Remote: clientIP(r), Detail: map[string]any{"node": in.Node, "force": in.Force, "dual_active": dual}})
	s.json(w, 202, map[string]any{"job_id": j.ID, "mode": map[bool]string{true: "dual-active", false: "active-standby"}[dual]})
}

// withDrain brackets a kit upgrade in dual-active: this node's buckets move to the peer first (the upgrade refuses when
// calls are up on them, unless Force), and come back (undrain) when it finished. A failed upgrade leaves the node drained:
// it is not serving anything while it is half done; POST /buckets/undrain {node} puts it back.
func (s *Server) withDrain(ctx context.Context, jc *JobCtx, in upgradeIn, ha bool, f func() error) error {
	if !ha || in.DryRun || s.dualNode() == "" {
		return f()
	}
	return s.drained(ctx, jc, "the upgrade", in.Force, false, f)
}

// restartStaleServing moves this dual-active node's ePDG daemon to the image the kit's compose.yml names, by the
// controller's drained restart, when it runs another one. An upgrade calls it while the node is drained (withDrain)
// and before the API reinstalls itself: install.sh writes the files and starts nothing on a pair node, both nodes
// serve all the time in dual-active, and the controller restarts the daemon only for files the sync brought.
func (s *Server) restartStaleServing(ctx context.Context, jc *JobCtx, force bool) error {
	node := s.dualNode()
	if node == "" {
		return nil
	}
	want, running := s.servingImages(ctx)
	if want == "" || running == "" || want == running {
		return nil
	}
	jc.Logf("== the ePDG runs %s and the kit's files name %s: restarting it (this node is drained)", running, want)
	return s.serveRestart(ctx, jc, node, force)
}

// servingImages: the ePDG image compose.yml names, and the one the running ePDG container runs ("" when unknown).
func (s *Server) servingImages(ctx context.Context) (want, running string) {
	if b, err := os.ReadFile(filepath.Join(s.cfg.Prefix, "compose.yml")); err == nil {
		if m := reComposeImage.FindSubmatch(b); m != nil {
			want = "easycore-epdg:" + string(m[1])
		}
	}
	for _, c := range s.containers(ctx) {
		if strings.HasPrefix(c.Image, "easycore-epdg:") && c.State == "running" {
			running = c.Image
		}
	}
	return want, running
}

// drainedBefore: the controller already drains node (false when it does not say).
func (s *Server) drainedBefore(ctx context.Context, node string) bool {
	m, err := s.bucketsView(ctx)
	if err != nil {
		return false
	}
	sv, _ := m["serving"].(map[string]any)
	n, _ := sv[node].(map[string]any)
	d, _ := n["draining"].(bool)
	return d
}

// dualNode is this node's letter when it is a dual-active pair node, else "".
func (s *Server) dualNode() string {
	site, _ := s.readSite()
	if site["EPDG_MODE"] != "dual-active" || !okNode(site["NODE_ID"]) {
		return ""
	}
	return site["NODE_ID"]
}

// drained runs f with this node drained: its buckets move to the peer first (refused while calls are up on them, unless
// force), and the node is undrained when f succeeded. handBack then asks for this node's preferred buckets back at once
// (else they come back with the auto hand-back after the hold-down). what names the work in the messages.
func (s *Server) drained(ctx context.Context, jc *JobCtx, what string, force, handBack bool, f func() error) error {
	node := s.dualNode()
	if s.drainedBefore(ctx, node) {
		// EasyManager (or the owner) drained it for longer than this job: it undrains it when its own work is done.
		jc.Logf("== dual-active: this node is drained already: %s runs, and the node stays drained after it", what)
		return f()
	}
	args := []string{"bucket", "drain", "-node", node}
	if force {
		args = append(args, "-force")
	}
	jc.Logf("== dual-active: draining this node's buckets (easycore-ha %s)", strings.Join(args, " "))
	m, res, err := s.ctl(ctx, 5*time.Minute, nil, append(args, "-json")...)
	if m == nil {
		return fmt.Errorf("easycore-ha bucket drain failed: %v: %s", err, tail(res.Output, 3))
	}
	if acc, _ := m["accepted"].(bool); !acc {
		reason, _ := m["reason"].(string)
		return fmt.Errorf("%s did not start: this node's buckets could not be drained: %s", what, reason)
	}
	jc.SetResult("drained", node)
	if err := f(); err != nil {
		jc.Logf("the node stays drained (it serves nothing); POST /api/v1/buckets/undrain {\"node\":%q} puts it back", node)
		return err
	}
	jc.Logf("== dual-active: undraining this node")
	// The controller refuses other commands as busy while it runs a job (a restart for files the sync brought, for
	// one): wait for it (the lab, 2026-12-30: the undrain came seconds after the upgrade and was refused, and the
	// node stayed drained).
	deadline := time.Now().Add(undrainWait)
	for {
		m, res, err = s.ctl(ctx, 2*time.Minute, nil, "bucket", "undrain", "-node", node, "-json")
		if m == nil {
			return fmt.Errorf("easycore-ha bucket undrain failed: %v: %s", err, tail(res.Output, 3))
		}
		if acc, _ := m["accepted"].(bool); acc {
			break
		}
		reason, _ := m["reason"].(string)
		if !strings.HasPrefix(reason, "busy") || !time.Now().Before(deadline) {
			return fmt.Errorf("%s finished but this node could not be undrained: %s", what, reason)
		}
		jc.Logf("the controller is busy (%s): undraining again in %s", reason, undrainRetry)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(undrainRetry):
		}
	}
	if !handBack {
		return nil
	}
	// The node's OSPF adjacency and its serving check come back after an FRR restart: the hand-back is refused until
	// then, so it is asked again (call-free moves; a bucket with a call waits for the auto hand-back).
	deadline = time.Now().Add(handBackWait)
	for {
		m, _, _ := s.ctl(ctx, 2*time.Minute, nil, "bucket", "handback", "-json")
		acc, _ := m["accepted"].(bool)
		reason, _ := m["reason"].(string)
		if acc {
			jc.Logf("== dual-active: this node's buckets are handed back")
			return nil
		}
		if !time.Now().Before(deadline) {
			jc.Logf("the hand-back was refused (%s): this node's buckets come back with the auto hand-back, or POST /api/v1/buckets/handback", reason)
			return nil
		}
		jc.Logf("the hand-back was refused (%s): asking again in %s", reason, handBackRetry)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(handBackRetry):
		}
	}
}

// The hand-back after a drained network change: asked again every handBackRetry for handBackWait.
var (
	handBackRetry = 10 * time.Second
	handBackWait  = 3 * time.Minute
)

// The undrain after an upgrade: asked again every undrainRetry while the controller is busy, for undrainWait.
var (
	undrainRetry = 5 * time.Second
	undrainWait  = 5 * time.Minute
)

// ---- the mode switch (this node's part)

type modeIn struct {
	Mode    string `json:"mode"`
	Confirm bool   `json:"confirm"`
	// Values: more site keys the switch sets at the same time (SWU_BUCKETS, SWU_PREFERRED, S2B_SOURCE, SWM_IDENTITY).
	Values map[string]string `json:"values"`
	// RestartController (default true): restart easycore-ha at the end, on a standby; the active node's controller is left
	// for after Make Active (restarting it there would drop the service).
	RestartController *bool `json:"restart_controller"`
	// Force skips the check that a node going back to active-standby holds no buckets.
	Force bool `json:"force"`
}

var modeValueKeys = map[string]bool{"SWU_BUCKETS": true, "SWU_PREFERRED": true, "S2B_SOURCE": true, "SWM_IDENTITY": true}

// managedByManager is true when the owner of this node is an EasyManager.
func managedByManager(o *Owner) bool { return o != nil && strings.EqualFold(o.Product, "easymanager") }

// haMode is POST /ha/mode: what ONE node does when it is told to change mode. EasyManager runs the sequence over both nodes
// (deploy/README.md "Dual-active (buckets)"); each part is idempotent and also callable by itself (PUT /settings,
// POST /settings/apply, POST /ha/restart-controller, POST /buckets/drain, POST /ha/switchover):
//  1. preflight: the controller supports the mode, and going back to active-standby only from a node that holds no buckets
//  2. the site file: EPDG_MODE (and Values)
//  3. the render: network.sh --ha (swu links, FRR), install.sh --ha, pair.sh render; nothing is started or stopped
//  4. the controller's restart (standby only), so it reads the new file
func (s *Server) haMode(w http.ResponseWriter, r *http.Request, o *Owner) {
	var in modeIn
	if !s.decode(w, r, &in) {
		return
	}
	if !managedByManager(o) {
		s.problem(w, 409, "ha.mode_needs_manager", "the mode is switched by EasyManager, which runs the written sequence over both nodes: this node is not owned by an EasyManager")
		return
	}
	if in.Mode != "active-standby" && in.Mode != "dual-active" {
		s.problem(w, 422, "ha.mode", "mode is active-standby or dual-active")
		return
	}
	if !in.Confirm {
		s.problem(w, 422, "ha.mode_confirm", "send {\"confirm\":true}: the ePDG's serving changes, at a quiet moment (see deploy/README.md, Dual-active (buckets))")
		return
	}
	for k := range in.Values {
		if !modeValueKeys[k] {
			s.problem(w, 422, "ha.mode_values", "values may set SWU_BUCKETS, SWU_PREFERRED, S2B_SOURCE and SWM_IDENTITY, not "+k)
			return
		}
	}
	raw, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		s.problem(w, 404, "settings.none", "no site file "+s.cfg.Site)
		return
	}
	cur, err := parseSite(string(raw))
	if err != nil {
		s.problem(w, 422, "settings.parse", err.Error())
		return
	}
	if cur["NODE_ID"] == "" {
		s.problem(w, 409, "ha.not_paired", "this node is not a pair node (NODE_ID is not set)")
		return
	}
	next := map[string]string{}
	for k, v := range cur {
		next[k] = v
	}
	next["EPDG_MODE"] = in.Mode
	for k, v := range in.Values {
		next[k] = strings.TrimSpace(v)
	}
	if errs := validateSite(next); len(errs) > 0 {
		s.problem(w, 422, "ha.mode_invalid", strings.Join(errs, "; "))
		return
	}
	j, err := s.jobs.Submit("ha.mode", "Switch this node to "+in.Mode, func(ctx context.Context, jc *JobCtx) error {
		return s.doMode(ctx, jc, in, cur)
	})
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "ha.mode", Target: j.ID, Result: "queued", Remote: clientIP(r), Detail: map[string]any{"mode": in.Mode, "from": orStr(cur["EPDG_MODE"], "active-standby"), "force": in.Force}})
	s.json(w, 202, map[string]any{"job_id": j.ID, "mode": in.Mode, "from": orStr(cur["EPDG_MODE"], "active-standby")})
}

func (s *Server) doMode(ctx context.Context, jc *JobCtx, in modeIn, cur map[string]string) error {
	from := orStr(cur["EPDG_MODE"], "active-standby")
	node := cur["NODE_ID"]
	st, havest := s.haStatus(ctx)
	role, _ := st["role"].(string)
	// 1. preflight
	jc.Logf("== preflight (this node %s, role %q, mode %s -> %s)", node, role, from, in.Mode)
	if role == "active" {
		return errors.New("this node is the control role's active node: Make Active to the peer first (POST /api/v1/ha/switchover), then switch the mode on the standby")
	}
	if in.Mode == "dual-active" {
		if o, _ := s.sh(ctx, "systemctl", "show", "-p", "LoadState", "--value", "epdg-serve.service"); strings.TrimSpace(o) != "loaded" {
			return errors.New("this node's controller has no dual-active support (epdg-serve.service is not installed): raise deploy/pair.pin and run pair.sh controller first (POST /api/v1/ha/controller)")
		}
		v, _ := s.sh(ctx, "easycore-ha", "version")
		if !haVersionAtLeastAA2(v) {
			return fmt.Errorf("dual-active needs EasyCore-HA v0.6.0-aa.2 or newer (installed: %q): raise deploy/pair.pin and run pair.sh controller first", strings.TrimSpace(v))
		}
	}
	leaving := from == "dual-active" && in.Mode == "active-standby"
	if leaving && havest && !in.Force {
		if b, err := s.bucketsView(ctx); err == nil {
			if held, _ := heldBy(b, node); held > 0 {
				return fmt.Errorf("this node holds %d bucket(s): drain it first (POST /api/v1/buckets/drain {\"node\":%q}), then switch", held, node)
			}
		}
	}
	// the node leaves dual-active: it lets go of its buckets, stops serving and removes the guard before the site changes
	if leaving {
		args := []string{"buckets", "retire", "-json"}
		if in.Force {
			args = append(args, "-force")
		}
		jc.Logf("== easycore-ha %s", strings.Join(args, " "))
		m, res, err := s.ctl(ctx, 90*time.Second, jc, args...)
		if acc, _ := m["accepted"].(bool); !acc {
			reason, _ := m["reason"].(string)
			if reason == "" {
				reason = tail(res.Output, 2)
			}
			if err != nil && reason == "" {
				reason = err.Error()
			}
			return fmt.Errorf("buckets retire refused: %s", reason)
		}
	}
	// 2. the site file
	vals := map[string]string{"EPDG_MODE": in.Mode}
	for k, v := range in.Values {
		vals[k] = v
	}
	jc.Logf("== site file: EPDG_MODE=%s", in.Mode)
	_, status, _, detail := s.writeSettings(putSettingsIn{Values: vals}) // the job holds the write lock already
	if status != 200 {
		return fmt.Errorf("the site file could not be changed: %s", detail)
	}
	// 3. the render (idempotent: network.sh and install.sh write only what differs)
	raw, err := os.ReadFile(s.cfg.Site)
	if err != nil {
		return err
	}
	site, _ := parseSite(string(raw))
	prev, net := s.applyPlan(site)
	if err := s.doApply(ctx, jc, raw, prev, true, net, true, false, false, false, false, nil); err != nil {
		return err
	}
	// 4. the controller reads its new file (render has settled the units)
	if in.RestartController != nil && !*in.RestartController {
		jc.Logf("the controller is not restarted here: POST /api/v1/ha/restart-controller does it")
	} else if err := s.step(ctx, jc, "restart easycore-ha.service (it reads its new file at start)", Cmd{Name: "systemctl", Args: []string{"restart", "easycore-ha.service"}}); err != nil {
		return err
	}
	jc.SetResult("mode", in.Mode)
	return nil
}

// haVersionAtLeastAA2 reports whether an `easycore-ha version` answer names v0.6.0-aa.2 or newer.
func haVersionAtLeastAA2(out string) bool {
	var v string
	for _, f := range strings.Fields(out) {
		if strings.HasPrefix(f, "v") && len(f) > 1 && f[1] >= '0' && f[1] <= '9' {
			v = f[1:]
			break
		}
	}
	if v == "" {
		return false
	}
	v, _, _ = strings.Cut(v, "+")
	core, pre, _ := strings.Cut(v, "-")
	p := strings.Split(core, ".")
	if len(p) != 3 {
		return false
	}
	var n [3]int
	for i := range p {
		x, err := strconv.Atoi(p[i])
		if err != nil {
			return false
		}
		n[i] = x
	}
	switch {
	case n[0] > 0 || n[1] > 6 || (n[1] == 6 && n[2] > 0):
		return true
	case n[1] != 6:
		return false
	}
	if pre == "" {
		return true
	}
	if rest, ok := strings.CutPrefix(pre, "aa."); ok {
		x, err := strconv.Atoi(rest)
		return err == nil && x >= 2
	}
	return false
}

// heldBy counts the buckets of a `buckets -json` answer held by node, and by the other node.
func heldBy(b map[string]any, node string) (self, peer int) {
	list, _ := b["buckets"].([]any)
	for _, x := range list {
		m, _ := x.(map[string]any)
		switch h, _ := m["holder"].(string); h {
		case node:
			self++
		case "a", "b":
			peer++
		}
	}
	return
}

// ---- the daemon's per-address API, forwarded

var reSWUAddr = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)

func (s *Server) daemon(ctx context.Context, method, path string, body []byte, timeout time.Duration) (int, []byte, error) {
	base, err := s.adminBase(ctx)
	if err != nil {
		return 0, nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, _ := http.NewRequestWithContext(cctx, method, base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, b, nil
}

func (s *Server) swuList(w http.ResponseWriter, r *http.Request, _ *Owner) {
	q := ""
	for _, k := range []string{"quiet_sec", "rtp_bps"} {
		if v := r.URL.Query().Get(k); v != "" {
			if n, err := strconv.Atoi(v); err != nil || n < 0 {
				s.problem(w, 422, "swu.query", k+" is a number")
				return
			}
			if q == "" {
				q = "?"
			} else {
				q += "&"
			}
			q += k + "=" + r.URL.Query().Get(k)
		}
	}
	code, b, err := s.daemon(r.Context(), "GET", "/api/v1/swu-addresses"+q, nil, 6*time.Second)
	if err != nil {
		s.problem(w, 503, "epdg.down", "the ePDG's admin API does not answer on this node (normal while it is not serving)")
		return
	}
	s.relay(w, code, b)
}

func (s *Server) relay(w http.ResponseWriter, code int, b []byte) {
	if code/100 != 2 {
		st := 503
		switch code {
		case 400, 404, 409, 422:
			st = code
		}
		s.problem(w, st, "epdg.swu", fmt.Sprintf("the ePDG's admin API answered %d: %s", code, strings.TrimSpace(tail(string(b), 3))))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func (s *Server) swuAccept(w http.ResponseWriter, r *http.Request, _ *Owner) {
	addr := r.PathValue("addr")
	if !reSWUAddr.MatchString(addr) {
		s.problem(w, 422, "swu.address", "addr is an IPv4 address")
		return
	}
	var in struct {
		Accept *bool `json:"accept"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if in.Accept == nil {
		s.problem(w, 422, "swu.accept", `the body is {"accept": true|false}`)
		return
	}
	body, _ := json.Marshal(map[string]bool{"accept": *in.Accept})
	code, b, err := s.daemon(r.Context(), "POST", "/api/v1/swu-addresses/"+addr+"/accept", body, 6*time.Second)
	res := "ok"
	if err != nil || code/100 != 2 {
		res = "failed"
	}
	s.audit.Write(AuditEntry{Action: "epdg.swu.accept", Target: addr, Result: res, Remote: clientIP(r), Detail: map[string]any{"accept": *in.Accept, "status": code}})
	if err != nil {
		s.problem(w, 503, "epdg.down", "the ePDG's admin API does not answer on this node")
		return
	}
	s.relay(w, code, b)
}

func (s *Server) swuRelease(w http.ResponseWriter, r *http.Request, _ *Owner) {
	addr := r.PathValue("addr")
	if !reSWUAddr.MatchString(addr) {
		s.problem(w, 422, "swu.address", "addr is an IPv4 address")
		return
	}
	in := map[string]any{}
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	if c, ok := in["cause"]; ok && c != "reactivation" && c != "none" {
		s.problem(w, 422, "swu.cause", "cause is reactivation or none")
		return
	}
	// the daemon treats skip_calls as a pointer (absent = true): pass it on explicitly, so a call is never released by omission
	if _, ok := in["skip_calls"]; !ok {
		in["skip_calls"] = true
	}
	if _, ok := in["cause"]; !ok {
		in["cause"] = "reactivation"
	}
	body, _ := json.Marshal(in)
	code, b, err := s.daemon(r.Context(), "POST", "/api/v1/swu-addresses/"+addr+"/release", body, 30*time.Second)
	res := "ok"
	if err != nil || code/100 != 2 {
		res = "failed"
	}
	s.audit.Write(AuditEntry{Action: "epdg.swu.release", Target: addr, Result: res, Remote: clientIP(r), Detail: map[string]any{"cause": in["cause"], "skip_calls": in["skip_calls"], "status": code}})
	if err != nil {
		s.problem(w, 503, "epdg.down", "the ePDG's admin API does not answer on this node")
		return
	}
	s.relay(w, code, b)
}

// eventsQuery checks after and limit (numbers) and returns them.
func eventsQuery(r *http.Request) (after, limit string, ok bool) {
	for _, k := range []string{"after", "limit"} {
		if v := r.URL.Query().Get(k); v != "" {
			if n, err := strconv.ParseUint(v, 10, 63); err != nil || (k == "limit" && (n < 1 || n > 10000)) {
				return "", "", false
			}
		}
	}
	return r.URL.Query().Get("after"), r.URL.Query().Get("limit"), true
}

// bucketsEvents is GET /buckets/events?after=&limit=: the controller's event feed (bucket_adopt, bucket_release, bucket_move,
// conflict, pinned, weight_change), `easycore-ha buckets events -after N -limit M -json`, unchanged.
func (s *Server) bucketsEvents(w http.ResponseWriter, r *http.Request, _ *Owner) {
	after, limit, ok := eventsQuery(r)
	if !ok {
		s.problem(w, 422, "events.query", "after is a sequence number, limit is 1 to 10000")
		return
	}
	args := []string{"buckets", "events"}
	if after != "" {
		args = append(args, "-after", after)
	}
	if limit != "" {
		args = append(args, "-limit", limit)
	}
	m, res, err := s.ctl(r.Context(), 20*time.Second, nil, append(args, "-json")...)
	if m == nil {
		if err == nil {
			err = errors.New("the answer is not JSON")
		}
		s.problem(w, 503, "buckets.down", "the HA controller does not answer on this node: "+err.Error()+" "+strings.TrimSpace(tail(res.Output, 2)))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.json(w, 200, m)
}

// epdgEvents is GET /epdg/events?after=&limit=: the daemon's tunnel and call feed, GET /api/v1/events, forwarded unchanged.
func (s *Server) epdgEvents(w http.ResponseWriter, r *http.Request, _ *Owner) {
	after, limit, ok := eventsQuery(r)
	if !ok {
		s.problem(w, 422, "events.query", "after is a sequence number, limit is 1 to 10000")
		return
	}
	q := ""
	for _, kv := range [][2]string{{"after", after}, {"limit", limit}} {
		if kv[1] != "" {
			if q == "" {
				q = "?"
			} else {
				q += "&"
			}
			q += kv[0] + "=" + kv[1]
		}
	}
	code, b, err := s.daemon(r.Context(), "GET", "/api/v1/events"+q, nil, 10*time.Second)
	if err != nil {
		s.problem(w, 503, "epdg.down", "the ePDG's admin API does not answer on this node (normal while it is not serving)")
		return
	}
	s.relay(w, code, b)
}

// ---- public certificates

// pemFiles are the public certificates the kit manages, by name: the CA and the ePDG's IKE certificate.
var pemFiles = map[string]bool{"ca.crt": true, "epdg.crt": true}

func (s *Server) certPEM(w http.ResponseWriter, r *http.Request, _ *Owner) {
	name := r.PathValue("file")
	if !pemFiles[name] {
		s.problem(w, 404, "certs.none", "not a public certificate the kit manages (ca.crt, epdg.crt)")
		return
	}
	b, err := os.ReadFile(filepath.Join(s.cfg.Prefix, "certs", name))
	if err != nil {
		s.problem(w, 404, "certs.none", "no such certificate on this node")
		return
	}
	// only CERTIFICATE blocks ever leave, whatever the file holds
	var out []byte
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(blk)...)
		}
	}
	if len(out) == 0 {
		s.problem(w, 404, "certs.none", "the file holds no certificate")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(out)
}
