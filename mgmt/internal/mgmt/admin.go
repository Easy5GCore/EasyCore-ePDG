package mgmt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"time"
)

// The pass-through of the ePDG's read-only admin API (GET /api/v1/epdg/...): EasyManager's Subscribers, Sessions
// and Data Plane pages read the stack through it, with the owner token, so the admin port itself never has to be
// reachable from EasyManager (the daemon binds the loopback address only). Strict path allowlist, GET only, IMSI
// checked; the one write is the release of a subscriber's tunnels (adminRelease).

var adminPath = regexp.MustCompile(`^(health|status|clients|sessions|stats|stats/(bpf|gtpu|ipsec)|clients/[0-9]{5,15}|clients/[0-9]{5,15}/diag|sessions/[0-9]{5,15}|unknown-spi|metrics)$`)

var releasePath = regexp.MustCompile(`^[0-9]{5,15}$`)

// adminBase is the base URL the admin API answers on. cfg.AdminBase (tests) wins; otherwise adminResolve.
func (s *Server) adminBase(ctx context.Context) (string, error) {
	if s.cfg.AdminBase != "" {
		return s.cfg.AdminBase, nil
	}
	site, err := s.readSite()
	if err != nil || site["EPDG_IP"] == "" {
		return "", errors.New("the kit is not installed on this node")
	}
	return "http://" + s.adminResolve(ctx, site["EPDG_IP"]), nil
}

// adminHostPort is where the ePDG daemon's admin API answers on this node from this release on: the loopback
// address, never the SWu service address (phones reach that one over Wi-Fi). An owner override of
// api.listen_address that names one address is followed; the wildcard means loopback.
func (s *Server) adminHostPort() string {
	host, port := "127.0.0.1", "8080"
	if st := Stacks["epdg"]; st != nil {
		o := s.readOverrides(st)
		if p := o["api.listen_port"]; p != "" {
			port = p
		}
		if a := o["api.listen_address"]; a != "" && a != "0.0.0.0" && a != "::" {
			host = a
		}
	}
	return net.JoinHostPort(host, port)
}

// adminLegacyHostPort is where a daemon started before the move answers: the service address, which only this
// host's own processes may use (a transitional listener of the daemon). TRANSITIONAL, with it.
func (s *Server) adminLegacyHostPort(serviceIP string) string {
	_, port, _ := net.SplitHostPort(s.adminHostPort())
	return net.JoinHostPort(serviceIP, port)
}

// adminCacheTTL is how long a working address is trusted before it is probed again.
const adminCacheTTL = 10 * time.Second

// adminResolve returns the address the daemon answers on: the configured one first, then the legacy service
// address (a daemon that started before the move, kept running through an upgrade). The working one is remembered
// briefly. When neither answers the configured one is returned, so the caller's own error names it.
func (s *Server) adminResolve(ctx context.Context, serviceIP string) string {
	primary := s.adminHostPort()
	s.admMu.Lock()
	if s.admHP != "" && s.admFor == primary && s.cfg.Now().Sub(s.admAt) < adminCacheTTL {
		hp := s.admHP
		s.admMu.Unlock()
		return hp
	}
	s.admMu.Unlock()
	cands := []string{primary}
	if legacy := s.adminLegacyHostPort(serviceIP); legacy != primary {
		cands = append(cands, legacy)
	}
	for _, hp := range cands {
		if s.adminAnswers(ctx, hp) {
			s.admMu.Lock()
			s.admHP, s.admFor, s.admAt = hp, primary, s.cfg.Now()
			s.admMu.Unlock()
			return hp
		}
	}
	return primary
}

func (s *Server) adminAnswers(ctx context.Context, hp string) bool {
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, "GET", "http://"+hp+"/api/v1/health", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

func (s *Server) adminGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	rest := r.PathValue("rest")
	if !adminPath.MatchString(rest) {
		s.problem(w, 404, "epdg.path", "not a path of the ePDG's admin API this API forwards")
		return
	}
	base, err := s.adminBase(r.Context())
	if err != nil {
		s.problem(w, 503, "epdg.down", err.Error())
		return
	}
	url := base + "/api/v1/" + rest
	if rest == "metrics" {
		url = base + "/metrics"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.problem(w, 503, "epdg.down", "the ePDG's admin API does not answer on this node (normal on a standby node)")
		return
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 404:
		s.problem(w, 404, "epdg.none", "the ePDG has no such subscriber")
		return
	case resp.StatusCode != 200:
		s.problem(w, 503, "epdg.down", fmt.Sprintf("the ePDG's admin API answered %d", resp.StatusCode))
		return
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 16<<20))
}

// adminRelease is POST /api/v1/epdg/clients/{imsi}/release: the daemon tears every tunnel of the subscriber down
// (S2b Delete Session, SWm STR) and sends the IKE Delete. Body {"cause": "reactivation" | "none"}; reactivation (the
// default) adds REACTIVATION_REQUESTED_CAUSE so the phone sets the tunnel up again at once. Owner only, audited.
func (s *Server) adminRelease(w http.ResponseWriter, r *http.Request, _ *Owner) {
	imsi := r.PathValue("imsi")
	if !releasePath.MatchString(imsi) {
		s.problem(w, 400, "epdg.imsi", "the IMSI is 5 to 15 digits")
		return
	}
	var in struct {
		Cause string `json:"cause"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
			s.problem(w, 400, "epdg.body", "the body is JSON like {\"cause\": \"reactivation\"}")
			return
		}
	}
	if in.Cause == "" {
		in.Cause = "reactivation"
	}
	if in.Cause != "reactivation" && in.Cause != "none" {
		s.problem(w, 400, "epdg.cause", "cause is reactivation or none")
		return
	}
	audit := func(result string, status int) {
		s.audit.Write(AuditEntry{Action: "epdg.release", Target: imsi, Result: result, Remote: clientIP(r),
			Detail: map[string]any{"cause": in.Cause, "status": status}})
	}
	base, err := s.adminBase(r.Context())
	if err != nil {
		audit("failed", 503)
		s.problem(w, 503, "epdg.down", err.Error())
		return
	}
	payload, _ := json.Marshal(map[string]string{"cause": in.Cause})
	// The daemon may wait up to 10 s for a request of its own to be answered, then S2b and SWm teardown take up to 6 s.
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", base+"/api/v1/clients/"+imsi+"/release", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		audit("failed", 503)
		s.problem(w, 503, "epdg.down", "the ePDG's admin API does not answer on this node (normal on a standby node)")
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == 404:
		audit("none", 404)
		s.problem(w, 404, "epdg.none", "the ePDG has no tunnel for that subscriber")
		return
	case resp.StatusCode != 200:
		audit("failed", resp.StatusCode)
		s.problem(w, 503, "epdg.down", fmt.Sprintf("the ePDG's admin API answered %d", resp.StatusCode))
		return
	}
	audit("ok", 200)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(body)
}
