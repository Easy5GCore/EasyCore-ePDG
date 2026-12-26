package mgmt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"
)

// The pass-through of the ePDG's read-only admin API (GET /api/v1/epdg/...): EasyManager's Subscribers, Sessions
// and Data Plane pages read the stack through it, with the owner token, so the admin port itself never has to be
// reachable from EasyManager. Strict path allowlist, GET only, IMSI checked.

var adminPath = regexp.MustCompile(`^(health|status|clients|sessions|stats|stats/(bpf|gtpu|ipsec)|clients/[0-9]{5,15}|clients/[0-9]{5,15}/diag|sessions/[0-9]{5,15}|metrics)$`)

func (s *Server) adminBase() (string, error) {
	if s.cfg.AdminBase != "" {
		return s.cfg.AdminBase, nil
	}
	site, err := s.readSite()
	if err != nil || site["EPDG_IP"] == "" {
		return "", errors.New("the kit is not installed on this node")
	}
	port := "8080"
	if st := Stacks["epdg"]; st != nil {
		if o := s.readOverrides(st); o["api.listen_port"] != "" {
			port = o["api.listen_port"]
		}
	}
	return "http://" + site["EPDG_IP"] + ":" + port, nil
}

func (s *Server) adminGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	rest := r.PathValue("rest")
	if !adminPath.MatchString(rest) {
		s.problem(w, 404, "epdg.path", "not a path of the ePDG's admin API this API forwards")
		return
	}
	base, err := s.adminBase()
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
