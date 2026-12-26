package mgmt

// A standalone ePDG (one node, no pair, no easycore-ha) still has to appear in
// the cluster: the packet core reads every ePDG node's public role document
// (GET http://<management address>:7846/ha/role, the one easycore-ha serves on
// a pair node) to draw the ePDG and to know it is there. A standalone node has
// no controller, so this API answers the same document for it: one node, a,
// not paired, with the service addresses it holds. It is read-only and
// unauthenticated like the controller's, and it stops serving when the node
// gets a pair identity (NODE_ID set): easycore-ha then owns the port.

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

// RolePort is the public role port of the ePDG controller (EasyCore-HA).
const RolePort = "7846"

// roleDoc is the role document of a standalone node (the fields the core
// reads from the controller's).
type roleDoc struct {
	Product     string    `json:"product"`
	Version     string    `json:"version"`
	Paired      bool      `json:"paired"`
	Maintenance bool      `json:"maintenance"`
	Healthy     bool      `json:"healthy"`
	Detail      string    `json:"detail"`
	Floating    []string  `json:"floating"`
	Updated     time.Time `json:"updated"`
	Node        string    `json:"node"`
	Hostname    string    `json:"hostname"`
	Role        string    `json:"role"`
	Management  string    `json:"management"`
	Transit     string    `json:"transit"`
	Loopback    string    `json:"loopback"`
}

// standaloneRole builds the role document from the site file: ok false on a
// pair node (NODE_ID set) or a host without a site file.
func (s *Server) standaloneRole(ctx context.Context) (roleDoc, bool) {
	site, err := s.readSite()
	if err != nil || site["NODE_ID"] != "" {
		return roleDoc{}, false
	}
	d := roleDoc{Product: "EasyCore-ePDG", Version: Version, Node: "a", Hostname: site["NODE_NAME"], Role: "single",
		Management: site["MGMT_IP"], Transit: site["TRANSIT_IP"], Loopback: site["NODE_LOOPBACK"], Updated: s.cfg.Now().UTC(), Floating: []string{}}
	for _, k := range []string{"EPDG_IP", "AAA_IP"} {
		if v := site[k]; v != "" {
			d.Floating = append(d.Floating, v)
		}
	}
	d.Floating = append(d.Floating, strings.Fields(site["SERVICE_IPS_EXTRA"])...)
	// Healthy: the ePDG's own unit runs.
	o, _ := s.sh(ctx, "systemctl", "show", "easycore-epdg.service", "-p", "ActiveState")
	d.Healthy = parseKV(o)["ActiveState"] == "active"
	if !d.Healthy {
		d.Detail = "easycore-epdg.service is not active"
	}
	return d, true
}

func (s *Server) roleHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /ha/role", func(w http.ResponseWriter, r *http.Request) {
		d, ok := s.standaloneRole(r.Context())
		if !ok {
			s.problem(w, http.StatusNotFound, "ha.not_standalone", "this node is a pair node: its controller serves the role")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(d)
	})
	return m
}

// runRole serves the standalone role document on the management address
// while the node has no pair identity, and gives the port up (for easycore-ha)
// when it gets one. It checks every roleCheck.
func (s *Server) runRole(ctx context.Context) {
	t := time.NewTicker(roleCheck)
	defer t.Stop()
	var srv *http.Server
	stop := func() {
		if srv != nil {
			sc, c := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Shutdown(sc)
			c()
			srv = nil
		}
	}
	defer stop()
	for {
		site, err := s.readSite()
		standalone := err == nil && site["NODE_ID"] == "" && site["MGMT_IP"] != ""
		switch {
		case standalone && srv == nil:
			addr := net.JoinHostPort(site["MGMT_IP"], RolePort)
			ln, lerr := net.Listen("tcp", addr)
			if lerr != nil {
				s.log.Warn("the standalone role port is not available", "addr", addr, "err", lerr)
				break
			}
			srv = &http.Server{Handler: s.roleHandler(), ReadHeaderTimeout: 5 * time.Second}
			go func(h *http.Server) {
				if err := h.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					s.log.Warn("the standalone role listener stopped", "err", err)
				}
			}(srv)
			s.log.Info("serving the standalone ePDG role", "addr", addr)
		case !standalone && srv != nil:
			s.log.Info("this node has a pair identity: the standalone role listener stops")
			stop()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// roleCheck is how often the site file is looked at.
const roleCheck = 10 * time.Second
