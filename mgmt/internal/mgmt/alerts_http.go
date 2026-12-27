package mgmt

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/Easy5GCore/EasyCore-ePDG/mgmt/internal/alerts"
)

// GET /api/v1/alerts/active: this node's own alerts, derived on demand from the
// containers, the HA status, the disks, the certificates and the recent ePDG
// and AAA log lines (internal/alerts). Same JSON as the other products'
// GET /alerts/active. EasyManager's alert engine polls it and owns the
// channels, rules and notifications; the kit sends nothing itself.
func (s *Server) alertsActive(w http.ResponseWriter, r *http.Request, _ *Owner) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	in := alerts.Input{IKEErrors: -1, SWmErrors: -1}
	cs := s.containers(ctx)
	if _, err := s.sh(ctx, "docker", "info", "--format", "{{.ID}}"); err == nil {
		in.ContainersKnown = true
	}
	for _, c := range cs {
		in.Containers = append(in.Containers, alerts.Container{Name: c.Name, State: c.State})
	}
	if st, ok := s.haStatus(ctx); ok {
		in.HA = haInput(st)
	}
	in.Disks = s.diskUsage()
	for _, c := range s.readCerts() {
		in.Certs = append(in.Certs, alerts.Cert{File: c.File, DaysLeft: c.DaysLeft})
	}
	if c, ok := apiCertDays(s.cfg.certFile(), s.cfg.Now()); ok {
		in.Certs = append(in.Certs, c)
	}
	if in.ContainersKnown && !(in.HA.Paired && in.HA.Role == "standby") {
		in.IKEErrors, in.SWmErrors = s.logErrorCounts(ctx, cs)
	}
	s.json(w, 200, s.alerts.Track(in))
}

func haInput(st map[string]any) alerts.HA {
	b, _ := json.Marshal(st)
	var v struct {
		Role        string `json:"role"`
		Isolated    bool   `json:"isolated"`
		Maintenance bool   `json:"maintenance"`
		Health      struct {
			OK      bool     `json:"ok"`
			Detail  string   `json:"detail"`
			Failing []string `json:"failing"`
		} `json:"health"`
		Peer struct {
			Node   string `json:"node"`
			Lost   bool   `json:"lost"`
			BadMAC bool   `json:"bad_mac"`
		} `json:"peer"`
	}
	_ = json.Unmarshal(b, &v)
	return alerts.HA{Paired: true, Role: v.Role, Isolated: v.Isolated, Maintenance: v.Maintenance, HealthOK: v.Health.OK, HealthDetail: v.Health.Detail,
		Failing: v.Health.Failing, PeerLost: v.Peer.Lost, PeerBadMAC: v.Peer.BadMAC, PeerNode: v.Peer.Node}
}

func apiCertDays(file string, now time.Time) (alerts.Cert, bool) {
	b, err := os.ReadFile(file)
	if err != nil {
		return alerts.Cert{}, false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return alerts.Cert{}, false
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return alerts.Cert{}, false
	}
	return alerts.Cert{File: file, DaysLeft: int(c.NotAfter.Sub(now).Hours() / 24)}, true
}

// diskUsage reads the file systems the kit writes to ("/", the kit's prefix, the logs, Docker's), one entry per file system.
func (s *Server) diskUsage() []alerts.Disk {
	var out []alerts.Disk
	seen := map[uint64]bool{}
	for _, p := range []string{"/", s.cfg.Prefix, "/var/log", "/var/lib/docker"} {
		var fs syscall.Statfs_t
		var st syscall.Stat_t
		if syscall.Stat(p, &st) != nil || syscall.Statfs(p, &fs) != nil || fs.Blocks == 0 || seen[uint64(st.Dev)] {
			continue
		}
		seen[uint64(st.Dev)] = true
		used := float64(fs.Blocks-fs.Bfree) * 100 / float64(fs.Blocks-fs.Bfree+fs.Bavail)
		out = append(out, alerts.Disk{Mount: p, UsedPct: used})
	}
	return out
}

// errCounts keeps the log-derived counts for errCountsFor: EasyManager reads the
// active alerts every 5 s, and reading the last 2000 log lines of every
// container each time is wasted work for a 5-minute count.
var errCounts struct {
	sync.Mutex
	at       time.Time
	ike, swm int
}

const errCountsFor = 30 * time.Second

func (s *Server) logErrorCounts(ctx context.Context, cs []containerView) (ike, swm int) {
	errCounts.Lock()
	if !errCounts.at.IsZero() && time.Since(errCounts.at) < errCountsFor {
		ike, swm = errCounts.ike, errCounts.swm
		errCounts.Unlock()
		return ike, swm
	}
	errCounts.Unlock()
	defer func() {
		errCounts.Lock()
		errCounts.at, errCounts.ike, errCounts.swm = time.Now(), ike, swm
		errCounts.Unlock()
	}()
	ike, swm = -1, -1
	since := "5m"
	for _, c := range cs {
		svc := alerts.ServiceOf(c.Name)
		if c.State != "running" || (svc != "epdg" && svc != "aaa") {
			continue
		}
		o, err := s.sh(ctx, "docker", "logs", "--since", since, "--tail", "2000", c.Name)
		if err != nil {
			continue
		}
		i, w := alerts.CountErrors(o)
		if svc == "epdg" {
			ike = max(ike, 0) + i
		}
		swm = max(swm, 0) + w
	}
	return ike, swm
}

// GET /api/v1/metrics/node: the host's node-exporter metrics (Prometheus text),
// read from the exporter on the loopback address deploy/api.sh installs. Behind
// the owner token, so EasyManager can federate it without a port opened on the node.
func (s *Server) nodeMetrics(w http.ResponseWriter, r *http.Request, _ *Owner) {
	url := s.cfg.NodeExporter
	if url == "" {
		url = "http://127.0.0.1:9100/metrics"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.problem(w, 503, "metrics.node_exporter_down", "node-exporter does not answer on this node (deploy/api.sh install sets it up)")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		s.problem(w, 502, "metrics.node_exporter", "node-exporter answered "+resp.Status)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 16<<20))
}
