package mgmt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Easy5GCore/EasyCore-ePDG/mgmt/internal/alerts"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
	"github.com/Easy5GCore/EasyCore-HA/ownerclaim"
)

// Server is the management API.
type Server struct {
	// ctlSettle and ctlPoll time the wait after a controller restart (zero: the defaults; tests shorten them).
	ctlSettle, ctlPoll time.Duration
	cfg                Config
	run                Runner
	jobs               *Jobs
	audit              *Audit
	log                *slog.Logger
	claimMu            sync.Mutex
	rlMu               sync.Mutex
	rl                 map[string]bucket
	netMu              sync.Mutex
	pend               *pendingNet
	// probe replaces the TLS handshake with the peer (tests).
	probe func(ctx context.Context, addr string) (string, error)
	// reseed asks the HA controller for a re-seed (tests replace it).
	reseed func(ctx context.Context) (string, error)
	// host and os are the operating-system settings (oshost.go, osjobs.go).
	host   osHost
	os     *osJobs
	lmKick chan struct{}
	// alerts remembers when each derived alert began (alerts_http.go).
	alerts alerts.Tracker
	// ctlTried is the stale controller process the automatic restart has tried (controller.go).
	// admMu guards the remembered address of the daemon's admin API (admin.go).
	admMu    sync.Mutex
	admHP    string
	admFor   string
	admAt    time.Time
	ctlMu    sync.Mutex
	ctlTried string
	// insp holds the mock-restore stages (inspect.go).
	insp inspectMgr
}

// New makes a server. run nil runs commands on the host.
func New(cfg Config, run Runner, log *slog.Logger) *Server {
	cfg = cfg.Defaults()
	if run == nil {
		run = ExecRunner{}
	}
	if log == nil {
		log = slog.Default()
	}
	a := NewAudit(cfg.AuditLog, cfg.Now)
	s := &Server{cfg: cfg, run: run, audit: a, log: log, rl: map[string]bucket{}}
	s.jobs = NewJobs(cfg.Now, a, filepath.Join(cfg.State, "jobs"))
	s.inspectCleanup()
	s.initOS(realHost{}, hostjob.OSFS{}, hostjob.ExecSystemd{}, hostjob.SystemClock{})
	return s
}

// Handler is the API.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	own := func(f func(http.ResponseWriter, *http.Request, *Owner)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if o := s.authOwner(w, r); o != nil {
				f(w, r, o)
			}
		}
	}
	m.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		s.json(w, 200, map[string]any{"ok": true, "product": Spec.Product, "version": Version})
	})
	m.HandleFunc("POST "+Spec.PathHello, s.hello)
	m.HandleFunc("POST "+Spec.PathClaim, s.claim)
	m.HandleFunc("GET /api/v1/owner", s.getOwner)
	m.HandleFunc("POST /api/v1/owner/code", s.postCode)
	m.HandleFunc("PUT /api/v1/owner", s.putOwner)
	m.HandleFunc("POST /api/v1/owner/rotate", s.rotate)
	m.HandleFunc("POST /api/v1/owner/release", s.release)
	m.HandleFunc("GET /api/v1/owner/nodes", s.ownerNodes)

	m.HandleFunc("GET /api/v1/status", own(s.status))
	m.HandleFunc("GET /api/v1/version", own(s.version))
	m.HandleFunc("GET /api/v1/jobs", own(s.listJobs))
	m.HandleFunc("GET /api/v1/jobs/{id}", own(s.getJob))
	m.HandleFunc("GET /api/v1/settings", own(s.getSettings))
	m.HandleFunc("PUT /api/v1/settings", own(s.putSettings))
	m.HandleFunc("GET /api/v1/settings/{kind}", own(s.getStack))
	m.HandleFunc("PUT /api/v1/settings/{kind}", own(s.putStack))
	m.HandleFunc("GET /api/v1/epdg/{rest...}", own(s.adminGet))
	m.HandleFunc("GET /api/v1/epdg/swu-addresses", own(s.swuList))
	m.HandleFunc("POST /api/v1/epdg/swu-addresses/{addr}/accept", own(s.swuAccept))
	m.HandleFunc("POST /api/v1/epdg/swu-addresses/{addr}/release", own(s.swuRelease))
	m.HandleFunc("POST /api/v1/epdg/restart", own(s.epdgRestart))
	m.HandleFunc("GET /api/v1/buckets", own(s.bucketsGet))
	m.HandleFunc("GET /api/v1/buckets/events", own(s.bucketsEvents))
	m.HandleFunc("GET /api/v1/epdg/events", own(s.epdgEvents))
	m.HandleFunc("POST /api/v1/buckets/move", own(s.bucketsMove))
	m.HandleFunc("POST /api/v1/buckets/drain", own(s.bucketsDrain))
	m.HandleFunc("POST /api/v1/buckets/undrain", own(s.bucketsUndrain))
	m.HandleFunc("POST /api/v1/buckets/handback", own(s.bucketsHandback))
	m.HandleFunc("POST /api/v1/buckets/rebalance", own(s.bucketsRebalance))
	m.HandleFunc("POST /api/v1/ha/mode", own(s.haMode))
	m.HandleFunc("GET /api/v1/certs/{file}/pem", own(s.certPEM))
	m.HandleFunc("POST /api/v1/epdg/clients/{imsi}/release", own(s.adminRelease))
	m.HandleFunc("GET /api/v1/files", own(s.listFiles))
	m.HandleFunc("GET /api/v1/files/{path...}", own(s.getFile))
	m.HandleFunc("PUT /api/v1/files/{path...}", own(s.putFile))
	m.HandleFunc("POST /api/v1/settings/kept/{path...}", own(s.resolveKept))
	m.HandleFunc("POST /api/v1/settings/apply", own(s.applySettings))
	m.HandleFunc("POST /api/v1/settings/confirm", own(s.confirmNetwork))
	m.HandleFunc("POST /api/v1/settings/revert", own(s.revertNetwork))
	m.HandleFunc("GET /api/v1/services", own(s.services))
	m.HandleFunc("GET /api/v1/routing", own(s.routing))
	m.HandleFunc("POST /api/v1/services/{name}/restart", own(s.restartService))
	m.HandleFunc("POST /api/v1/services/{name}/{action}", own(s.unitAction))
	m.HandleFunc("GET /api/v1/logs", own(s.logs))
	m.HandleFunc("GET /api/v1/alerts/active", own(s.alertsActive))
	m.HandleFunc("GET /api/v1/metrics/node", own(s.nodeMetrics))
	m.HandleFunc("POST /api/v1/backups/full", own(s.backup))
	m.HandleFunc("POST /api/v1/restore", own(s.restore))
	m.HandleFunc("POST /api/v1/backups/inspect", own(s.inspectCreate))
	m.HandleFunc("GET /api/v1/backups/inspect/{stage}/items", own(s.inspectItems))
	m.HandleFunc("GET /api/v1/backups/inspect/{stage}/items/{id...}", own(s.inspectItem))
	m.HandleFunc("DELETE /api/v1/backups/inspect/{stage}", own(s.inspectDelete))
	m.HandleFunc("GET /api/v1/ha", own(s.haGet))
	m.HandleFunc("GET /api/v1/ha/pair/recipient", own(s.haRecipient))
	m.HandleFunc("POST /api/v1/ha/pair/keys", own(s.haPairKeys))
	m.HandleFunc("POST /api/v1/ha/pair/key", own(s.haPairKey))
	m.HandleFunc("POST /api/v1/ha/init", own(s.haInit))
	m.HandleFunc("POST /api/v1/ha/controller", own(s.haController))
	m.HandleFunc("POST /api/v1/ha/rekey", own(s.haRekey))
	m.HandleFunc("POST /api/v1/ha/leave", own(s.haLeave))
	m.HandleFunc("POST /api/v1/ha/reseed", own(s.haReseed))
	m.HandleFunc("GET /api/v1/ha/switchover-key", own(s.haSwitchoverKey))
	m.HandleFunc("POST /api/v1/ha/switchover", own(s.haSwitchover))
	m.HandleFunc("POST /api/v1/ha/maintenance", own(s.haMaintenance))
	m.HandleFunc("POST /api/v1/upgrade", own(s.upgrade))
	m.HandleFunc("GET /api/v1/releases", own(s.listReleases))
	m.HandleFunc("POST /api/v1/releases", own(s.uploadRelease))
	m.HandleFunc("DELETE /api/v1/releases/{version}", own(s.deleteRelease))
	m.HandleFunc("POST /api/v1/ha/restart-controller", own(s.haRestartController))
	m.HandleFunc("POST /api/v1/ha/controller/restart", own(s.haRestartController)) // the same call under the name EasyManager uses
	m.HandleFunc("GET /api/v1/certs", own(s.certs))
	m.HandleFunc("POST /api/v1/certs/regenerate", own(s.certsRegenerate))
	m.HandleFunc("PUT /api/v1/certs", own(s.certsPut))
	m.HandleFunc("GET /api/v1/tls", own(s.tlsGet))
	m.HandleFunc("POST /api/v1/tls/stage", own(s.tlsStagePost))
	m.HandleFunc("DELETE /api/v1/tls/stage", own(s.tlsStageDelete))
	m.HandleFunc("POST /api/v1/tls/activate", own(s.tlsActivate))
	m.HandleFunc("POST /api/v1/owner/pins/ack", own(s.pinAck))
	s.osRoutes(m, own)
	return s.recoverer(m)
}

func (s *Server) recoverer(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if e := recover(); e != nil {
				s.log.Error("panic", "err", e)
				s.problem(w, 500, "internal", "internal error")
			}
		}()
		h.ServeHTTP(w, r)
	})
}

// Serve listens on cfg.Listen with the API certificate until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	// The pair is read from disk at each handshake that follows a change (an activation), so a new key is served without a restart.
	holder := &certHolder{crt: s.cfg.certFile(), key: s.cfg.keyFile()}
	if _, err := holder.get(nil); err != nil {
		return fmt.Errorf("the API certificate (deploy/api.sh install makes it): %w", err)
	}
	tlsCfg := &tls.Config{GetCertificate: holder.get, MinVersion: tls.VersionTLS12}
	s.resumePending()
	s.takePreseed()
	go s.serveLocal(ctx)
	go s.runRole(ctx)
	go s.reconcileLoop(ctx)
	go s.controllerLoop(ctx)
	s.log.Info("easycore-epdg-api starting", "addr", s.cfg.Listen, "version", Version)
	return s.serveListeners(ctx, tlsCfg)
}

// ---- answers

func (s *Server) json(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(emptyLists(v))
}

// problem is an error answer (the shape the other Easy products use: detail and code).
func (s *Server) problem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"title": http.StatusText(status), "status": status, "code": code, "detail": detail})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	s.log.Error("request failed", "err", err)
	s.problem(w, 500, "internal", err.Error())
}

func (s *Server) protoErr(w http.ResponseWriter, err error) {
	var pe *ownerclaim.Error
	if errors.As(err, &pe) {
		e := Spec.Err(pe)
		s.problem(w, e.Status, e.Code, e.Msg)
		return
	}
	s.problem(w, 400, "owner.bad", err.Error())
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		s.problem(w, 400, "body", "the request body is not valid JSON: "+err.Error())
		return false
	}
	return true
}
