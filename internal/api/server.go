// Package api implements the Huma administrative API described in
// docs/api_handoff.md. It only reads from the session store and the GTP-U/
// XFRM managers — it must never call any state-mutating method on them. The one
// action is the release of a subscriber's tunnels (POST /clients/{imsi}/release),
// which goes through the IKE server like every other teardown.
package api

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/events"
	"vectorcore-epdg/internal/gtpu"
	"vectorcore-epdg/internal/ikev2"
	"vectorcore-epdg/internal/session"
)

const basePath = "/api/v1"

// BuildInfo carries the binary's version metadata into the /status endpoint.
type BuildInfo struct {
	Version   string
	BuildDate string
}

// sessionStore is the subset of *session.Manager the API reads from.
type sessionStore interface {
	Snapshot() []*session.Session
	FindByIMSIAPN(imsi, apn string) *session.Session
}

// gtpuStore is the subset of *gtpu.Manager the API reads from.
type gtpuStore interface {
	SessionSnapshot(sessionID string) (gtpu.Session, bool)
	Stats() gtpu.DataplaneStats
	XDPCounters() map[string]uint64
	TCCounters() map[string]uint64
	BPFMapOccupancy() map[string]int
	ActiveSessionCount() int
}

// ikeBackend is the subset of *ikev2.Server the API uses: the per-UE measurement data, the unknown-SPI
// ring, and the administrative release (the one thing here that changes state).
type ikeBackend interface {
	SAInfo(spiI uint64) (ikev2.SAInfo, bool)
	UnknownSPI() ([]ikev2.UnknownSPIEntry, uint64)
	ReleaseByIMSI(imsi string, reactivation bool, maxWait time.Duration) []ikev2.ReleaseResult
	// per-SWu-address operations (EasyCore active-active)
	SWuAddresses(quiet time.Duration, rtpBps uint64) []ikev2.SWuAddress
	SetAccepting(addr string, accept bool) bool
	ReleaseAddress(addr string, o ikev2.AddrReleaseOpts) (ikev2.AddrReleaseResult, bool)
}

// Server hosts the administrative API's HTTP listener.
type Server struct {
	cfg       config.APIConfig
	sessions  sessionStore
	gtpu      gtpuStore
	ike       ikeBackend
	events    *events.Recorder
	build     BuildInfo
	log       *slog.Logger
	httpSrv   *http.Server
	legacy    *http.Server // transitional: the service-address listener for local callers (legacy.go)
	startedAt time.Time
	identity  *config.Identity
	stateID   uint32
}

// NewServer constructs an API server. It does not start listening until Start is called.
func NewServer(cfg config.APIConfig, sessions sessionStore, gtpuMgr gtpuStore, build BuildInfo, log *slog.Logger) *Server {
	return &Server{
		cfg:      cfg,
		sessions: sessions,
		gtpu:     gtpuMgr,
		build:    build,
		log:      log,
	}
}

// SetIdentity records the node identity the ePDG resolved at start and its SWm Origin-State-Id (EasyCore), shown
// by GET /status.
func (s *Server) SetIdentity(id config.Identity, originStateID uint32) {
	s.identity, s.stateID = &id, originStateID
}

// SetEvents connects the tunnel and call history behind GET /events.
func (s *Server) SetEvents(r *events.Recorder) { s.events = r }

// SetIKE connects the IKE server; without it the IKE measurement data is absent and release answers 503.
func (s *Server) SetIKE(ike ikeBackend) { s.ike = ike }

// ikeCaps returns the measurement data of the session's IKE SA, or nil.
func (s *Server) ikeCaps(sess *session.Session) *ikev2.SAInfo {
	if s.ike == nil {
		return nil
	}
	sess.RLock()
	spiI := sess.IkeSPII
	sess.RUnlock()
	if spiI == 0 {
		return nil
	}
	info, ok := s.ike.SAInfo(spiI)
	if !ok {
		return nil
	}
	return &info
}

// Start builds the route table and begins serving HTTP in the background.
// Matches the Start(ctx) error convention used by the gtpu/s2b/swm components.
func (s *Server) Start(ctx context.Context) error {
	s.startedAt = time.Now()

	mux := s.newMux()

	addr := fmt.Sprintf("%s:%d", s.cfg.ListenAddress, s.cfg.ListenPort)
	s.httpSrv = &http.Server{
		Addr:    addr,
		Handler: mux,
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("admin API: listen %s: %w", addr, err)
	}
	if la := s.cfg.LegacyListenAddress; la != "" && la != s.cfg.ListenAddress {
		laddr := net.JoinHostPort(la, fmt.Sprint(s.cfg.ListenPort))
		lln, lerr := net.Listen("tcp", laddr)
		if lerr != nil {
			_ = ln.Close()
			return fmt.Errorf("admin API: legacy listen %s: %w", laddr, lerr)
		}
		s.legacy = &http.Server{Handler: mux}
		go func() {
			if err := s.legacy.Serve(newLocalOnlyListener(lln, nil)); err != nil && err != http.ErrServerClosed {
				s.log.Error("admin API legacy listener stopped unexpectedly", "error", err)
			}
		}()
		s.log.Info("admin API legacy listener (transitional): local connections only", "addr", laddr)
	}

	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			s.log.Error("admin API server stopped unexpectedly", "error", err)
		}
	}()

	return nil
}

// newMux builds the route table: the Huma API under /api/v1 and the
// Prometheus endpoint at /metrics (after itskimffs/vectorcore-ePDG commit 381f1ee).
func (s *Server) newMux() *http.ServeMux {
	mux := http.NewServeMux()
	humaConfig := huma.DefaultConfig("VectorCore ePDG", s.build.Version)
	// No "$schema" property and Link header in responses: huma builds them from the request's Host header,
	// which would put whatever address the caller used into every body.
	humaConfig.CreateHooks = nil
	humaAPI := humago.New(mux, humaConfig)

	s.registerHealth(humaAPI)
	s.registerClients(humaAPI)
	s.registerSessions(humaAPI)
	s.registerStats(humaAPI)
	s.registerIKE(humaAPI)
	s.registerSWuAddresses(humaAPI)
	s.registerEvents(humaAPI)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	return mux
}

// Stop gracefully shuts down the HTTP listener.
func (s *Server) Stop() error {
	if s.httpSrv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if s.legacy != nil {
		_ = s.legacy.Shutdown(ctx)
	}
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) registerHealth(api huma.API) {
	huma.Get(api, basePath+"/health", func(ctx context.Context, _ *struct{}) (*struct{ Body HealthResponse }, error) {
		return &struct{ Body HealthResponse }{HealthResponse{Status: "ok"}}, nil
	})

	huma.Get(api, basePath+"/status", func(ctx context.Context, _ *struct{}) (*struct{ Body StatusResponse }, error) {
		active := 0
		for _, sess := range s.sessions.Snapshot() {
			sess.RLock()
			isActive := sess.State == session.StateActive
			sess.RUnlock()
			if isActive {
				active++
			}
		}
		resp := StatusResponse{
			Version:       s.build.Version,
			BuildDate:     s.build.BuildDate,
			UptimeSeconds: int64(time.Since(s.startedAt).Seconds()),
			ActiveClients: active,
			Identity:      s.identity,
			OriginStateID: s.stateID,
		}
		if s.ike != nil {
			for _, a := range s.ike.SWuAddresses(30*time.Second, 8000) {
				resp.SWuAddresses = append(resp.SWuAddresses, SWuAddressStatus{Address: a.Address, Accepting: a.Accepting})
			}
		}
		return &struct{ Body StatusResponse }{resp}, nil
	})
}
