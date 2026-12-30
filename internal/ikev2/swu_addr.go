package ikev2

// Per-SWu-address operations (EasyCore active-active, Phase B): the bucket manager of the HA controller moves one
// SWu service address between two nodes. For that the daemon reports what each address carries (IKE SAs, sessions,
// calls, active media, subscribers that also have a tunnel on another address), can stop accepting new IKE_SA_INIT
// on one address, and can release the tunnels of one address cleanly.

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"vectorcore-epdg/internal/events"
)

// mediaSampleEvery is how often the ESP byte counters of the kernel are read; mediaKeep how much history is kept
// (the longest quiet window the API accepts is shorter).
const (
	mediaSampleEvery = 5 * time.Second
	mediaKeep        = 130 * time.Second
)

// A media call (events.MediaCall): ESP traffic of the tunnel's SAs above mediaCallBps over the last mediaCallWindow.
// Voice is 20 to 80 kbit/s each way with the ESP overhead, IMS signalling and keep-alives far below; the rate is the
// API's default rtp_bps, which the HA controller's call protection uses too.
const (
	mediaCallBps    = 8000
	mediaCallWindow = 10 * time.Second
)

type mediaSample struct {
	t time.Time
	b uint64
}

// mediaTracker keeps the recent history of the XFRM byte counter of every ESP SPI, so that "ESP traffic in the last
// quiet window" can be answered from counters that only grow.
type mediaTracker struct {
	mu       sync.Mutex
	counters func() (map[uint32]uint64, error)
	hist     map[uint32][]mediaSample
	last     time.Time
}

func newMediaTracker(counters func() (map[uint32]uint64, error)) *mediaTracker {
	return &mediaTracker{counters: counters, hist: map[uint32][]mediaSample{}}
}

func (m *mediaTracker) run(ctx context.Context) {
	tk := time.NewTicker(mediaSampleEvery)
	defer tk.Stop()
	for {
		m.sample(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

// sample reads the counters once and forgets the SPIs that are gone and the samples that are too old.
func (m *mediaTracker) sample(now time.Time) {
	c, err := m.counters()
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.last = now
	for spi, b := range c {
		h := append(m.hist[spi], mediaSample{now, b})
		// keep one sample older than the horizon as the baseline of the longest window
		for len(h) > 2 && now.Sub(h[1].t) > mediaKeep {
			h = h[1:]
		}
		m.hist[spi] = h
	}
	for spi := range m.hist {
		if _, ok := c[spi]; !ok {
			delete(m.hist, spi)
		}
	}
}

// fresh samples again when the last sample is older than a second, so a query sees current counters.
func (m *mediaTracker) fresh(now time.Time) {
	m.mu.Lock()
	stale := now.Sub(m.last) > time.Second
	m.mu.Unlock()
	if stale {
		m.sample(now)
	}
}

// rate is the ESP rate of one SPI in bits per second over the last window: from the newest sample back to the
// newest sample at or before the window start, else the oldest one. With a single sample (an SPI first seen now)
// the whole counter counts as the traffic of the window.
func (m *mediaTracker) rate(spi uint32, window time.Duration, now time.Time) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.hist[spi]
	if len(h) == 0 || window <= 0 {
		return 0
	}
	cur := h[len(h)-1]
	base := h[0]
	for _, sm := range h {
		if !sm.t.After(now.Add(-window)) {
			base = sm
		}
	}
	var delta uint64
	el := cur.t.Sub(base.t)
	switch {
	case len(h) == 1:
		delta, el = cur.b, window
	case cur.b < base.b:
		return 0
	default:
		delta = cur.b - base.b
		if el < time.Second {
			el = window
		}
	}
	return uint64(float64(delta) * 8 / el.Seconds())
}

// SWuSA is the per-address view of one IKE SA.
type SWuSA struct {
	SPII        uint64
	Address     string // the SWu address of the IKE SA
	IMSI        string
	SessionID   string
	ESPSPIs     [2]uint32 // inbound, outbound
	Call        bool      // the session has a bearer of QCI 1 or 2
	ActiveMedia bool      // ESP traffic above the threshold in the quiet window
}

// InCall: a QCI 1 or 2 bearer, or voice media on the default bearer (Wi-Fi calls get no dedicated bearer when the
// IMS asks for no QoS on Wi-Fi).
func (e SWuSA) InCall() bool { return e.Call || e.ActiveMedia }

// SWuAddress is what one SWu listen address carries now.
type SWuAddress struct {
	Address     string
	Local       bool
	Accepting   bool
	IKESAs      int
	Sessions    int
	Calls       int // IKE SAs in a call (SWuSA.InCall)
	ActiveMedia int
	Linked      []string // other addresses with an IKE SA of the same IMSI
	InitDropped uint64   // IKE_SA_INITs dropped while not accepting
}

func (s *Server) listenerFor(addr string) *listener {
	ip := net.ParseIP(addr)
	if ip == nil {
		return nil
	}
	for _, l := range s.listeners {
		if l.addr.Equal(ip) {
			return l
		}
	}
	return nil
}

// SetAccepting turns the acceptance of IKE_SA_INIT on one listen address on or off: off, the packet is dropped
// without a response; existing IKE SAs and the other addresses are untouched. Not persisted. It reports false for
// an address that is not a listen address.
func (s *Server) SetAccepting(addr string, accept bool) bool {
	l := s.listenerFor(addr)
	if l == nil {
		return false
	}
	was := !l.refused.Swap(!accept)
	if was != accept {
		s.log.Info("SWu address accept changed", "address", l.addr.String(), "accepting", accept, "init_dropped", l.dropped.Load())
	}
	return true
}

// Accepting reports whether a listen address takes IKE_SA_INIT (false too for an address that is not one).
func (s *Server) Accepting(addr string) bool {
	l := s.listenerFor(addr)
	return l != nil && !l.refused.Load()
}

func (s *Server) isLocal(ip net.IP) bool {
	if ip.IsUnspecified() {
		return true
	}
	if s.localFn != nil {
		return s.localFn(ip)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// hasCall reports whether the session has a bearer with QCI 1 or 2 (voice, video: a call or its signalling-free
// guaranteed-bit-rate bearer).
func (s *Server) hasCall(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	if s.qciFn != nil {
		return s.qciFn(sessionID)
	}
	voice := func(q uint8) bool { return q == 1 || q == 2 }
	if s.sessions != nil {
		if sess := s.sessions.Get(sessionID); sess != nil {
			sess.RLock()
			q := uint8(0)
			if sess.S2B != nil {
				q = sess.S2B.QCI
			}
			sess.RUnlock()
			if voice(q) {
				return true
			}
		}
	}
	if s.gtpuMgr != nil {
		if gs, ok := s.gtpuMgr.SessionSnapshot(sessionID); ok {
			for _, b := range gs.Bearers {
				if voice(b.QoS.QCI) {
					return true
				}
			}
		}
	}
	return false
}

// SWuSAs lists the IKE SAs (not being torn down) with their address, call and active-media state. quiet is the
// window of the media check, rtpBps its threshold in bits per second over both ESP directions of the SA.
func (s *Server) SWuSAs(quiet time.Duration, rtpBps uint64) []SWuSA {
	var sas []*ikeSA
	s.mu.RLock()
	for _, sa := range s.sas {
		sas = append(sas, sa)
	}
	s.mu.RUnlock()
	now := time.Now()
	if s.media != nil {
		s.media.fresh(now)
	}
	out := make([]SWuSA, 0, len(sas))
	for _, sa := range sas {
		var e SWuSA
		if sa.mu.TryLock() {
			if sa.state == ikeStateDeleting {
				sa.mu.Unlock()
				continue
			}
			e = SWuSA{SPII: sa.spiI, IMSI: sa.imsi, SessionID: sa.sessionID, ESPSPIs: [2]uint32{sa.localESPSPI, sa.peerESPSPI}}
			e.Address = saAddress(sa)
			sa.mu.Unlock()
			snap := e
			sa.swuSnap.Store(&snap)
		} else if p := sa.swuSnap.Load(); p != nil {
			// Busy: an exchange holds sa.mu while it waits on the AAA (SWm) or the PGW (S2b), up to their timeouts.
			// The status and the bucket counts must not wait for it (the lab, 2026-12-29: a slow AAA held
			// /api/v1/status past the controller's 3 s and the node gave every bucket up): its last known state.
			e = *p
		} else {
			// busy in its first exchange: the SPI and the address are fixed when the SA is made
			e = SWuSA{SPII: sa.spiI, Address: saAddress(sa)}
		}
		e.Call = s.hasCall(e.SessionID)
		if s.media != nil {
			var bps uint64
			for _, spi := range e.ESPSPIs {
				if spi != 0 {
					bps += s.media.rate(spi, quiet, now)
				}
			}
			e.ActiveMedia = bps > rtpBps
		}
		out = append(out, e)
	}
	return out
}

// mediaCallLoop tells the history which tunnels carry voice media (events.Recorder.MediaCall), right after each
// sample of the ESP counters.
func (s *Server) mediaCallLoop(ctx context.Context) {
	tk := time.NewTicker(mediaSampleEvery)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
		s.mediaCalls()
	}
}

func (s *Server) mediaCalls() {
	if s.rec == nil {
		return
	}
	for _, e := range s.SWuSAs(mediaCallWindow, mediaCallBps) {
		if e.SessionID != "" {
			s.rec.MediaCall(e.SPII, e.ActiveMedia && !e.Call)
		}
	}
}

// saAddress is the SWu address of the SA: its listener's, else its local IP. Both are set when the SA is made and
// never change, so they are read without sa.mu.
func saAddress(sa *ikeSA) string {
	switch {
	case sa.lst != nil:
		return sa.lst.addr.String()
	case sa.localIP != nil:
		return sa.localIP.String()
	}
	return ""
}

// SWuAddresses reports every listen address (in configuration order) with its counts.
func (s *Server) SWuAddresses(quiet time.Duration, rtpBps uint64) []SWuAddress {
	sas := s.SWuSAs(quiet, rtpBps)
	byIMSI := map[string]map[string]bool{}
	for _, e := range sas {
		if e.IMSI == "" {
			continue
		}
		if byIMSI[e.IMSI] == nil {
			byIMSI[e.IMSI] = map[string]bool{}
		}
		byIMSI[e.IMSI][e.Address] = true
	}
	out := make([]SWuAddress, 0, len(s.listeners))
	for _, l := range s.listeners {
		a := SWuAddress{Address: l.addr.String(), Local: s.isLocal(l.addr), Accepting: !l.refused.Load(), InitDropped: l.dropped.Load()}
		linked := map[string]bool{}
		for _, e := range sas {
			if e.Address != a.Address {
				continue
			}
			a.IKESAs++
			if e.SessionID != "" {
				a.Sessions++
			}
			if e.InCall() {
				a.Calls++
			}
			if e.ActiveMedia {
				a.ActiveMedia++
			}
			for o := range byIMSI[e.IMSI] {
				if o != a.Address {
					linked[o] = true
				}
			}
		}
		a.Linked = make([]string, 0, len(linked))
		for o := range linked {
			a.Linked = append(a.Linked, o)
		}
		sort.Strings(a.Linked)
		out = append(out, a)
	}
	return out
}

// AddrReleaseOpts is the request of ReleaseAddress.
type AddrReleaseOpts struct {
	Reactivation bool          // the IKE Delete carries REACTIVATION_REQUESTED_CAUSE
	SkipCalls    bool          // leave alone the SAs with a call or active media
	Quiet        time.Duration // window of the active-media check
	RTPBps       uint64        // threshold of the active-media check
	Parallel     int           // at most this many SAs are released at once (default 32)
	Deadline     time.Duration // overall bound (default 2.5 s)
	Reason       string        // history cause of tunnel_down: release (default), move, failover or restart
}

// recordUp reports an established tunnel (the final IKE_AUTH response is out) to the history: the SWu address of
// the IKE SA, the UE's inner address and the APN.
func (s *Server) recordUp(sa *ikeSA, paa net.IP) {
	if s.rec == nil {
		return
	}
	addr := ""
	switch {
	case sa.lst != nil:
		addr = sa.lst.addr.String()
	case sa.localIP != nil:
		addr = sa.localIP.String()
	}
	inner := ""
	if paa != nil {
		inner = paa.String()
	}
	s.rec.TunnelUp(sa.spiI, sa.sessionID, sa.imsi, addr, inner, sa.apn)
}

// recordDown reports the end of the SA's tunnel to the history: the cause an administrative release set, else the
// one the teardown reason stands for. A tunnel that never came up (half-open SA) or was reported already records
// nothing.
func (s *Server) recordDown(sa *ikeSA, reason string) {
	if s.rec == nil {
		return
	}
	cause, _ := sa.downCause.Load().(string)
	if cause == "" {
		switch {
		case reason == "ike_delete_by_ue", reason == "implicit_detach", reason == "stale_replaced_by_new_sa":
			cause = events.CauseUE
		case reason == "dpd_timeout":
			cause = events.CauseDPD
		case reason == "admin_release":
			cause = events.CauseRelease
		case reason == "epdg_shutdown":
			cause = events.CauseRestart
		default: // network release by the PGW, MOBIKE or install failures
			cause = events.CauseEPDG
		}
	}
	s.rec.TunnelDown(sa.spiI, cause)
}

// AddrReleaseResult is the outcome of ReleaseAddress.
type AddrReleaseResult struct {
	Released     int
	SkippedCalls []string // IMSI (SPI when the SA has none) of every SA left alone
	Failed       []string // "<imsi>: <why>"
	DurationMS   int64
}

// ReleaseAddress releases the IKE SAs of one SWu address: per SA the A2 release (the IKE Delete with the cause, then
// S2b Delete Session, SWm STR and the local state, see releaseOne), at most Parallel at once, all within Deadline.
// SAs that are still running at the deadline are reported as failed (they finish in the background). It reports
// false for an address that is not a listen address.
func (s *Server) ReleaseAddress(addr string, o AddrReleaseOpts) (AddrReleaseResult, bool) {
	l := s.listenerFor(addr)
	if l == nil {
		return AddrReleaseResult{}, false
	}
	start := time.Now()
	if o.Parallel <= 0 {
		o.Parallel = 32
	}
	if o.Deadline <= 0 {
		o.Deadline = 2500 * time.Millisecond
	}
	name := l.addr.String()
	cause := o.Reason
	if cause == "" {
		cause = events.CauseRelease
	}
	res := AddrReleaseResult{SkippedCalls: []string{}, Failed: []string{}}
	type job struct {
		sa   *ikeSA
		name string
	}
	var jobs []job
	for _, e := range s.SWuSAs(o.Quiet, o.RTPBps) {
		if e.Address != name {
			continue
		}
		id := e.IMSI
		if id == "" {
			id = fmt.Sprintf("spi:%016x", e.SPII)
		}
		if o.SkipCalls && (e.Call || e.ActiveMedia) {
			res.SkippedCalls = append(res.SkippedCalls, id)
			continue
		}
		if sa := s.lookupSA(e.SPII); sa != nil {
			jobs = append(jobs, job{sa, id})
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), o.Deadline)
	defer cancel()
	rel := s.releaseFn
	if rel == nil {
		rel = s.releaseOne
	}
	type done struct {
		name string
		r    ReleaseResult
		ran  bool
	}
	results := make(chan done, len(jobs))
	sem := make(chan struct{}, o.Parallel)
	for _, j := range jobs {
		go func(j job) {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results <- done{name: j.name}
				return
			}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				results <- done{name: j.name}
				return
			}
			// a request of ours still outstanding is waited for at most until the deadline
			wait := time.Until(start.Add(o.Deadline))
			j.sa.downCause.Store(cause)
			results <- done{j.name, rel(j.sa, o.Reactivation, wait), true}
		}(j)
	}
	pending := len(jobs)
	for pending > 0 {
		select {
		case d := <-results:
			pending--
			switch {
			case !d.ran:
				res.Failed = append(res.Failed, d.name+": not started before the deadline")
			default:
				res.Released++ // released, or already being torn down (going away anyway)
			}
		case <-ctx.Done():
			res.Failed = append(res.Failed, fmt.Sprintf("%d tunnel(s): deadline exceeded, still releasing", pending))
			pending = 0
		}
	}
	res.DurationMS = time.Since(start).Milliseconds()
	s.log.Info("SWu address released", "address", name, "released", res.Released, "skipped_calls", len(res.SkippedCalls),
		"failed", len(res.Failed), "reactivation", o.Reactivation, "skip_calls", o.SkipCalls, "duration_ms", res.DurationMS)
	return res, true
}
