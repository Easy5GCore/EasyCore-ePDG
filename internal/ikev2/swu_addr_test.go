package ikev2

// Per-SWu-address operations (EasyCore active-active, Phase B): accept on/off, the address listing with calls,
// active media and linked addresses, and the release of one address. The server listens on two loopback addresses
// (127.0.0.0/8 is local on Linux, no namespace needed); the UEs are plain UDP sockets that read what the ePDG sends.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/free5gc/ike/message"

	"vectorcore-epdg/internal/diameter"
	"vectorcore-epdg/internal/session"
	"vectorcore-epdg/internal/swm/swmtest"
)

const (
	addrA = "127.0.0.2"
	addrB = "127.0.0.3"
)

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

type addrEnv struct {
	srv *Server
}

func newAddrEnv(t *testing.T) *addrEnv {
	t.Helper()
	srv := NewServer(&Config{ListenAddrs: []string{addrA, addrB}, IKEPort: freeUDPPort(t), NATTPort: freeUDPPort(t)},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.sessions = session.NewManager()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := srv.ListenAndServe(ctx); err != nil {
		t.Fatalf("ListenAndServe: %v", err)
	}
	t.Cleanup(srv.Close)
	return &addrEnv{srv: srv}
}

type addrUE struct {
	conn *net.UDPConn
	sa   *ikeSA
}

var nextSPI atomic.Uint64

// addSA stores an established IKE SA on the listener of addr (the way IKE_SA_INIT leaves it) for a UE socket.
func (e *addrEnv) addSA(t *testing.T, addr, imsi string, espIn uint32) *addrUE {
	t.Helper()
	ue, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 9)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ue.Close() })
	l := e.srv.listenerFor(addr)
	key := randomKey(t, encrAesCbc256.KeyLen())
	ik := randomKey(t, integSha256_128.KeyLen())
	spi := nextSPI.Add(1)
	sa := &ikeSA{
		saKey:      &ikeSAKey{encr: encrAesCbc256, integ: integSha256_128, SK_er: key, SK_ei: key, SK_ar: ik, SK_ai: ik},
		spiI:       spi,
		spiR:       spi + 1<<32,
		state:      ikeStateEstablished,
		espProp:    &childProposal{},
		localIP:    net.ParseIP(addr),
		lst:        l,
		remoteAddr: ue.LocalAddr().(*net.UDPAddr),
		lastSeen:   time.Now(),
		imsi:       imsi,
		sessionID:  fmt.Sprintf("s-%d", spi),
		// SPIs: the inbound one is the test's handle on the SA's ESP counters
		localESPSPI: espIn,
		peerESPSPI:  espIn + 0x100,
	}
	addSess(e.srv.sessions, sa.sessionID, imsi, "", spi, session.StateActive)
	e.srv.storeSA(sa)
	return &addrUE{conn: ue, sa: sa}
}

func noMessage(t *testing.T, c *net.UDPConn, wait time.Duration) {
	t.Helper()
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(wait))
	if n, from, err := c.ReadFromUDP(buf); err == nil {
		t.Fatalf("unexpected %d bytes from %v at %v", n, from, c.LocalAddr())
	}
}

func TestAcceptDropsIKESAInitOnOneAddress(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	ue := udpOn(t, "127.0.0.9")
	to := func(addr string) *net.UDPAddr {
		return &net.UDPAddr{IP: net.ParseIP(addr), Port: srv.cfg.IKEPort}
	}
	init := func(spi uint64, addr string) {
		t.Helper()
		if _, err := ue.WriteToUDP(ikeSAInitRequest(t, spi, ue.LocalAddr().(*net.UDPAddr), to(addr)), to(addr)); err != nil {
			t.Fatal(err)
		}
	}

	init(0xa001, addrA)
	if _, from := readFrom(t, ue); from.IP.String() != addrA {
		t.Fatalf("answer from %v", from)
	}
	if srv.lookupSA(0xa001) == nil {
		t.Fatal("no IKE SA from the first IKE_SA_INIT")
	}

	if !srv.SetAccepting(addrA, false) || srv.Accepting(addrA) || !srv.Accepting(addrB) {
		t.Fatal("accept state after SetAccepting(A, false)")
	}
	init(0xa002, addrA)
	noMessage(t, ue, 400*time.Millisecond)
	if srv.lookupSA(0xa002) != nil {
		t.Fatal("a dropped IKE_SA_INIT created state")
	}
	init(0xa003, addrB) // the other address is unaffected
	if _, from := readFrom(t, ue); from.IP.String() != addrB {
		t.Fatalf("answer from %v, want %s", from, addrB)
	}
	if srv.lookupSA(0xa001) == nil {
		t.Fatal("the existing IKE SA was touched")
	}
	infos := srv.SWuAddresses(30*time.Second, 8000)
	if len(infos) != 2 || infos[0].Accepting || infos[0].InitDropped != 1 || !infos[1].Accepting || infos[1].InitDropped != 0 {
		t.Fatalf("addresses: %+v", infos)
	}

	if srv.SetAccepting("192.0.2.99", true) {
		t.Fatal("an address that is not a listen address was accepted")
	}
	srv.SetAccepting(addrA, true)
	init(0xa004, addrA)
	if _, from := readFrom(t, ue); from.IP.String() != addrA {
		t.Fatalf("answer from %v after accept=true", from)
	}
}

func TestSWuAddressesCountsAndLinked(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	srv.localFn = func(ip net.IP) bool { return ip.String() == addrA }
	srv.qciFn = func(id string) bool { return id == "" }
	imsi1, imsi2, imsi3 := "001010000000001", "001010000000002", "001010000000003"
	a1 := e.addSA(t, addrA, imsi1, 0x1001)
	e.addSA(t, addrA, imsi2, 0x1002)
	e.addSA(t, addrB, imsi1, 0x1003) // imsi1 also has a tunnel on B
	e.addSA(t, addrB, imsi3, 0x1004)
	srv.qciFn = func(id string) bool { return id == a1.sa.sessionID }

	got := srv.SWuAddresses(30*time.Second, 8000)
	a, b := got[0], got[1]
	if a.Address != addrA || !a.Local || !a.Accepting || a.IKESAs != 2 || a.Sessions != 2 || a.Calls != 1 || a.ActiveMedia != 0 ||
		strings.Join(a.Linked, ",") != addrB {
		t.Fatalf("A: %+v", a)
	}
	if b.Address != addrB || b.Local || b.IKESAs != 2 || b.Calls != 0 || strings.Join(b.Linked, ",") != addrA {
		t.Fatalf("B: %+v", b)
	}
}

// The call check without an injected function: the default bearer's QCI of the session (the dedicated bearers are
// read from the GTP-U manager, which this test has none of).
func TestHasCallDefaultBearerQCI(t *testing.T) {
	e := newAddrEnv(t)
	for qci, want := range map[uint8]bool{1: true, 2: true, 5: false, 9: false} {
		id := fmt.Sprintf("q%d", qci)
		addSess(e.srv.sessions, id, "001010000000009", "10.45.0.9", 1, session.StateActive)
		sess := e.srv.sessions.Get(id)
		sess.Lock()
		sess.S2B.QCI = qci
		sess.Unlock()
		if got := e.srv.hasCall(id); got != want {
			t.Errorf("QCI %d: hasCall = %v, want %v", qci, got, want)
		}
	}
	if e.srv.hasCall("") || e.srv.hasCall("nope") {
		t.Error("hasCall true for no session")
	}
}

func TestIsLocalDefault(t *testing.T) {
	e := newAddrEnv(t)
	if !e.srv.isLocal(net.ParseIP("127.0.0.1")) || e.srv.isLocal(net.ParseIP("192.0.2.77")) {
		t.Fatal("isLocal")
	}
}

// Active media from the XFRM byte counters over the quiet window.
func TestActiveMediaFromCounters(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	srv.qciFn = func(string) bool { return false }
	busy := e.addSA(t, addrA, "001010000000001", 0x2001)
	e.addSA(t, addrA, "001010000000002", 0x2002) // quiet: a few bytes
	var mu sync.Mutex
	counters := map[uint32]uint64{}
	set := func(m map[uint32]uint64) { mu.Lock(); counters = m; mu.Unlock() }
	srv.media = newMediaTracker(func() (map[uint32]uint64, error) {
		mu.Lock()
		defer mu.Unlock()
		c := map[uint32]uint64{}
		for k, v := range counters {
			c[k] = v
		}
		return c, nil
	})
	base := time.Now().Add(-30 * time.Second)
	set(map[uint32]uint64{0x2001: 1000, 0x2101: 1000, 0x2002: 100, 0x2102: 100})
	srv.media.sample(base)
	// 29.5 s later: SA 1 moved 40 kB each way (about 21 kbit/s), SA 2 moved 50 bytes
	set(map[uint32]uint64{0x2001: 41000, 0x2101: 41000, 0x2002: 125, 0x2102: 125})
	srv.media.sample(base.Add(29500 * time.Millisecond))

	got := srv.SWuAddresses(30*time.Second, 8000)
	if got[0].ActiveMedia != 1 {
		t.Fatalf("active_media = %d, want 1: %+v", got[0].ActiveMedia, got[0])
	}
	for _, s := range srv.SWuSAs(30*time.Second, 8000) {
		if want := s.SPII == busy.sa.spiI; s.ActiveMedia != want {
			t.Errorf("SA %x active_media = %v, want %v", s.SPII, s.ActiveMedia, want)
		}
	}
	// a Wi-Fi call without a dedicated bearer is a call: the count the bucket page shows
	if got[0].Calls != 1 {
		t.Fatalf("calls = %d, want 1 (media on the default bearer): %+v", got[0].Calls, got[0])
	}
	// a threshold above the busy SA's rate: nothing is active
	if got := srv.SWuAddresses(30*time.Second, 1_000_000); got[0].ActiveMedia != 0 || got[0].Calls != 0 {
		t.Fatalf("rtp_bps 1M: %+v", got[0])
	}
}

func TestMediaRateSingleSampleAndGone(t *testing.T) {
	var mu sync.Mutex
	c := map[uint32]uint64{7: 100000}
	m := newMediaTracker(func() (map[uint32]uint64, error) {
		mu.Lock()
		defer mu.Unlock()
		out := map[uint32]uint64{}
		for k, v := range c {
			out[k] = v
		}
		return out, nil
	})
	now := time.Now()
	m.sample(now)
	// one sample: the counter is taken as the traffic of the window, 100 kB in 30 s = about 27 kbit/s
	if r := m.rate(7, 30*time.Second, now); r < 26000 || r > 28000 {
		t.Fatalf("rate = %d", r)
	}
	mu.Lock()
	delete(c, 7)
	mu.Unlock()
	m.sample(now.Add(time.Second))
	if r := m.rate(7, 30*time.Second, now.Add(time.Second)); r != 0 {
		t.Fatalf("rate of a removed SPI = %d", r)
	}
}

func TestReleaseAddressOnlyThatAddress(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	aaa, strs := swmtest.Start(t)
	srv.SetSWM(aaa)
	srv.qciFn = func(string) bool { return false }
	imsi1, imsi2, imsi3 := "001010000000001", "001010000000002", "001010000000003"
	a1 := e.addSA(t, addrA, imsi1, 0x3001)
	a2 := e.addSA(t, addrA, imsi2, 0x3002)
	b1 := e.addSA(t, addrB, imsi3, 0x3003)
	for i, u := range []*addrUE{a1, a2, b1} {
		u.sa.swmSessionID = fmt.Sprintf("epdg.example.net;%d;1", i)
	}

	res, ok := srv.ReleaseAddress(addrA, AddrReleaseOpts{Reactivation: true, SkipCalls: true, Quiet: 30 * time.Second, RTPBps: 8000})
	if !ok || res.Released != 2 || len(res.SkippedCalls) != 0 || len(res.Failed) != 0 {
		t.Fatalf("result %+v ok=%v", res, ok)
	}
	// the IKE Delete with REACTIVATION_REQUESTED_CAUSE (TS 24.302 8.1.2.3: type 40961, SPI size 0, no data)
	for _, u := range []*addrUE{a1, a2} {
		req := readRequest(t, u.conn)
		innerType, plain, err := decryptSK(u.sa.saKey, req)
		if err != nil {
			t.Fatal(err)
		}
		var inner message.IKEPayloadContainer
		if err := inner.Decode(innerType, plain); err != nil || len(inner) != 2 {
			t.Fatalf("decode: %v, %d payloads", err, len(inner))
		}
		if d, ok := inner[0].(*message.Delete); !ok || d.ProtocolID != message.TypeIKE || d.NumberOfSPI != 0 {
			t.Fatalf("payload 0 = %#v", inner[0])
		}
		if n, ok := inner[1].(*message.Notification); !ok || n.NotifyMessageType != 40961 || len(n.NotificationData) != 0 || len(n.SPI) != 0 {
			t.Fatalf("payload 1 = %#v", inner[1])
		}
		if req[0] != byte(u.sa.spiI>>56) {
			t.Fatalf("Delete not addressed to the SA of this UE")
		}
		if srv.lookupSA(u.sa.spiI) != nil {
			t.Fatal("IKE SA still stored")
		}
		if sess := srv.sessions.Get(u.sa.sessionID); sess != nil {
			t.Fatal("session still stored")
		}
	}
	// SWm STR for the two tunnels of A only
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case m := <-strs:
			seen[diameter.AVPString(m.AVPs, diameter.AVPSessionID, 0)] = true
		case <-time.After(5 * time.Second):
			t.Fatal("STR missing")
		}
	}
	if !seen[a1.sa.swmSessionID] || !seen[a2.sa.swmSessionID] {
		t.Fatalf("STRs for %v", seen)
	}
	select {
	case m := <-strs:
		t.Fatalf("a third STR: %v", diameter.AVPString(m.AVPs, diameter.AVPSessionID, 0))
	case <-time.After(200 * time.Millisecond):
	}
	// B is untouched
	noMessage(t, b1.conn, 200*time.Millisecond)
	if srv.lookupSA(b1.sa.spiI) == nil || srv.sessions.Get(b1.sa.sessionID) == nil {
		t.Fatal("the SA on the other address was released")
	}
	// cause none: a plain Delete
	c1 := e.addSA(t, addrB, imsi3, 0x3004)
	if res, _ := srv.ReleaseAddress(addrB, AddrReleaseOpts{Reactivation: false, SkipCalls: false}); res.Released != 2 {
		t.Fatalf("B: %+v", res)
	}
	_, plain, err := decryptSK(c1.sa.saKey, readRequest(t, c1.conn))
	if err != nil || len(plain) != 8 {
		t.Fatalf("plain Delete: %v % x", err, plain)
	}
	if _, ok := srv.ReleaseAddress("192.0.2.99", AddrReleaseOpts{}); ok {
		t.Fatal("release of an address that is not a listen address")
	}
}

func TestReleaseAddressSkipCalls(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	imsiCall, imsiMedia, imsiIdle := "001010000000001", "001010000000002", "001010000000003"
	call := e.addSA(t, addrA, imsiCall, 0x4001)
	media := e.addSA(t, addrA, imsiMedia, 0x4002)
	idle := e.addSA(t, addrA, imsiIdle, 0x4003)
	srv.qciFn = func(id string) bool { return id == call.sa.sessionID }
	base := time.Now().Add(-30 * time.Second)
	srv.media = newMediaTracker(func() (map[uint32]uint64, error) { return nil, nil })
	var cur map[uint32]uint64
	srv.media.counters = func() (map[uint32]uint64, error) { return cur, nil }
	cur = map[uint32]uint64{0x4002: 0, 0x4003: 0}
	srv.media.sample(base)
	cur = map[uint32]uint64{0x4002: 500000, 0x4003: 10}
	srv.media.sample(base.Add(29 * time.Second))

	res, _ := srv.ReleaseAddress(addrA, AddrReleaseOpts{Reactivation: true, SkipCalls: true, Quiet: 30 * time.Second, RTPBps: 8000})
	if res.Released != 1 || strings.Join(res.SkippedCalls, ",") != imsiCall+","+imsiMedia && strings.Join(res.SkippedCalls, ",") != imsiMedia+","+imsiCall {
		t.Fatalf("result %+v", res)
	}
	if srv.lookupSA(idle.sa.spiI) != nil {
		t.Fatal("the idle SA was not released")
	}
	if srv.lookupSA(call.sa.spiI) == nil || srv.lookupSA(media.sa.spiI) == nil {
		t.Fatal("a call or active-media SA was released")
	}
	noMessage(t, call.conn, 150*time.Millisecond)
	noMessage(t, media.conn, 50*time.Millisecond)

	// skip_calls false: everything goes
	res, _ = srv.ReleaseAddress(addrA, AddrReleaseOpts{Reactivation: true, SkipCalls: false, Quiet: 30 * time.Second, RTPBps: 8000})
	if res.Released != 2 || len(res.SkippedCalls) != 0 {
		t.Fatalf("forced: %+v", res)
	}
}

func TestReleaseAddressParallelBound(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	srv.qciFn = func(string) bool { return false }
	for i := 0; i < 12; i++ {
		e.addSA(t, addrA, fmt.Sprintf("00101000000%04d", i), uint32(0x5000+i))
	}
	var cur, peak atomic.Int32
	srv.releaseFn = func(sa *ikeSA, react bool, wait time.Duration) ReleaseResult {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		cur.Add(-1)
		return ReleaseResult{Released: true}
	}
	res, _ := srv.ReleaseAddress(addrA, AddrReleaseOpts{Reactivation: true, Parallel: 3, Deadline: 5 * time.Second})
	if res.Released != 12 || len(res.Failed) != 0 {
		t.Fatalf("result %+v", res)
	}
	if p := peak.Load(); p != 3 {
		t.Fatalf("peak concurrency = %d, want 3", p)
	}
	if res.DurationMS < 150 { // 12 / 3 rounds of 40 ms
		t.Fatalf("duration %d ms: the bound was not applied", res.DurationMS)
	}
}

func TestReleaseAddressDeadline(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	srv.qciFn = func(string) bool { return false }
	for i := 0; i < 6; i++ {
		e.addSA(t, addrA, fmt.Sprintf("00101000000%04d", i), uint32(0x6000+i))
	}
	var started atomic.Int32
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	srv.releaseFn = func(sa *ikeSA, react bool, wait time.Duration) ReleaseResult {
		started.Add(1)
		select {
		case <-stop:
		case <-time.After(10 * time.Second):
		}
		return ReleaseResult{Released: true}
	}
	t0 := time.Now()
	res, _ := srv.ReleaseAddress(addrA, AddrReleaseOpts{Parallel: 2, Deadline: 250 * time.Millisecond})
	if el := time.Since(t0); el > 2*time.Second {
		t.Fatalf("returned after %v, deadline 250 ms", el)
	}
	if res.Released != 0 || len(res.Failed) == 0 {
		t.Fatalf("result %+v", res)
	}
	if n := started.Load(); n != 2 {
		t.Fatalf("%d releases started with parallel 2", n)
	}
}

// An exchange that waits on the AAA or the PGW holds sa.mu for up to their timeouts: the listing (the status, the
// bucket counts, a release) does not wait for it and reports the SA's last known state.
func TestSWuSAsDoesNotWaitForABusySA(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	srv.qciFn = func(string) bool { return false }
	known := e.addSA(t, addrA, "001010000000001", 0x3001)
	if got := srv.SWuSAs(30*time.Second, 8000); len(got) != 1 || got[0].IMSI != "001010000000001" {
		t.Fatalf("before: %+v", got)
	}
	fresh := e.addSA(t, addrB, "001010000000002", 0x3002) // never listed while free: no snapshot
	known.sa.mu.Lock()
	fresh.sa.mu.Lock()
	defer known.sa.mu.Unlock()
	defer fresh.sa.mu.Unlock()

	done := make(chan []SWuAddress, 1)
	go func() { done <- srv.SWuAddresses(30*time.Second, 8000) }()
	select {
	case got := <-done:
		if got[0].Address != addrA || got[0].IKESAs != 1 || got[0].Sessions != 1 {
			t.Fatalf("A (last known state): %+v", got[0])
		}
		if got[1].Address != addrB || got[1].IKESAs != 1 {
			t.Fatalf("B (busy in its first exchange): %+v", got[1])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SWuAddresses waited for a busy SA")
	}
}
