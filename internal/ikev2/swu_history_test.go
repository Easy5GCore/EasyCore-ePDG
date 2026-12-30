package ikev2

// The tunnel history (events): each teardown path reports the cause an operator would expect, an address release
// carries its reason, and the calls open at the end of a tunnel are closed with it.

import (
	"testing"
	"time"

	"vectorcore-epdg/internal/events"
)

func (e *addrEnv) withHistory() *events.Recorder {
	rec := events.New(1000, "a")
	e.srv.SetEvents(rec)
	return rec
}

func lastTwo(t *testing.T, rec *events.Recorder, after uint64) []events.Event {
	t.Helper()
	return rec.Since(after, 100).Events
}

func TestHistoryTunnelUpFields(t *testing.T) {
	e := newAddrEnv(t)
	rec := e.withHistory()
	u := e.addSA(t, addrB, "001010000000001", 0x7001)
	u.sa.apn = "ims"
	e.srv.recordUp(u.sa, []byte{10, 45, 0, 7})
	ev := lastTwo(t, rec, 0)
	if len(ev) != 1 || ev[0].Type != events.TunnelUp || ev[0].Address != addrB || ev[0].InnerIP != "10.45.0.7" || ev[0].APN != "ims" || ev[0].IMSI != "001010000000001" || ev[0].Node != "a" {
		t.Fatalf("%+v", ev)
	}
}

func TestHistoryCausesFromRealTeardownPaths(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	rec := e.withHistory()
	srv.qciFn = func(string) bool { return false }
	mk := func(imsi string, spi uint32) *addrUE {
		u := e.addSA(t, addrA, imsi, spi)
		srv.recordUp(u.sa, []byte{10, 45, 0, byte(spi)})
		return u
	}

	// UE deletes (the INFORMATIONAL handler), DPD timeout, PGW release, admin release by IMSI, shutdown
	cases := []struct {
		name string
		run  func(u *addrUE)
		want string
	}{
		{"ue", func(u *addrUE) {
			u.sa.mu.Lock()
			u.sa.state = ikeStateDeleting
			srv.fullTeardown(u.sa, "ike_delete_by_ue")
			u.sa.mu.Unlock()
		}, events.CauseUE},
		{"dpd", func(u *addrUE) {
			u.sa.mu.Lock()
			u.sa.state = ikeStateDeleting
			srv.fullTeardown(u.sa, "dpd_timeout")
			u.sa.mu.Unlock()
		}, events.CauseDPD},
		{"epdg", func(u *addrUE) { srv.ReleaseSessionByNetwork(u.sa.sessionID, "pgw_delete_session") }, events.CauseEPDG},
		{"release", func(u *addrUE) { srv.ReleaseByIMSI(u.sa.imsi, true, time.Second) }, events.CauseRelease},
		{"restart", func(u *addrUE) {
			u.sa.mu.Lock()
			u.sa.state = ikeStateDeleting
			srv.fullTeardown(u.sa, "epdg_shutdown")
			u.sa.mu.Unlock()
		}, events.CauseRestart},
	}
	for i, c := range cases {
		u := mk("00101000000000"+string(rune('1'+i)), uint32(0x7100+i))
		before := rec.Since(0, 1000).Next
		c.run(u)
		ev := lastTwo(t, rec, before)
		if len(ev) != 1 || ev[0].Type != events.TunnelDown || ev[0].Cause != c.want || ev[0].DurationS == nil || ev[0].Address != addrA {
			t.Errorf("%s: %+v", c.name, ev)
		}
	}
}

func TestHistoryAddressReleaseReasonAndOpenCalls(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	rec := e.withHistory()
	srv.qciFn = func(string) bool { return false }
	a := e.addSA(t, addrA, "001010000000001", 0x7201)
	b := e.addSA(t, addrA, "001010000000002", 0x7202)
	o := e.addSA(t, addrB, "001010000000003", 0x7203)
	for _, u := range []*addrUE{a, b, o} {
		srv.recordUp(u.sa, []byte{10, 45, 0, 1})
	}
	rec.CallStart(a.sa.sessionID, 6, 1) // a call is open on a's tunnel when it is released
	before := rec.Since(0, 1000).Next

	res, _ := srv.ReleaseAddress(addrA, AddrReleaseOpts{Reactivation: true, Reason: events.CauseMove})
	if res.Released != 2 {
		t.Fatalf("%+v", res)
	}
	var downs, ends int
	for _, ev := range lastTwo(t, rec, before) {
		switch ev.Type {
		case events.TunnelDown:
			downs++
			if ev.Cause != events.CauseMove || ev.Address != addrA {
				t.Errorf("tunnel_down %+v", ev)
			}
		case events.CallEnd:
			ends++
			if ev.Cause != events.CallTunnelDown || ev.EBI != 6 || ev.QCI != 1 || ev.IMSI != "001010000000001" {
				t.Errorf("call_end %+v", ev)
			}
		}
	}
	if downs != 2 || ends != 1 {
		t.Fatalf("%d tunnel_down, %d call_end", downs, ends)
	}
	// default reason is release; the other address's tunnel stays open
	before = rec.Since(0, 1000).Next
	srv.ReleaseAddress(addrB, AddrReleaseOpts{})
	if ev := lastTwo(t, rec, before); len(ev) != 1 || ev[0].Cause != events.CauseRelease || ev[0].IMSI != "001010000000003" {
		t.Fatalf("%+v", ev)
	}
}

// A Wi-Fi call on the default bearer (no QCI 1 or 2 bearer: the IMS asked for no QoS on Wi-Fi) is a media call in
// the history; a quiet tunnel records nothing.
func TestHistoryMediaCall(t *testing.T) {
	e := newAddrEnv(t)
	srv := e.srv
	rec := e.withHistory()
	srv.qciFn = func(string) bool { return false }
	call := e.addSA(t, addrA, "001010000000001", 0x2001)
	quiet := e.addSA(t, addrA, "001010000000002", 0x2002)
	srv.recordUp(call.sa, []byte{10, 45, 0, 1})
	srv.recordUp(quiet.sa, []byte{10, 45, 0, 2})
	counters := map[uint32]uint64{0x2001: 1000, 0x2101: 1000, 0x2002: 100, 0x2102: 100}
	srv.media = newMediaTracker(func() (map[uint32]uint64, error) {
		c := map[uint32]uint64{}
		for k, v := range counters {
			c[k] = v
		}
		return c, nil
	})
	base := time.Now().Add(-10 * time.Second)
	srv.media.sample(base)
	counters[0x2001], counters[0x2101] = 41000, 41000 // 32 kbit/s each way over 10 s
	counters[0x2002], counters[0x2102] = 120, 120
	srv.media.sample(base.Add(10 * time.Second))
	srv.mediaCalls()
	ev := lastTwo(t, rec, 2)
	if len(ev) != 1 || ev[0].Type != events.CallStart || !ev[0].Media || ev[0].EBI != events.MediaEBI || ev[0].IMSI != "001010000000001" || ev[0].Address != addrA {
		t.Fatalf("media call start: %+v", ev)
	}
	// still talking: nothing new
	srv.mediaCalls()
	if ev := lastTwo(t, rec, 3); len(ev) != 0 {
		t.Fatalf("a second start: %+v", ev)
	}
	// the tunnel ends with the call open: the call ends with it
	srv.recordDown(call.sa, "ike_delete_by_ue")
	ev = lastTwo(t, rec, 3)
	if len(ev) != 2 || ev[0].Type != events.CallEnd || !ev[0].Media || ev[0].Cause != events.CallTunnelDown || ev[1].Type != events.TunnelDown {
		t.Fatalf("end with the tunnel: %+v", ev)
	}
}
