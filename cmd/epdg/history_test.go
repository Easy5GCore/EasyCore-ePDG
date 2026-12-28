package main

import (
	"context"
	"log/slog"
	"net"
	"testing"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/events"
	"vectorcore-epdg/internal/gtpu"
	"vectorcore-epdg/internal/s2b"
	"vectorcore-epdg/internal/session"
)

// A dedicated bearer with QCI 1 or 2 created and deleted by the PGW is a call in the history; other QCIs are not.
func TestHistoryCallsFromPGWBearers(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	cfg := *config.Default()
	cfg.GTP.LocalGTPU = "192.0.2.5"
	gm := gtpu.NewManager(cfg, log)
	manager := session.NewManager()
	sess := manager.GetOrCreate("sess-1")
	sess.Lock()
	sess.IMSI, sess.APN, sess.State = "001010000000001", "ims", session.StateActive
	sess.S2B = &session.S2BContext{PAA: "10.45.0.2", PGWUserIP: net.ParseIP("192.0.2.9"), PGWUserTEID: 11, LocalUserTEID: 12,
		LocalControlTEID: 7, PGWControlTEID: 8, EBI: 5, QCI: 5}
	sess.Unlock()
	if err := gm.AddSession(context.Background(), sess); err != nil {
		t.Skipf("GTP-U session cannot be installed here: %v", err)
	}
	rec := events.New(100, "a")
	history.Store(rec)
	t.Cleanup(func() { history.Store(nil) })
	rec.TunnelUp(1, "sess-1", "001010000000001", "192.0.2.30", "10.45.0.2", "ims")

	create := func(ebi, qci uint8, teid uint32) {
		t.Helper()
		res := handlePGWCreateBearer(context.Background(), manager, gm, log, s2b.CreateBearerEvent{
			LocalControlTEID: 7, Bearers: []s2b.CreateBearerContext{{EBI: ebi, HasEBI: true, QCI: qci, PGWUserTEID: teid, PGWUserIP: net.ParseIP("192.0.2.9")}},
		}, "192.0.2.5")
		if !res.Accepted {
			t.Fatalf("create bearer %d rejected: %+v", ebi, res)
		}
	}
	create(6, 1, 21) // voice
	create(7, 9, 22) // data: not a call
	create(8, 2, 23) // video
	handlePGWDeleteBearer(context.Background(), manager, gm, nil, nil, log, s2b.DeleteBearerEvent{LocalControlTEID: 7, EBIs: []uint8{6, 7}}, nil)

	ev := rec.Since(0, 100).Events
	var got []string
	for _, e := range ev {
		got = append(got, e.Type)
	}
	want := []string{events.TunnelUp, events.CallStart, events.CallStart, events.CallEnd}
	if len(got) != len(want) {
		t.Fatalf("events %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("events %v, want %v", got, want)
		}
	}
	if e := ev[1]; e.EBI != 6 || e.QCI != 1 || e.IMSI != "001010000000001" || e.Address != "192.0.2.30" {
		t.Fatalf("call_start %+v", e)
	}
	if e := ev[2]; e.EBI != 8 || e.QCI != 2 {
		t.Fatalf("call_start %+v", e)
	}
	if e := ev[3]; e.EBI != 6 || e.QCI != 1 || e.Cause != events.CallPGW || e.DurationS == nil {
		t.Fatalf("call_end %+v", e)
	}
	// the tunnel going down closes the video call still open
	rec.TunnelDown(1, events.CauseEPDG)
	ev = rec.Since(ev[3].Seq, 100).Events
	if len(ev) != 2 || ev[0].Type != events.CallEnd || ev[0].EBI != 8 || ev[0].Cause != events.CallTunnelDown || ev[1].Type != events.TunnelDown {
		t.Fatalf("%+v", ev)
	}
}
