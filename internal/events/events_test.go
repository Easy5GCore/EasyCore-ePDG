package events

import (
	"testing"
	"time"
)

func fixed(r *Recorder, t0 time.Time) *time.Time {
	cur := t0
	r.now = func() time.Time { return cur }
	return &cur
}

func types(p Page) []string {
	var out []string
	for _, e := range p.Events {
		out = append(out, e.Type)
	}
	return out
}

func TestOrderSeqAndBootID(t *testing.T) {
	r1, r2 := New(100, "a"), New(100, "a")
	if r1.bootID == "" || r1.bootID == r2.bootID {
		t.Fatalf("boot ids %q %q", r1.bootID, r2.bootID)
	}
	r1.TunnelUp(1, "s1", "001010000000001", "192.0.2.30", "10.45.0.2", "ims")
	r1.TunnelUp(2, "s2", "001010000000002", "192.0.2.40", "10.45.0.3", "ims")
	r1.TunnelDown(1, CauseUE)
	p := r1.Since(0, 100)
	if p.BootID != r1.bootID || len(p.Events) != 3 || p.Next != 3 {
		t.Fatalf("page %+v", p)
	}
	for i, e := range p.Events {
		if e.Seq != uint64(i+1) || e.Node != "a" || e.At.IsZero() {
			t.Fatalf("event %d: %+v", i, e)
		}
	}
	up := p.Events[0]
	if up.Type != TunnelUp || up.IMSI != "001010000000001" || up.Address != "192.0.2.30" || up.InnerIP != "10.45.0.2" || up.APN != "ims" {
		t.Fatalf("tunnel_up: %+v", up)
	}
	if d := p.Events[2]; d.Type != TunnelDown || d.Cause != CauseUE || d.DurationS == nil || d.Address != "192.0.2.30" {
		t.Fatalf("tunnel_down: %+v", d)
	}
}

func TestPaging(t *testing.T) {
	r := New(100, "")
	for i := uint64(1); i <= 10; i++ {
		r.TunnelUp(i, "", "i", "192.0.2.1", "", "")
	}
	p := r.Since(0, 4)
	if len(p.Events) != 4 || p.Events[0].Seq != 1 || p.Next != 4 {
		t.Fatalf("first page %+v", p)
	}
	p = r.Since(p.Next, 4)
	if len(p.Events) != 4 || p.Events[0].Seq != 5 || p.Next != 8 {
		t.Fatalf("second page %+v", p)
	}
	p = r.Since(p.Next, 4)
	if len(p.Events) != 2 || p.Next != 10 {
		t.Fatalf("third page %+v", p)
	}
	p = r.Since(10, 4)
	if len(p.Events) != 0 || p.Next != 10 || p.Events == nil {
		t.Fatalf("empty page %+v", p)
	}
	if p := r.Since(99, 4); len(p.Events) != 0 || p.Next != 10 {
		t.Fatalf("after beyond the end: %+v", p)
	}
	if e := New(5, "").Since(0, 5); len(e.Events) != 0 || e.Next != 0 {
		t.Fatalf("empty ring: %+v", e)
	}
}

func TestRingOverflow(t *testing.T) {
	r := New(100, "")
	for i := uint64(1); i <= 130; i++ {
		r.TunnelUp(i, "", "i", "192.0.2.1", "", "")
	}
	p := r.Since(0, 1000)
	if len(p.Events) != 100 || p.Events[0].Seq != 31 || p.Lost != 30 || p.Next != 130 {
		t.Fatalf("overflowed ring: n=%d first=%d lost=%d next=%d", len(p.Events), p.Events[0].Seq, p.Lost, p.Next)
	}
	// a reader that kept up loses nothing
	if p := r.Since(120, 1000); p.Lost != 0 || len(p.Events) != 10 {
		t.Fatalf("%+v", p)
	}
	if p := r.Since(30, 1000); p.Lost != 0 || p.Events[0].Seq != 31 {
		t.Fatalf("after=30 is exactly the gap: %+v", p)
	}
}

func TestCallsAndTunnelDownClosesOpenCalls(t *testing.T) {
	r := New(100, "b")
	cur := fixed(r, time.Unix(1000, 0))
	r.TunnelUp(7, "sess", "001010000000001", "192.0.2.30", "10.45.0.2", "ims")
	*cur = cur.Add(5 * time.Second)
	r.CallStart("sess", 6, 1)
	r.CallStart("sess", 7, 2)
	r.CallStart("sess", 8, 5) // not a call
	r.CallStart("sess", 6, 1) // already open
	r.CallStart("other", 9, 1)
	*cur = cur.Add(20 * time.Second)
	r.CallEnd("sess", 6, CallPGW)
	r.CallEnd("sess", 6, CallPGW) // already closed
	*cur = cur.Add(10 * time.Second)
	r.TunnelDown(7, CauseEPDG)
	r.TunnelDown(7, CauseEPDG) // reported twice by two teardown paths
	p := r.Since(0, 100)
	want := []string{TunnelUp, CallStart, CallStart, CallEnd, CallEnd, TunnelDown}
	if got := types(p); len(got) != len(want) {
		t.Fatalf("types %v, want %v", got, want)
	}
	for i, ty := range want {
		if p.Events[i].Type != ty {
			t.Fatalf("event %d is %s, want %s", i, p.Events[i].Type, ty)
		}
	}
	cs := p.Events[1]
	if cs.EBI != 6 || cs.QCI != 1 || cs.IMSI != "001010000000001" || cs.Address != "192.0.2.30" || cs.Node != "b" {
		t.Fatalf("call_start %+v", cs)
	}
	ce := p.Events[3]
	if ce.EBI != 6 || ce.Cause != CallPGW || *ce.DurationS != 20 {
		t.Fatalf("call_end %+v", ce)
	}
	closed := p.Events[4] // the call still open when the tunnel went down
	if closed.EBI != 7 || closed.QCI != 2 || closed.Cause != CallTunnelDown || *closed.DurationS != 30 {
		t.Fatalf("closing call_end %+v", closed)
	}
	if d := p.Events[5]; d.Cause != CauseEPDG || *d.DurationS != 35 {
		t.Fatalf("tunnel_down %+v", d)
	}
}

// A re-attach replaces the tunnel of a session: the old tunnel's late down must not close the new one's calls.
func TestReattachSameSession(t *testing.T) {
	r := New(100, "")
	r.TunnelUp(1, "sess", "i", "192.0.2.30", "", "")
	r.TunnelUp(2, "sess", "i", "192.0.2.40", "", "")
	r.CallStart("sess", 6, 1) // belongs to the newer tunnel
	r.TunnelDown(1, CauseUE)
	r.CallEnd("sess", 6, CallPGW)
	p := r.Since(0, 100)
	if got := types(p); len(got) != 5 || got[3] != TunnelDown || got[4] != CallEnd || p.Events[4].Address != "192.0.2.40" {
		t.Fatalf("%v %+v", got, p.Events)
	}
}

func TestNilRecorder(t *testing.T) {
	var r *Recorder
	r.TunnelUp(1, "s", "i", "a", "", "")
	r.TunnelDown(1, CauseUE)
	r.CallStart("s", 1, 1)
	r.CallEnd("s", 1, CallPGW)
}

func TestMediaCall(t *testing.T) {
	r := New(100, "a")
	t0 := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	now := fixed(r, t0)
	r.TunnelUp(1, "s1", "001010000000001", "192.0.2.30", "10.45.0.2", "ims")
	r.MediaCall(1, false) // quiet: nothing
	r.MediaCall(9, true)  // no such tunnel: nothing
	if p := r.Since(1, 100); len(p.Events) != 0 {
		t.Fatalf("%+v", p.Events)
	}
	r.MediaCall(1, true)
	*now = t0.Add(60 * time.Second)
	r.MediaCall(1, true) // last media at +60 s
	*now = t0.Add(65 * time.Second)
	r.MediaCall(1, false) // 5 s quiet: still the call (a pause, DTX)
	*now = t0.Add(70 * time.Second)
	r.MediaCall(1, false) // 10 s quiet: ended at the last media
	p := r.Since(1, 100)
	if got := types(p); len(got) != 2 || got[0] != CallStart || got[1] != CallEnd {
		t.Fatalf("types %v", got)
	}
	st, en := p.Events[0], p.Events[1]
	if !st.Media || st.EBI != MediaEBI || st.QCI != 0 || !st.At.Equal(t0) {
		t.Fatalf("start %+v", st)
	}
	if !en.Media || en.Cause != CallMediaEnd || *en.DurationS != 60 || !en.At.Equal(t0.Add(60*time.Second)) {
		t.Fatalf("end %+v", en)
	}

	// a bearer call records no media call; a media call that a bearer takes over ends with cause bearer
	r.CallStart("s1", 5, 1)
	r.MediaCall(1, true)
	r.CallEnd("s1", 5, CallPGW)
	r.MediaCall(1, true)
	r.CallStart("s1", 6, 1)
	p = r.Since(3, 100)
	if got := types(p); len(got) != 5 {
		t.Fatalf("types %v", got)
	}
	if e := p.Events[3]; e.Type != CallEnd || !e.Media || e.Cause != CallBearer {
		t.Fatalf("takeover end %+v", e)
	}
	if e := p.Events[4]; e.Type != CallStart || e.Media || e.EBI != 6 || e.QCI != 1 {
		t.Fatalf("bearer start %+v", e)
	}
}
