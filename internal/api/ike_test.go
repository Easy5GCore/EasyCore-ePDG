package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/events"
	"vectorcore-epdg/internal/ikev2"
)

type fakeIKE struct {
	released []string
	react    bool
	accept   map[string]bool
	relOpts  ikev2.AddrReleaseOpts
	quiet    time.Duration
	rtp      uint64
}

func (f *fakeIKE) SWuAddresses(q time.Duration, rtp uint64) []ikev2.SWuAddress {
	f.quiet, f.rtp = q, rtp
	return []ikev2.SWuAddress{
		{Address: "192.0.2.30", Local: true, Accepting: f.accept["192.0.2.30"] || f.accept == nil, IKESAs: 12, Sessions: 12, Calls: 1, ActiveMedia: 1, Linked: []string{"192.0.2.40"}},
		{Address: "192.0.2.40", Accepting: true},
	}
}
func (f *fakeIKE) SetAccepting(addr string, accept bool) bool {
	if addr != "192.0.2.30" && addr != "192.0.2.40" {
		return false
	}
	if f.accept == nil {
		f.accept = map[string]bool{}
	}
	f.accept[addr] = accept
	return true
}
func (f *fakeIKE) ReleaseAddress(addr string, o ikev2.AddrReleaseOpts) (ikev2.AddrReleaseResult, bool) {
	if addr != "192.0.2.30" {
		return ikev2.AddrReleaseResult{}, false
	}
	f.relOpts = o
	return ikev2.AddrReleaseResult{Released: 11, SkippedCalls: []string{"001010000000001"}, Failed: []string{}, DurationMS: 7}, true
}

func (f *fakeIKE) SAInfo(spiI uint64) (ikev2.SAInfo, bool) {
	if spiI != 0x1111 {
		return ikev2.SAInfo{}, false
	}
	return ikev2.SAInfo{NotifiesInit: []uint16{16388}, RedirectSupported: true, MobikeSupported: true, VendorIDs: []string{"dead"}}, true
}
func (f *fakeIKE) UnknownSPI() ([]ikev2.UnknownSPIEntry, uint64) {
	return []ikev2.UnknownSPIEntry{{Remote: "192.0.2.7:500", MessageID: 3}}, 9
}
func (f *fakeIKE) ReleaseByIMSI(imsi string, reactivation bool, _ time.Duration) []ikev2.ReleaseResult {
	if imsi != "311435300070581" {
		return nil
	}
	f.released = append(f.released, imsi)
	f.react = reactivation
	return []ikev2.ReleaseResult{{SPII: "0x1111", DeleteSent: true, Reactivation: reactivation, Released: true}}
}

func fullMux(t *testing.T) (*http.ServeMux, *fakeIKE) {
	srv := newTestServer(t)
	f := &fakeIKE{}
	srv.SetIKE(f)
	return srv.newMux(), f
}

func TestIKECapsInSessionsAndClients(t *testing.T) {
	mux, _ := fullMux(t)
	for _, path := range []string{"/api/v1/clients", "/api/v1/sessions", "/api/v1/clients/311435300070581", "/api/v1/clients/311435300070581/diag"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"redirect_supported":true`) || !strings.Contains(rec.Body.String(), `"vendor_ids":["dead"]`) {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestNoSchemaLeak(t *testing.T) {
	mux, _ := fullMux(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
	req.Host = "203.0.113.10:8080"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "$schema") || strings.Contains(rec.Body.String(), "203.0.113.10") || rec.Header().Get("Link") != "" {
		t.Fatalf("host or schema leaked: %s %v", rec.Body.String(), rec.Header())
	}
}

func TestUnknownSPIEndpoint(t *testing.T) {
	mux, _ := fullMux(t)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/unknown-spi", nil))
	var body UnknownSPIResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != 200 || body.Total != 9 || len(body.Entries) != 1 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

func TestReleaseEndpoint(t *testing.T) {
	mux, f := fullMux(t)
	do := func(imsi, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+imsi+"/release", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := do("311435300070581", `{}`); rec.Code != 200 || !f.react || !strings.Contains(rec.Body.String(), `"cause":"reactivation"`) {
		t.Fatalf("default: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("311435300070581", `{"cause":"none"}`); rec.Code != 200 || f.react {
		t.Fatalf("none: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("311435300070581", `{"cause":"bogus"}`); rec.Code != 422 {
		t.Fatalf("bogus cause: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("000000000000000", `{}`); rec.Code != 404 {
		t.Fatalf("unknown imsi: %d", rec.Code)
	}
}

// GET /status shows the node identity and the SWm Origin-State-Id once set, and nothing new before.
func TestStatusIdentity(t *testing.T) {
	srv := newTestServer(t)
	get := func() string {
		rec := httptest.NewRecorder()
		srv.newMux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
		if rec.Code != 200 {
			t.Fatalf("status %d", rec.Code)
		}
		return rec.Body.String()
	}
	if b := get(); strings.Contains(b, "identity") || strings.Contains(b, "swm_origin_state_id") {
		t.Fatalf("identity before SetIdentity: %s", b)
	}
	srv.SetIdentity(config.Identity{Node: "a", NodeAddress: "192.0.2.11", OriginHost: "epdg-a.epc.example",
		LocalGTPC: "192.0.2.11", LocalGTPU: "192.0.2.11", HoldGTPC: "192.0.2.10", IKEListen: []string{"192.0.2.10"}}, 1767225600)
	b := get()
	for _, want := range []string{`"node":"a"`, `"swm_origin_host":"epdg-a.epc.example"`, `"s2b_local_gtpc":"192.0.2.11"`,
		`"gtpc_hold_address":"192.0.2.10"`, `"ike_listen_addresses":["192.0.2.10"]`, `"swm_origin_state_id":1767225600`} {
		if !strings.Contains(b, want) {
			t.Fatalf("missing %s in %s", want, b)
		}
	}
}

func TestSWuAddressesAPI(t *testing.T) {
	mux, f := fullMux(t)
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}
	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec := get("/api/v1/swu-addresses")
	want := `{"address":"192.0.2.30","local":true,"accepting":true,"ike_sas":12,"sessions":12,"calls":1,"active_media":1,"linked_addresses":["192.0.2.40"],"init_dropped":0}`
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), want) || f.quiet != 30*time.Second || f.rtp != 8000 {
		t.Fatalf("%d %s (quiet %v rtp %d)", rec.Code, rec.Body.String(), f.quiet, f.rtp)
	}
	get("/api/v1/swu-addresses?quiet_sec=10&rtp_bps=1000")
	if f.quiet != 10*time.Second || f.rtp != 1000 {
		t.Fatalf("query parameters not passed: %v %d", f.quiet, f.rtp)
	}

	if rec := post("/api/v1/swu-addresses/192.0.2.30/accept", `{"accept":false}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"accepting":false`) || f.accept["192.0.2.30"] {
		t.Fatalf("accept: %d %s", rec.Code, rec.Body.String())
	}
	if rec := get("/api/v1/status"); !strings.Contains(rec.Body.String(), `"swu_addresses":[{"address":"192.0.2.30","accepting":false}`) {
		t.Fatalf("status: %s", rec.Body.String())
	}
	if rec := post("/api/v1/swu-addresses/192.0.2.99/accept", `{"accept":true}`); rec.Code != 404 {
		t.Fatalf("unknown address accept: %d", rec.Code)
	}

	// contract defaults: an empty body releases with the reactivation cause, skipping calls
	rec = post("/api/v1/swu-addresses/192.0.2.30/release", `{}`)
	var out SWuReleaseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 || out.Released != 11 || len(out.SkippedCalls) != 1 || out.Failed == nil {
		t.Fatalf("release: %d %s", rec.Code, rec.Body.String())
	}
	o := f.relOpts
	if !o.Reactivation || !o.SkipCalls || o.Quiet != 30*time.Second || o.RTPBps != 8000 || o.Parallel != 32 || o.Deadline != 2500*time.Millisecond {
		t.Fatalf("defaults: %+v", o)
	}
	post("/api/v1/swu-addresses/192.0.2.30/release", `{"cause":"none","skip_calls":false,"quiet_sec":5,"rtp_bps":1,"parallel":4,"deadline_ms":900}`)
	o = f.relOpts
	if o.Reactivation || o.SkipCalls || o.Quiet != 5*time.Second || o.RTPBps != 1 || o.Parallel != 4 || o.Deadline != 900*time.Millisecond {
		t.Fatalf("explicit: %+v", o)
	}
	if rec := post("/api/v1/swu-addresses/192.0.2.99/release", `{}`); rec.Code != 404 {
		t.Fatalf("unknown address release: %d", rec.Code)
	}
}

func TestEventsAPI(t *testing.T) {
	srv := newTestServer(t)
	srv.SetIKE(&fakeIKE{})
	mux := srv.newMux()
	get := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code, rec.Body.String()
	}
	if code, _ := get("/api/v1/events"); code != 503 {
		t.Fatalf("without a recorder: %d", code)
	}
	r := events.New(100, "a")
	srv.SetEvents(r)
	r.TunnelUp(1, "s", "001010000000001", "192.0.2.30", "10.45.0.2", "ims")
	r.CallStart("s", 6, 1)
	r.TunnelDown(1, events.CauseMove)
	code, body := get("/api/v1/events?after=0&limit=2")
	var p events.Page
	if err := json.Unmarshal([]byte(body), &p); err != nil || code != 200 || len(p.Events) != 2 || p.Next != 2 || p.BootID == "" || p.Events[0].Node != "a" {
		t.Fatalf("%d %s", code, body)
	}
	if !strings.Contains(body, `"type":"tunnel_up","imsi":"001010000000001","address":"192.0.2.30","node":"a","inner_ip":"10.45.0.2","apn":"ims"`) {
		t.Fatalf("shape: %s", body)
	}
	code, body = get("/api/v1/events?after=2")
	p = events.Page{}
	if err := json.Unmarshal([]byte(body), &p); err != nil || code != 200 || len(p.Events) != 2 || p.Events[0].Type != events.CallEnd || p.Events[1].Cause != events.CauseMove || p.Next != 4 {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := get("/api/v1/events?limit=0"); code != 422 {
		t.Fatalf("limit 0: %d", code)
	}
}

func TestSWuReleaseReasonAPI(t *testing.T) {
	mux, f := fullMux(t)
	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/swu-addresses/192.0.2.30/release", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	if post(`{"reason":"move"}`) != 200 || f.relOpts.Reason != "move" {
		t.Fatalf("reason move: %+v", f.relOpts)
	}
	if post(`{}`) != 200 || f.relOpts.Reason != "release" {
		t.Fatalf("default reason: %+v", f.relOpts)
	}
	if post(`{"reason":"bogus"}`) != 422 {
		t.Fatal("unknown reason accepted")
	}
}
