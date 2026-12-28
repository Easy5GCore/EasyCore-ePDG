package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/ikev2"
)

type fakeIKE struct {
	released []string
	react    bool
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
