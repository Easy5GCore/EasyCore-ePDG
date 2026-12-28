package mgmt

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestAdminReleaseForwardsAndAudits(t *testing.T) {
	var mu sync.Mutex
	var got []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.Path+" "+string(b))
		mu.Unlock()
		if strings.Contains(r.URL.Path, "/001010000000002/") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"imsi":"001010000000001","released":[{"released":true}]}`))
	}))
	defer up.Close()
	e := newEnv(t)
	e.s.cfg.AdminBase = up.URL
	tok := e.claim(t)

	if c, b := e.do(t, "POST", "/api/v1/epdg/clients/001010000000001/release", tok, nil); c != 200 || !strings.Contains(string(b), `"released"`) {
		t.Fatalf("default: %d %s", c, b)
	}
	if c, _ := e.do(t, "POST", "/api/v1/epdg/clients/001010000000001/release", tok, map[string]string{"cause": "none"}); c != 200 {
		t.Fatalf("none: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/epdg/clients/001010000000001/release", tok, map[string]string{"cause": "bogus"}); c != 400 {
		t.Fatalf("bogus cause: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/epdg/clients/abc/release", tok, nil); c != 400 {
		t.Fatalf("bad imsi: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/epdg/clients/001010000000002/release", tok, nil); c != 404 {
		t.Fatalf("unknown imsi: %d", c)
	}
	if c, _ := e.do(t, "POST", "/api/v1/epdg/clients/001010000000001/release", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 || !strings.Contains(got[0], `POST /api/v1/clients/001010000000001/release {"cause":"reactivation"}`) || !strings.Contains(got[1], `{"cause":"none"}`) {
		t.Fatalf("upstream saw %v", got)
	}
	log, _ := os.ReadFile(e.s.cfg.AuditLog)
	if strings.Count(string(log), `"action":"epdg.release"`) != 3 || !strings.Contains(string(log), `"target":"001010000000001"`) {
		t.Fatalf("audit log: %s", log)
	}
	up.Close()
	if c, _ := e.do(t, "POST", "/api/v1/epdg/clients/001010000000001/release", tok, nil); c != 503 {
		t.Fatalf("down: %d", c)
	}
}

func TestAdminHostPortIsLoopback(t *testing.T) {
	e := newEnv(t)
	if hp := e.s.adminHostPort(); hp != "127.0.0.1:8080" {
		t.Fatalf("admin host = %s", hp)
	}
}
