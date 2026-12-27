package mgmt

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/diag"
)

// fakeDiagExec answers the programs the diagnostics run.
type fakeDiagExec map[string]string

func (f fakeDiagExec) Run(_ context.Context, argv []string, _ diag.ExecOpts) diag.ExecResult {
	out, ok := f[argv[0]]
	if !ok {
		return diag.ExecResult{ExitCode: -1, Err: diag.ErrNoTool}
	}
	if argv[0] == "tcpdump" {
		for i, a := range argv {
			if a == "-w" && i+1 < len(argv) {
				_ = os.WriteFile(argv[i+1], []byte("pcapdata"), 0o600)
			}
		}
	}
	return diag.ExecResult{Out: []byte(out)}
}

func newDiagTest(t *testing.T) *osTest {
	t.Helper()
	o := newOSTest(t)
	o.s.cfg.DiagExec = fakeDiagExec{"ping": "3 received", "tcpdump": "", "journalctl": "x password=hunter2", "ip": "ok", "ss": "ok", "systemctl": "ok", "uname": "Linux", "docker": "epdg-main"}
	o.s.initOS(o.h, o.fsy, o.sd, o.clk)
	return o
}

func TestDiagPingNeedsTheOwnerToken(t *testing.T) {
	o := newDiagTest(t)
	req := httptest.NewRequest("POST", "/api/v1/diag/ping", strings.NewReader(`{"host":"10.0.0.1"}`))
	rec := httptest.NewRecorder()
	o.s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", rec.Code)
	}
}

func TestDiagToolsAnswerAndAreAudited(t *testing.T) {
	o := newDiagTest(t)
	code, m, raw := o.call(t, "POST", "/api/v1/diag/ping", map[string]any{"host": "10.0.0.1", "count": 2})
	if code != 200 || m["state"] != "succeeded" || m["kind"] != "diag.ping" {
		t.Fatalf("%d %s", code, raw)
	}
	if res, _ := m["result"].(map[string]any); res["output"] != "3 received" {
		t.Errorf("result %v", m["result"])
	}
	code, m, _ = o.call(t, "GET", "/api/v1/diag", nil)
	if code != 200 || m["product"] != "easycore-epdg" {
		t.Errorf("catalog %d %v", code, m)
	}
	code, _, raw = o.call(t, "POST", "/api/v1/diag/journal", map[string]any{"unit": "easycore-epdg-api.service"})
	if code != 200 || strings.Contains(raw, "hunter2") {
		t.Errorf("journal %d %s", code, raw)
	}
	b, _ := os.ReadFile(o.s.cfg.AuditLog)
	if !strings.Contains(string(b), `"diag.ping"`) || !strings.Contains(string(b), `"diag.journal"`) {
		t.Errorf("audit: %s", b)
	}
}

func TestDiagRefusesBadInput(t *testing.T) {
	o := newDiagTest(t)
	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"ping", map[string]any{"host": "-f"}},
		{"ping", map[string]any{"host": "a;b"}},
		{"ping", map[string]any{"host": "h", "count": 500}},
		{"ping", map[string]any{"host": "h", "argv": []string{"x"}}},
		{"capture", map[string]any{"iface": "any", "filter": "port 80; reboot"}},
		{"journal", map[string]any{"unit": "sshd.service"}},
		{"dig", map[string]any{"name": "x.org", "type": "AXFR"}},
	} {
		if code, _, raw := o.call(t, "POST", "/api/v1/diag/"+tc.path, tc.body); code != 422 {
			t.Errorf("%s %v: %d %s", tc.path, tc.body, code, raw)
		}
	}
}

func TestDiagCaptureAndBundleDownloadDelete(t *testing.T) {
	o := newDiagTest(t)
	for _, tc := range []struct {
		start string
		body  map[string]any
		dl    string
		kind  string
	}{
		{"/api/v1/diag/capture", map[string]any{"iface": "eth0", "filter": "udp port 5060"}, "/api/v1/diag/captures/", "diag.capture"},
		{"/api/v1/support/bundle", map[string]any{"no_journal": true}, "/api/v1/support/bundle/", "support.bundle"},
	} {
		code, m, raw := o.call(t, "POST", tc.start, tc.body)
		if code != 200 && code != 202 || m["kind"] != tc.kind {
			t.Fatalf("%s: %d %s", tc.start, code, raw)
		}
		id, _ := m["job_id"].(string)
		var state string
		for i := 0; i < 200; i++ {
			_, jm, _ := o.call(t, "GET", "/api/v1/diag/jobs/"+id, nil)
			state, _ = jm["state"].(string)
			if state == "succeeded" || state == "failed" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if state != "succeeded" {
			t.Fatalf("%s ended %s", tc.kind, state)
		}
		code, _, body := o.call(t, "GET", tc.dl+id, nil)
		if code != 200 || len(body) == 0 {
			t.Fatalf("download: %d", code)
		}
		other := "/api/v1/diag/captures/"
		if tc.dl == other {
			other = "/api/v1/support/bundle/"
		}
		if code, _, _ := o.call(t, "GET", other+id, nil); code != 404 {
			t.Errorf("cross download %d", code)
		}
		if code, _, raw := o.call(t, "DELETE", tc.dl+id, nil); code != 202 {
			t.Fatalf("delete %d %s", code, raw)
		}
		for i := 0; i < 100; i++ {
			if code, _, _ := o.call(t, "GET", tc.dl+id, nil); code == 404 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if code, _, _ := o.call(t, "GET", tc.dl+id, nil); code != 404 {
			t.Errorf("after delete: %d", code)
		}
	}
	b, _ := os.ReadFile(o.s.cfg.AuditLog)
	for _, a := range []string{"diag.capture.download", "diag.capture.delete", "support.bundle.download"} {
		if !strings.Contains(string(b), a) {
			t.Errorf("audit lacks %s", a)
		}
	}
}

func TestDiagKindsAreInTheClosedRegistry(t *testing.T) {
	o := newDiagTest(t)
	have := map[string]bool{}
	for _, n := range o.s.os.reg.Names() {
		have[n] = true
	}
	for _, k := range diag.Kinds {
		if !have[k] {
			t.Errorf("kind %s is not registered", k)
		}
	}
	if !have[KindPower] {
		t.Error("the OS kinds are gone")
	}
}
