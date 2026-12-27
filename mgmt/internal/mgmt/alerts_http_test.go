package mgmt

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type activeAlert struct {
	Rule, Key, Severity, Title string
	Firing                     bool
}

func TestAlertsActiveDerivedFromTheNode(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if c, _ := e.do(t, "GET", "/api/v1/alerts/active", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	e.run.answer["docker info"] = "abc"
	e.run.answer["docker ps"] = `{"Names":"epdg-aaa-1","Image":"x","State":"exited","Status":"Exited"}` + "\n" + `{"Names":"epdg-epdg-1","Image":"x","State":"running","Status":"Up"}`
	e.run.answer["docker logs"] = strings.Repeat("IKE_AUTH failed for peer\n", 6)
	e.run.answer["easycore-ha status"] = `{"role":"active","health":{"ok":true},"peer":{"node":"b","lost":true}}`
	c, b := e.do(t, "GET", "/api/v1/alerts/active", tok, nil)
	if c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	var out []activeAlert
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err, string(b))
	}
	want := map[string]string{"container_down|aaa": "critical", "ike_errors|ike_errors": "warning", "ha_state|peer-lost": "warning"}
	got := map[string]string{}
	for _, a := range out {
		if !a.Firing {
			t.Fatalf("not firing: %+v", a)
		}
		got[a.Rule+"|"+a.Key] = a.Severity
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: got %q in %v", k, got[k], got)
		}
	}
	if _, bad := got["container_down|epdg"]; bad {
		t.Fatalf("epdg is running: %v", got)
	}
}

func TestAlertsActiveStandbyRunsNothing(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	e.run.answer["docker info"] = "abc"
	e.run.answer["easycore-ha status"] = `{"role":"standby","health":{"ok":true}}`
	_, b := e.do(t, "GET", "/api/v1/alerts/active", tok, nil)
	if strings.Contains(string(b), "container_down") {
		t.Fatalf("%s", b)
	}
}

func TestNodeMetricsProxy(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "node_load1 0.5\n") }))
	defer stub.Close()
	e := newEnvWith(t, nil, func(c *Config) { c.NodeExporter = stub.URL })
	tok := e.claim(t)
	c, b := e.do(t, "GET", "/api/v1/metrics/node", tok, nil)
	if c != 200 || !strings.Contains(string(b), "node_load1") {
		t.Fatalf("%d %s", c, b)
	}
	if c, _ := e.do(t, "GET", "/api/v1/metrics/node", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	stub.Close()
	if c, _ := e.do(t, "GET", "/api/v1/metrics/node", tok, nil); c != 503 {
		t.Fatalf("exporter down: %d", c)
	}
}
