package mgmt

import (
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var testSite = map[string]string{"EPDG_IP": "203.0.113.10", "AAA_IP": "203.0.113.11", "PGW_GTPC_IP": "198.51.100.37", "MCC": "001", "MNC": "01", "XDP_IF": "ens19", "XDP_MODE": "native"}

const kitRoot = "../../.." // the checkout: its deploy/*.in are the real templates

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Fatalf("%s differs from the golden file (go test -update rewrites it):\n%s", name, got)
	}
}

func TestMergeEPDGGolden(t *testing.T) {
	st := Stacks["epdg"]
	base, text, err := st.baseline(kitRoot, testSite)
	if err != nil {
		t.Fatal(err)
	}
	if base["ikev2.dpd_delay"] != "30" || base["gtp.pgw_gtpc"] != "198.51.100.37" || base["swm.proto"] != "tcp" {
		t.Fatalf("baseline: %v", base)
	}
	o, err := st.ParseOverrides("ikev2:\n  dpd_delay: 20\n  max_half_open_sas: 8192\ngtp:\n  mtu: 1300\n  max_sequence: 8388607\nswm:\n  destination_host: aaa.example\npco:\n  request_dns_v4: false\nlogging:\n  level: debug\n")
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.Merge(text, o)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "epdg.merged.golden", got)
	// the merged file is what the ePDG would read
	v := parseYAMLValues(got)
	for k, w := range map[string]string{"ikev2.dpd_delay": "20", "gtp.mtu": "1300", "swm.destination_host": "aaa.example", "gtp.max_sequence": "8388607", "ikev2.dpd_timeout": "120", "logging.level": "debug"} {
		if v[k] != w {
			t.Errorf("%s = %q, want %q", k, v[k], w)
		}
	}
	// a re-render with the same overrides is the same file (idempotent), and no overrides change nothing
	again, _ := st.Merge(text, o)
	if again != got {
		t.Fatal("the merge is not deterministic")
	}
	if none, _ := st.Merge(text, nil); none != text {
		t.Fatal("no overrides changed the file")
	}
}

func TestMergeAAAGolden(t *testing.T) {
	st := Stacks["aaa"]
	base, text, err := st.baseline(kitRoot, testSite)
	if err != nil {
		t.Fatal(err)
	}
	for k, w := range map[string]string{"diameter.origin_host": "aaa.epc.mnc001.mcc001.3gppnetwork.org", "diameter.listen_ip": "203.0.113.11", "diameter.watchdog_okay": "0", "logging.error_level": "error", "diameter.apps": "swm,s6b,swx,sta", "diameter.sta_peer_hold_ms": "99000", "aka.network_name": "WLAN", "logging.file_size": "10485760"} {
		if base[k] != w {
			t.Errorf("baseline %s = %q, want %q", k, base[k], w)
		}
	}
	o, err := st.ParseOverrides("diameter.listen_port = 3869\ndiameter.apps = swm, swx\ndiameter.watchdog_suspect = 2\nlogging.console_level = debug\nlogging.file_size = 5242880\naka.network_name = \"wlan.example\"\ndiameter.peers = [{peer1, tcp}]\n")
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.Merge(text, o)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "aaa.merged.golden", got)
	if strings.Count(got, "{size, 5242880}") != 2 || !strings.Contains(got, "{apps, [swm, swx]}") || !strings.Contains(got, `{eap_aka_prime_network_name, "wlan.example"}`) {
		t.Fatalf("merged:\n%s", got)
	}
	// the overrides file round-trips
	back, err := st.ParseOverrides(st.FormatOverrides(o))
	if err != nil || len(back) != len(o) || back["diameter.apps"] != "swm,swx" {
		t.Fatalf("round trip: %v %v", back, err)
	}
	// a template without the place: refused, not silently dropped
	if _, err := st.Merge("[]\n", o); err == nil {
		t.Fatal("an override without a place in the template was dropped")
	}
}

func TestEveryEPDGKeyExistsInTheProgramConfig(t *testing.T) {
	// every key the ePDG's config.go reads is in the catalogue (and nothing else)
	src, err := os.ReadFile("../../../internal/config/config.go")
	if err != nil {
		t.Skip("config.go not in this checkout")
	}
	have := map[string]bool{}
	for _, f := range EPDGFields {
		have[f.Key] = true
	}
	sect := ""
	n := 0
	for _, l := range strings.Split(string(src), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "case \"") && strings.HasSuffix(l, ":") {
			names := strings.Split(strings.Trim(strings.TrimSuffix(strings.TrimPrefix(l, "case "), ":"), `"`), `", "`)
			if len(names) == 1 && !strings.Contains(names[0], "_") && strings.Contains("epdg ikev2 logging swm gtp apn pco bpf shutdown pgw_discovery api", names[0]) && !strings.Contains(l, "_") || names[0] == "pgw_discovery" {
				sect = names[0]
				continue
			}
			if sect != "" {
				n++
				if !have[sect+"."+names[0]] {
					t.Errorf("config.go reads %s.%s, the catalogue lacks it", sect, names[0])
				}
			}
		}
	}
	if n < 55 || len(EPDGFields) != n {
		t.Errorf("catalogue has %d keys, config.go reads %d", len(EPDGFields), n)
	}
}

func TestNormalizeValidation(t *testing.T) {
	st := Stacks["epdg"]
	bad := map[string]string{
		"gtp.mtu": "100", "ikev2.dpd_delay": "x", "ikev2.dpd_enabled": "maybe", "swm.proto": "udp", "logging.level": "loud",
		"api.listen_address": "not-an-ip", "swm.peer_port": "70000", "logging.file": "relative.log", "apn.default": "", "epdg.mnc": "1",
		"bpf.xdp_attach_mode": "fast",
	}
	for k, v := range bad {
		f, ok := st.field(strings.TrimSpace(k))
		if !ok {
			t.Fatalf("no field %s", k)
		}
		if _, err := f.normalize(v); err == nil {
			t.Errorf("%s=%q was accepted", k, v)
		}
	}
	if f, _ := st.field("gtp.mtu"); true {
		if n, err := f.normalize(" 1300 "); err != nil || n != "1300" {
			t.Errorf("mtu: %q %v", n, err)
		}
	}
	if f, _ := st.field("pco.enabled"); true {
		if n, _ := f.normalize("TRUE"); n != "true" {
			t.Errorf("bool: %q", n)
		}
	}
	if _, err := st.ParseOverrides("ikev2:\n  nonsense: 1\n"); err == nil {
		t.Error("an unknown key was accepted")
	}
	if _, err := st.ParseOverrides("gtp:\n  mtu: 12\n"); err == nil {
		t.Error("a bad value was accepted")
	}
	a := Stacks["aaa"]
	if f, _ := a.field("diameter.peers"); true {
		if _, err := f.normalize("[{a, \"b\""); err == nil {
			t.Error("unbalanced term accepted")
		}
	}
	// cross checks
	if errs := st.validateAll(map[string]string{"api.enabled": "false", "epdg.name": "a", "epdg.realm": "r", "epdg.mcc": "001", "epdg.mnc": "01", "epdg.mnc_length": "2"}); len(errs) == 0 {
		t.Error("no errors for a model missing required keys")
	}
}

func stackEnv(t *testing.T) (*env, string) {
	e := newEnv(t)
	e.s.cfg.Kit = kitRoot
	return e, e.claim(t)
}

func TestStackModelEffectiveDefaultOverridden(t *testing.T) {
	e, tok := stackEnv(t)
	type model struct {
		Fields []struct {
			Key        string
			Default    string
			Value      string
			Overridden bool
			Changed    bool
		}
		Hash         string
		PendingApply bool   `json:"pending_apply"`
		RestartNote  string `json:"restart_note"`
		Validation   []string
	}
	get := func() model {
		c, b := e.do(t, "GET", "/api/v1/settings/epdg", tok, nil)
		if c != 200 {
			t.Fatalf("get %d %s", c, b)
		}
		var m model
		_ = json.Unmarshal(b, &m)
		return m
	}
	find := func(m model, k string) (r struct {
		Key        string
		Default    string
		Value      string
		Overridden bool
		Changed    bool
	}) {
		for _, f := range m.Fields {
			if f.Key == k {
				return f
			}
		}
		t.Fatalf("no field %s", k)
		return
	}
	m := get()
	if len(m.Fields) != len(EPDGFields) || m.PendingApply || !strings.Contains(m.RestartNote, "Wi-Fi Calling phones reconnect") {
		t.Fatalf("model: %d fields, pending %v, %q", len(m.Fields), m.PendingApply, m.RestartNote)
	}
	if f := find(m, "gtp.mtu"); f.Value != "1400" || f.Default != "1400" || f.Overridden || f.Changed {
		t.Fatalf("mtu: %+v", f)
	}
	if f := find(m, "gtp.pgw_gtpc"); f.Default != "198.51.100.37" { // the kit's value comes from the site file
		t.Fatalf("pgw: %+v", f)
	}
	if f := find(m, "gtp.max_sequence"); f.Default != "0" || f.Value != "0" { // not in the template: the program's default
		t.Fatalf("max_sequence: %+v", f)
	}
	// a bad value is refused and writes nothing
	if c, _ := e.do(t, "PUT", "/api/v1/settings/epdg", tok, map[string]any{"values": map[string]string{"gtp.mtu": "20"}}); c != 422 {
		t.Fatalf("bad value: %d", c)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(e.s.cfg.Site), "epdg.overrides.yaml")); err == nil {
		t.Fatal("a refused write left a file")
	}
	if c, b := e.do(t, "PUT", "/api/v1/settings/epdg", tok, map[string]any{"values": map[string]string{"gtp.mtu": "1300", "ikev2.dpd_delay": "30"}, "hash": m.Hash}); c != 200 {
		t.Fatalf("put %d %s", c, b)
	}
	m2 := get()
	if f := find(m2, "gtp.mtu"); f.Value != "1300" || f.Default != "1400" || !f.Overridden || !f.Changed {
		t.Fatalf("mtu after: %+v", f)
	}
	if f := find(m2, "ikev2.dpd_delay"); f.Overridden { // the same as the kit's own: no override
		t.Fatalf("a kit value was stored as an override: %+v", f)
	}
	if !m2.PendingApply {
		t.Fatal("a changed setting is not pending")
	}
	// a stale hash is refused; Advanced text replaces the file; reset drops a key
	if c, _ := e.do(t, "PUT", "/api/v1/settings/epdg", tok, map[string]any{"values": map[string]string{"gtp.mtu": "1200"}, "hash": m.Hash}); c != 409 {
		t.Fatalf("stale: %d", c)
	}
	if c, b := e.do(t, "PUT", "/api/v1/settings/epdg", tok, map[string]any{"overrides_text": "logging:\n  level: debug\n"}); c != 200 {
		t.Fatalf("advanced %d %s", c, b)
	}
	if f := find(get(), "gtp.mtu"); f.Overridden {
		t.Fatal("the advanced text did not replace the file")
	}
	e.do(t, "PUT", "/api/v1/settings/epdg", tok, map[string]any{"reset": []string{"logging.level"}})
	if _, err := os.Stat(filepath.Join(filepath.Dir(e.s.cfg.Site), "epdg.overrides.yaml")); err == nil {
		t.Fatal("an empty overrides file stayed")
	}
	if c, _ := e.do(t, "GET", "/api/v1/settings/nope", tok, nil); c != 404 {
		t.Fatalf("unknown kind: %d", c)
	}
	if c, _ := e.do(t, "GET", "/api/v1/settings/aaa", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	// the AAA works the same
	if c, b := e.do(t, "PUT", "/api/v1/settings/aaa", tok, map[string]any{"values": map[string]string{"diameter.listen_port": "3870"}}); c != 200 {
		t.Fatalf("aaa put %d %s", c, b)
	}
	raw, _ := os.ReadFile(filepath.Join(filepath.Dir(e.s.cfg.Site), "aaa.overrides.config"))
	if !strings.Contains(string(raw), "diameter.listen_port = 3870") {
		t.Fatalf("aaa file: %s", raw)
	}
}

const haSite = siteText + `NODE_ID=a
MGMT_IP=192.0.2.101
LINK_IP=203.0.113.1
UPSTREAM_RID=192.0.2.1
NODE_LOOPBACK=203.0.113.12
PEER_NODE_NAME=epdg-b
PEER_MGMT_IP=192.0.2.102
PEER_TRANSIT_IP=192.0.2.12
PEER_LOOPBACK=203.0.113.13
PEER_LINK_IP=203.0.113.2
`

func TestApplyStackRestartsOnlyTheActiveNodeAndMarksApplied(t *testing.T) {
	for _, role := range []string{"active", "standby"} {
		e, tok := stackEnv(t)
		_ = os.WriteFile(e.s.cfg.Site, []byte(haSite), 0o644)
		e.run.answer["easycore-ha status -json"] = `{"role":"` + role + `"}`
		if c, b := e.do(t, "PUT", "/api/v1/settings/epdg", tok, map[string]any{"values": map[string]string{"gtp.mtu": "1300"}}); c != 200 {
			t.Fatalf("put %d %s", c, b)
		}
		// first apply establishes the network state; a settings-only apply follows
		_, b := e.do(t, "POST", "/api/v1/settings/apply", tok, map[string]any{"restart": []string{"epdg", "aaa"}, "confirm_network": false})
		var a struct {
			JobID string `json:"job_id"`
		}
		_ = json.Unmarshal(b, &a)
		if j := waitJob(t, e, tok, a.JobID); j.State != JobDone {
			t.Fatalf("%s job: %+v", role, j)
		}
		if !e.run.ran("install.sh --site") {
			t.Fatal("install.sh did not run")
		}
		if got := e.run.ran("systemctl restart epdg-main.service"); got != (role == "active") {
			t.Fatalf("%s: restart epdg-main = %v", role, got)
		}
		if got := e.run.ran("systemctl restart epdg-aaa.service"); got != (role == "active") {
			t.Fatalf("%s: restart epdg-aaa = %v", role, got)
		}
		_, b = e.do(t, "GET", "/api/v1/settings/epdg", tok, nil)
		var m struct {
			PendingApply bool `json:"pending_apply"`
		}
		_ = json.Unmarshal(b, &m)
		if m.PendingApply {
			t.Fatalf("%s: still pending after the apply", role)
		}
	}
}

func TestStandbySyncHashesMatch(t *testing.T) {
	// two nodes given the same values hold the same overrides text, so EasyManager can compare their hashes
	var hs []string
	for i := 0; i < 2; i++ {
		e, tok := stackEnv(t)
		e.do(t, "PUT", "/api/v1/settings/epdg", tok, map[string]any{"values": map[string]string{"ikev2.dpd_delay": "20", "gtp.mtu": "1300"}})
		_, b := e.do(t, "GET", "/api/v1/settings/epdg", tok, nil)
		var m struct{ Hash string }
		_ = json.Unmarshal(b, &m)
		hs = append(hs, m.Hash)
	}
	if hs[0] == "" || hs[0] != hs[1] {
		t.Fatalf("hashes: %v", hs)
	}
}

func TestAdminPassThrough(t *testing.T) {
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		switch {
		case strings.HasSuffix(r.URL.Path, "/99999"):
			http.NotFound(w, r)
		case r.URL.Path == "/api/v1/stats/bpf":
			w.WriteHeader(500)
		case r.URL.Path == "/metrics":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("epdg_up 1\n"))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer up.Close()
	e := newEnv(t)
	e.s.cfg.AdminBase = up.URL
	tok := e.claim(t)
	for _, p := range []string{"health", "status", "clients", "clients/001010000000001", "clients/001010000000001/diag", "sessions", "sessions/001010000000001", "stats", "stats/gtpu", "stats/ipsec", "metrics"} {
		if c, b := e.do(t, "GET", "/api/v1/epdg/"+p, tok, nil); c != 200 {
			t.Errorf("%s: %d %s", p, c, b)
		}
	}
	if !contains(seen, "GET /metrics") || !contains(seen, "GET /api/v1/clients/001010000000001/diag") {
		t.Fatalf("upstream saw %v", seen)
	}
	n := len(seen)
	for _, p := range []string{"docs", "openapi.json", "clients/abc", "clients/1234", "clients/0010100000000011", "clients/001010000000001/x", "stats/other", "sessions/00101%0a", "clients/001010000000001/diag/x", "x", "stats/"} {
		if c, _ := e.do(t, "GET", "/api/v1/epdg/"+p, tok, nil); c != 404 && c != 301 {
			t.Errorf("%s was forwarded: %d", p, c)
		}
	}
	if len(seen) != n {
		t.Fatalf("a refused path reached the ePDG: %v", seen[n:])
	}
	if c, _ := e.do(t, "POST", "/api/v1/epdg/clients", tok, nil); c != 405 {
		t.Errorf("POST: %d", c)
	}
	if c, _ := e.do(t, "GET", "/api/v1/epdg/clients", "", nil); c != 401 {
		t.Errorf("no token: %d", c)
	}
	if c, _ := e.do(t, "GET", "/api/v1/epdg/clients/99999", tok, nil); c != 404 {
		t.Errorf("unknown ue: %d", c)
	}
	// 5xx and a dead listener are 503, the answer EasyManager falls back to the other node on
	if c, _ := e.do(t, "GET", "/api/v1/epdg/stats/bpf", tok, nil); c != 503 {
		t.Errorf("upstream 500: %d", c)
	}
	up.Close()
	if c, _ := e.do(t, "GET", "/api/v1/epdg/clients", tok, nil); c != 503 {
		t.Errorf("down: %d", c)
	}
}

func TestEveryAAAKeyIsCatalogued(t *testing.T) {
	// every key the AAA reads with application:get_env (upstream src) and every key the kit's template writes is in the catalogue
	have := map[string]bool{}
	for _, f := range AAAFields {
		if f.erl != "" {
			have[f.erl] = true
		}
		for _, a := range f.aaa {
			have[strings.Trim(strings.SplitN(a.line, ",", 2)[0], "{")] = true
		}
	}
	// handled by diameter.* (the diameter list) and the lager handlers
	have["diameter"] = true
	re := regexp.MustCompile(`get_env\(\s*(?:\?ENV_APP_NAME|vectorcore_aaa)\s*,\s*([a-z_0-9]+)`)
	src, _ := filepath.Glob(filepath.Join(kitRoot, "deploy", "aaa", "upstream", "src", "*.erl"))
	if len(src) == 0 {
		t.Skip("the AAA sources are not in this checkout")
	}
	n := 0
	for _, p := range src {
		b, _ := os.ReadFile(p)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			n++
			if !have[m[1]] {
				t.Errorf("%s reads %s, the catalogue lacks it", filepath.Base(p), m[1])
			}
		}
	}
	if n < 15 {
		t.Errorf("found only %d get_env keys: the pattern no longer matches the sources", n)
	}
	// the kit's patches to the vendored source (deploy/aaa/patches): the lines they add
	patches, _ := filepath.Glob(filepath.Join(kitRoot, "deploy", "aaa", "patches", "*.patch"))
	for _, p := range patches {
		b, _ := os.ReadFile(p)
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(l, "+") || strings.HasPrefix(l, "+++") {
				continue
			}
			for _, m := range re.FindAllStringSubmatch(l, -1) {
				if !have[m[1]] {
					t.Errorf("%s reads %s, the catalogue lacks it", filepath.Base(p), m[1])
				}
			}
		}
	}
	// the template's own top-level and lager keys
	tpl, _ := os.ReadFile(filepath.Join(kitRoot, "deploy", "aaa.config.in"))
	for _, m := range regexp.MustCompile(`\{(log_root|colored|crash_log|error_logger_redirect|eap_aka_prime_network_name|swm_peer_hold_ms|sta_peer_hold_ms|sta_eap_aka)\b`).FindAllStringSubmatch(string(tpl), -1) {
		if !have[m[1]] {
			t.Errorf("aaa.config.in writes %s, the catalogue lacks it", m[1])
		}
	}
}

func TestMergeAAAAddsKeysTheTemplateLacks(t *testing.T) {
	st := Stacks["aaa"]
	_, text, err := st.baseline(kitRoot, testSite)
	if err != nil {
		t.Fatal(err)
	}
	o, err := st.ParseOverrides("env.dia_swm_origin_host = \"aaa.example\"\nenv.dia_swm_transmit_timer = 15000\nlogging.colored = true\n")
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.Merge(text, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`{dia_swm_origin_host, "aaa.example"}`, `{dia_swm_transmit_timer, 15000}`, `{colored, true}`} {
		if !strings.Contains(got, w) {
			t.Errorf("merged file lacks %s:\n%s", w, got)
		}
	}
	// still one Erlang term: the environment list stays well formed
	if strings.Count(got, "[{vectorcore_aaa,") != 1 || !strings.Contains(got, "{dia_swm_transmit_timer, 15000}\n  ]}") {
		t.Errorf("environment list malformed:\n%s", got)
	}
	again, _ := st.Merge(text, o)
	if again != got {
		t.Error("not deterministic")
	}
}

func TestLoggingFileEmptyAndConsoleSetting(t *testing.T) {
	var file, console *SField
	for i := range EPDGFields {
		switch EPDGFields[i].Key {
		case "logging.file":
			file = &EPDGFields[i]
		case "logging.console":
			console = &EPDGFields[i]
		}
	}
	if file == nil || console == nil {
		t.Fatal("logging.file or logging.console missing")
	}
	if v, err := file.normalize(""); err != nil || v != "" {
		t.Fatalf("empty logging.file: %q %v", v, err)
	}
	if v, err := console.normalize("false"); err != nil || v != "false" {
		t.Fatalf("console false: %q %v", v, err)
	}
	if _, err := console.normalize("maybe"); err == nil {
		t.Fatal("console accepts a non-boolean")
	}
}

// The AAA also serves STa (a TWAG, TS 29.273) unless the site file says AAA_STA=off; the AKA' network name of STa is the
// access network identity WLAN (TS 24.302 6.4.2.4.5). deploy/tests/aaa_sta.sh checks the shell side of the same.
func TestBaselineAAAStaSwitches(t *testing.T) {
	st := Stacks["aaa"]
	with := func(kv ...string) map[string]string {
		s := map[string]string{}
		for k, v := range testSite {
			s[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			s[kv[i]] = kv[i+1]
		}
		return s
	}
	base, text, err := st.baseline(kitRoot, with())
	if err != nil {
		t.Fatal(err)
	}
	if base["diameter.sta_eap_aka"] != "true" || !strings.Contains(text, "{sta_eap_aka, true}") {
		t.Errorf("default sta_eap_aka: %q", base["diameter.sta_eap_aka"])
	}
	if base["diameter.apps"] != "swm,s6b,swx,sta" || base["aka.network_name"] != "WLAN" || base["diameter.sta_peer_hold_ms"] != "99000" {
		t.Errorf("default baseline: apps=%q network_name=%q hold=%q", base["diameter.apps"], base["aka.network_name"], base["diameter.sta_peer_hold_ms"])
	}
	if !strings.Contains(text, "{apps, [swm, s6b, swx, sta]}") || strings.Contains(text, "@AAA_APPS@") {
		t.Errorf("default text:\n%s", text)
	}
	base, text, err = st.baseline(kitRoot, with("AAA_STA", "off", "STA_ANID", "wlan.example", "STA_EAP_AKA", "off"))
	if err != nil {
		t.Fatal(err)
	}
	if base["diameter.sta_eap_aka"] != "false" || !strings.Contains(text, "{sta_eap_aka, false}") {
		t.Errorf("STa EAP-AKA off: %q", base["diameter.sta_eap_aka"])
	}
	if base["diameter.apps"] != "swm,s6b,swx" || base["aka.network_name"] != "wlan.example" || !strings.Contains(text, "{apps, [swm, s6b, swx]}") {
		t.Errorf("STa off: apps=%q network_name=%q", base["diameter.apps"], base["aka.network_name"])
	}
	// an owner override of the application list and of the hold is merged like the other keys
	o, err := st.ParseOverrides("diameter.apps = swm, swx, sta\ndiameter.sta_peer_hold_ms = 0\n")
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.Merge(text, o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "{apps, [swm, swx, sta]}") || !strings.Contains(got, "{sta_peer_hold_ms, 0}") {
		t.Errorf("merged:\n%s", got)
	}
	if _, err := st.ParseOverrides("diameter.apps = swm, bogus\n"); err == nil {
		t.Error("an unknown application was accepted")
	}
}

func TestStaSiteKeysAreValidated(t *testing.T) {
	for _, c := range []struct {
		k, v string
		ok   bool
	}{{"AAA_STA", "on", true}, {"AAA_STA", "off", true}, {"AAA_STA", "", true}, {"AAA_STA", "yes", false},
		{"STA_EAP_AKA", "on", true}, {"STA_EAP_AKA", "off", true}, {"STA_EAP_AKA", "maybe", false},
		{"STA_ANID", "WLAN", true}, {"STA_ANID", "wlan.mnc001.mcc001.3gppnetwork.org", true}, {"STA_ANID", "WL AN", false}, {"STA_ANID", `WL"AN`, false}} {
		err := validateValue(fieldByKey[c.k], c.v)
		if (err == nil) != c.ok {
			t.Errorf("%s=%q: error %v, want ok=%v", c.k, c.v, err, c.ok)
		}
	}
	if fieldByKey["AAA_STA"].Default != "on" || fieldByKey["STA_ANID"].Default != "WLAN" {
		t.Error("the defaults of AAA_STA and STA_ANID are on and WLAN")
	}
}
