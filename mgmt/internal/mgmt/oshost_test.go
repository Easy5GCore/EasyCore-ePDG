package mgmt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob/hostjobtest"
)

// memHost is an in-memory osHost: files, and commands that are recorded and answered from a table.
type memHost struct {
	mu    sync.Mutex
	files map[string][]byte
	modes map[string]os.FileMode
	cmds  []string
	// answers maps a command prefix ("systemctl is-active ssh.socket") to its output; fails to an error text.
	answers map[string]string
	fails   map[string]string
}

func newMemHost() *memHost {
	return &memHost{files: map[string][]byte{}, modes: map[string]os.FileMode{}, answers: map[string]string{}, fails: map[string]string{}}
}

func (m *memHost) put(p, c string) { m.files[p] = []byte(c); m.modes[p] = 0o644 }

func (m *memHost) ReadFile(p string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[p]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
	}
	return append([]byte(nil), b...), nil
}
func (m *memHost) Stat(p string) (os.FileMode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.files[p]; !ok {
		return 0, fs.ErrNotExist
	}
	return m.modes[p], nil
}
func (m *memHost) WriteFile(p string, d []byte, mode os.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[p], m.modes[p] = append([]byte(nil), d...), mode
	return nil
}
func (m *memHost) Remove(p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.files, p)
	delete(m.modes, p)
	return nil
}
func (m *memHost) Rename(a, b string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.files[a]
	if !ok {
		return fs.ErrNotExist
	}
	m.files[b], m.modes[b] = d, m.modes[a]
	delete(m.files, a)
	delete(m.modes, a)
	return nil
}
func (m *memHost) Run(_ context.Context, argv []string, _ string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	line := strings.Join(argv, " ")
	m.cmds = append(m.cmds, line)
	best := ""
	for k := range m.fails {
		if strings.HasPrefix(line, k) && len(k) > len(best) {
			best = k
		}
	}
	if best != "" {
		return m.fails[best], errors.New(argv[0] + ": failed")
	}
	for k, v := range m.answers {
		if strings.HasPrefix(line, k) {
			return v, nil
		}
	}
	return "", nil
}

func (m *memHost) ran(prefix string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.cmds {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func (m *memHost) text(p string) string { b, _ := m.ReadFile(p); return string(b) }

func (m *memHost) names() []string {
	var o []string
	for k := range m.files {
		o = append(o, k)
	}
	sort.Strings(o)
	return o
}

// osTest is a server whose OS settings run against fakes.
type osTest struct {
	*env
	h   *memHost
	clk *hostjobtest.Clock
	sd  *hostjobtest.Systemd
	fsy *hostjobtest.MemFS
	tok string
	// apiEnv is the in-memory api.env
	apiEnv string
}

const testNetplan = `# This file is generated from information provided by the datasource.
network:
    version: 2
    ethernets:
        ens18:
            addresses:
            - 192.0.2.10/24
            nameservers:
                addresses:
                - 198.51.100.53
                - 198.51.100.54
                search:
                - lab.example
            routes:
            -   to: default
                via: 192.0.2.1
`

func newOSTest(t *testing.T) *osTest {
	t.Helper()
	e := newEnv(t)
	tok := e.claim(t)
	h := newMemHost()
	h.put(PathNetplan, testNetplan)
	h.put("/etc/hostname", "epdg-a\n")
	h.put("/etc/hosts", "127.0.0.1 localhost\n127.0.1.1 epdg-a\n203.0.113.77 peer.lab.example peer\n")
	h.answers["ip -o link show"] = "2: ens18: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\\    link/ether 02:00:5e:00:53:01 brd ff:ff:ff:ff:ff:ff\n"
	h.put("/usr/share/zoneinfo/Europe/Berlin", "x")
	apiEnv := filepath.Join(e.s.cfg.Etc, "api.env")
	h.put(apiEnv, "EPDG_API_LISTEN=192.0.2.10:8443\nEPDG_KIT=/opt/kit\n")
	clk := hostjobtest.NewClock(time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC))
	sd := hostjobtest.NewSystemd(clk)
	fsy := hostjobtest.NewMemFS()
	e.s.cfg.Listen = "192.0.2.10:8443"
	e.s.cfg.Now = clk.Now
	e.s.initOS(h, fsy, sd, clk)
	return &osTest{env: e, h: h, clk: clk, sd: sd, fsy: fsy, tok: tok, apiEnv: apiEnv}
}

// on makes a request that arrived on the given local address.
func (o *osTest) on(t *testing.T, local, method, path string, body any) (int, map[string]any, string) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Authorization", "Bearer "+o.tok)
	req.RemoteAddr = "127.0.0.1:50000"
	req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, net.Addr(&net.TCPAddr{IP: net.ParseIP(local), Port: 8443})))
	rec := httptest.NewRecorder()
	o.s.Handler().ServeHTTP(rec, req)
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m, rec.Body.String()
}

func (o *osTest) call(t *testing.T, method, path string, body any) (int, map[string]any, string) {
	return o.on(t, "192.0.2.10", method, path, body)
}

// timeout lets the confirm window pass and runs what the revert timer would: easycore-epdg-api hostjob revert ID.
func (o *osTest) timeout(t *testing.T) {
	t.Helper()
	o.clk.Advance(121 * time.Second)
	due := o.sd.Due()
	if len(due) == 0 {
		t.Fatal("no revert timer was armed")
	}
	for _, u := range due {
		if u.Argv[len(u.Argv)-2] != "revert" || u.Argv[len(u.Argv)-3] != "hostjob" {
			t.Fatalf("the timer runs %v", u.Argv)
		}
		// a fresh process: new executor from the same files
		p := newOSJobs(o.s.cfg, o.h, o.fsy, o.sd, o.clk)
		if err := p.ex.Revert(context.Background(), u.Argv[len(u.Argv)-1]); err != nil {
			t.Fatalf("revert: %v", err)
		}
	}
}

func jobState(t *testing.T, o *osTest, id string) string {
	t.Helper()
	_, m, raw := o.call(t, "GET", "/api/v1/jobs/"+id, nil)
	s, _ := m["state"].(string)
	if s == "" {
		t.Fatalf("job %s: %s", id, raw)
	}
	return s
}

// PathSSHDForTest is oscfgx.PathSSHD.
const PathSSHDForTest = "/etc/ssh/sshd_config.d/50-easycore.conf"

func context_WithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// httptestDo makes a request from the given remote address with the owner token and returns the status.
func httptestDo(o *osTest, remote, method, path string, body any) int {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+o.tok)
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	o.s.Handler().ServeHTTP(rec, req)
	return rec.Code
}
