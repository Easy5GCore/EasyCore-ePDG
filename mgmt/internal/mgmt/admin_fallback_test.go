package mgmt

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// A daemon started before the move answers only on the service address: the management API follows it there, and
// goes back to the loopback address once the new daemon answers.
func TestAdminResolveFallsBackToTheServiceAddress(t *testing.T) {
	var hits atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	// the "old daemon": 127.0.0.2 plays the service address
	old := httptest.NewUnstartedServer(h)
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("no 127.0.0.2:", err)
	}
	old.Listener = ln
	old.Start()
	defer old.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	e := newEnv(t)
	now := time.Now()
	e.s.cfg.Now = func() time.Time { return now }
	if err := os.WriteFile(filepath.Join(filepath.Dir(e.s.cfg.Site), "epdg.overrides.yaml"), []byte("api:\n  listen_port: "+port+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if hp := e.s.adminResolve(ctx, "127.0.0.2"); hp != "127.0.0.2:"+port {
		t.Fatalf("with only the old daemon: %s", hp)
	}
	// remembered: no new probe inside the cache time
	n := hits.Load()
	if hp := e.s.adminResolve(ctx, "127.0.0.2"); hp != "127.0.0.2:"+port || hits.Load() != n {
		t.Fatalf("cache: %s, %d probes more", hp, hits.Load()-n)
	}
	// the new daemon starts on the loopback address
	nw := httptest.NewUnstartedServer(h)
	l2, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Skip("port taken:", err)
	}
	nw.Listener = l2
	nw.Start()
	defer nw.Close()
	now = now.Add(adminCacheTTL + time.Second)
	if hp := e.s.adminResolve(ctx, "127.0.0.2"); hp != "127.0.0.1:"+port {
		t.Fatalf("with the new daemon: %s", hp)
	}
	// neither answers: the configured address is named in the error
	nw.Close()
	old.Close()
	now = now.Add(adminCacheTTL + time.Second)
	if hp := e.s.adminResolve(ctx, "127.0.0.2"); hp != "127.0.0.1:"+port {
		t.Fatalf("nothing answers: %s", hp)
	}
}
