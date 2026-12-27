package mgmt

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/diag"
	"github.com/Easy5GCore/EasyCore-HA/hostjob"
	"github.com/Easy5GCore/EasyCore-HA/oscfg"
)

// osJobs is the OS settings' job machinery: the closed registry, the executor (this process is root, so the API runs
// the jobs itself) and the submitter. The job files live under <State>/hostjobs, so a job outlives a restart of the API;
// the revert timer and the boot guard run the same executor from the command line (easycore-epdg-api hostjob).
type osJobs struct {
	env   *kindEnv
	reg   *hostjob.Registry
	ex    *hostjob.Executor
	sub   *hostjob.Submitter
	store *hostjob.Store
	diag  *diag.Manager
}

// binPath is the API binary the revert timer and the detached units run.
func (c Config) binPath() string {
	if c.Bin != "" {
		return c.Bin
	}
	return "/usr/local/bin/easycore-epdg-api"
}

func newOSJobs(cfg Config, h osHost, fsys hostjob.FS, sd hostjob.Systemd, clk hostjob.Clock) *osJobs {
	env := &kindEnv{cfg: cfg, h: h, now: clk.Now, diag: cfg.diagConfig()}
	reg := newRegistry(env)
	dir := filepath.Join(cfg.State, "hostjobs")
	_ = fsys.MkdirAll(dir, 0o700)
	st := &hostjob.Store{FS: fsys, Dir: dir}
	o := &osJobs{env: env, reg: reg, store: st,
		ex: &hostjob.Executor{Product: "easycore-epdg", Store: st, Registry: reg, Systemd: sd, Clock: clk,
			Command: []string{cfg.binPath(), "hostjob"}, AuditPath: filepath.Join(cfg.State, "hostjobs.jsonl")},
		sub: &hostjob.Submitter{Store: st, Registry: reg, Clock: clk}}
	// The diagnostics' manager shares the registry and the job files; this process is root, so it starts the jobs itself.
	o.diag = &diag.Manager{Cfg: env.diag, Registry: reg, FS: fsys, Kick: func(_ context.Context, id string) error {
		go func() { _ = o.ex.Dispatch(context.Background(), id) }()
		return nil
	}}
	return o
}

// initOS wires the OS settings into the server (tests replace the host, file system, systemd and clock).
func (s *Server) initOS(h osHost, fsys hostjob.FS, sd hostjob.Systemd, clk hostjob.Clock) {
	s.host = h
	s.os = newOSJobs(s.cfg, h, fsys, sd, clk)
	s.lmKick = make(chan struct{}, 1)
}

// HostJobCLI is "easycore-epdg-api hostjob ...": the revert timer's, the detached units' and the boot guard's entry.
func HostJobCLI(ctx context.Context, cfg Config, args []string, out io.Writer) int {
	cfg = cfg.Defaults()
	o := newOSJobs(cfg, realHost{}, hostjob.OSFS{}, hostjob.ExecSystemd{}, hostjob.SystemClock{})
	return hostjob.RunCLI(ctx, o.ex, args, out)
}

// run submits a job and dispatches it in the background (the work must not stop when the caller hangs up: a network
// change can cut the caller's own connection), then waits until the job is done, awaits its confirm, or runs in its
// own unit, or the wait ends.
func (o *osJobs) run(kind string, args any, actor string, wait time.Duration) (*hostjob.Job, error) {
	j, _, err := o.sub.Submit(hostjob.Submission{Kind: kind, Args: args, Actor: hostjob.Actor{Type: "user", ID: actor, Via: "api"}})
	if err != nil {
		return nil, err
	}
	id := j.Request.ID
	go func() { _ = o.ex.Dispatch(context.Background(), id) }()
	deadline := time.Now().Add(wait)
	for {
		cur, err := o.store.Job(id)
		if err == nil {
			st := cur.State
			if st.Status.Terminal() || st.Status == hostjob.AwaitingConfirm || (st.Status == hostjob.Running && st.Unit != "") {
				return cur, nil
			}
			j = cur
		}
		if time.Now().After(deadline) {
			return j, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// pending returns the job of the kind that waits for a confirm.
func (o *osJobs) pending(kind string) *hostjob.Job {
	all, _ := o.store.NonTerminal()
	for i := range all {
		if all[i].Request.Kind == kind && all[i].State.Status == hostjob.AwaitingConfirm {
			return &all[i]
		}
	}
	return nil
}

// jobView is a hostjob job in the shape of GET /api/v1/jobs/{id}.
func jobView(j hostjob.Job) map[string]any {
	state := string(j.State.Status)
	switch j.State.Status {
	case hostjob.Succeeded:
		state = JobDone
	}
	v := map[string]any{"id": j.Request.ID, "kind": j.Request.Kind, "title": j.Request.Kind, "state": state, "created": j.Request.Created,
		"log": j.State.LogTail, "step": j.State.Step, "progress": j.State.Progress}
	if j.State.Started != nil {
		v["started"] = j.State.Started
	}
	if j.State.Finished != nil {
		v["ended"] = j.State.Finished
	}
	if j.State.ConfirmDeadline != nil {
		v["confirm_deadline"] = j.State.ConfirmDeadline
	}
	if j.State.Error != "" {
		v["error"] = j.State.Error
	}
	if len(j.State.Result) > 0 {
		v["result"] = j.State.Result
	}
	return v
}

func (o *osJobs) views() []map[string]any {
	all, _ := o.store.List()
	out := make([]map[string]any, 0, len(all))
	for i := len(all) - 1; i >= 0 && len(out) < 100; i-- {
		v := jobView(all[i])
		v["log"] = nil
		out = append(out, v)
	}
	return out
}

// ---- the management change's window

// mgmtWindow rebuilds the confirm window of a pending management job from its files, so it survives a restart.
func (s *Server) mgmtWindow(j *hostjob.Job) (*oscfg.Window, mgmtArgs, error) {
	a, err := hostjob.DecodeArgs[mgmtArgs](j.Request.Args)
	if err != nil {
		return nil, a, err
	}
	c, err := oscfg.PlanChange(a.Old, a.New)
	if err != nil {
		return nil, a, err
	}
	d := time.Duration(a.Window) * time.Second
	if d <= 0 {
		d = oscfg.DefaultConfirmWindow
	}
	dl := j.State.Started
	end := time.Time{}
	if j.State.ConfirmDeadline != nil {
		end = *j.State.ConfirmDeadline
	} else if dl != nil {
		end = dl.Add(d)
	}
	return oscfg.OpenWindow(c, end.Add(-d), d), a, nil
}

// envListen is the listen address api.env names now (the one a restart would use).
func (s *Server) envListen() string {
	b, err := s.host.ReadFile(filepath.Join(s.cfg.Etc, "api.env"))
	if err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "EPDG_API_LISTEN="); ok && v != "" {
				return strings.Trim(v, `"'`)
			}
		}
	}
	return s.cfg.Listen
}

// desiredListen is every address the API must be bound to now: while a management change waits for its confirm, the
// old and the new address; otherwise the one api.env names.
func (s *Server) desiredListen() []string {
	base := s.envListen()
	if s.os == nil {
		return []string{base}
	}
	j := s.os.pending(KindMgmt)
	if j == nil {
		return []string{base}
	}
	w, a, err := s.mgmtWindow(j)
	if err != nil {
		return []string{base}
	}
	set := map[string]bool{a.ListenOld: true, a.ListenNew: true}
	_, port, _, _ := listenHostPort(a.ListenNew)
	pn := 0
	_, _ = fmt.Sscanf(port, "%d", &pn)
	for _, l := range oscfg.ListenAddrs(w.Listen(s.cfg.Now()), pn) {
		if _, err := netip.ParseAddrPort(l); err == nil {
			set[l] = true
		}
	}
	out := make([]string, 0, len(set))
	for l := range set {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

func (s *Server) kickListeners() {
	select {
	case s.lmKick <- struct{}{}:
	default:
	}
}

// serveListeners keeps one TLS listener per desired address (IP_FREEBIND, so an address that networkd has not
// configured yet, or no longer configures, still binds) until ctx ends.
func (s *Server) serveListeners(ctx context.Context, tlsCfg *tls.Config) error {
	var mu sync.Mutex
	servers := map[string]*http.Server{}
	stop := func(a string) {
		if srv := servers[a]; srv != nil {
			delete(servers, a)
			go func() {
				c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(c)
			}()
		}
	}
	sync1 := func(first bool) error {
		mu.Lock()
		defer mu.Unlock()
		want := map[string]bool{}
		for _, a := range s.desiredListen() {
			want[a] = true
			if servers[a] != nil {
				continue
			}
			ln, err := oscfg.ListenFreebind(ctx, a)
			if err != nil {
				if first {
					return err
				}
				s.log.Warn("cannot listen", "addr", a, "err", err)
				continue
			}
			srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, TLSConfig: tlsCfg}
			servers[a] = srv
			s.log.Info("easycore-epdg-api listening", "addr", a, "version", Version)
			go func() {
				if err := srv.Serve(tls.NewListener(ln, tlsCfg)); err != nil && !errors.Is(err, http.ErrServerClosed) {
					s.log.Warn("listener stopped", "addr", a, "err", err)
				}
			}()
		}
		for a := range servers {
			if !want[a] {
				s.log.Info("easycore-epdg-api stops listening", "addr", a)
				stop(a)
			}
		}
		return nil
	}
	if err := sync1(true); err != nil {
		return err
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			mu.Lock()
			for a := range servers {
				stop(a)
			}
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
			return nil
		case <-t.C:
		case <-s.lmKick:
		}
		_ = sync1(false)
	}
}

// reconcileLoop settles what a crash left behind: a pending change whose timer is gone is reverted, and queued jobs start.
func (s *Server) reconcileLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		_, _ = s.os.ex.Reconcile(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// localAddr is the address the request arrived on (the server side of the connection).
func localAddr(r *http.Request) (netip.Addr, bool) {
	a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || a == nil {
		return netip.Addr{}, false
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}
