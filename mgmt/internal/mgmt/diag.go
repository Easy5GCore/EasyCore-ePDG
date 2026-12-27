package mgmt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/diag"
	"github.com/Easy5GCore/EasyCore-HA/hostjob"
)

// Diagnostics and the support bundle, from the shared EasyCore-HA diag package, on the same job machinery as the OS
// settings: this process is root, so the jobs run here. The routes and the job shape are the ones the packet core, EasyIMS
// and EasyDNS serve (/api/v1/diag/*, /api/v1/support/bundle), so EasyManager's one Diagnostics page drives all of them.

// diagUnits are the units whose journal and status the diagnostics may read.
var diagUnits = append(append([]string{}, kitUnits...), "docker.service", "containerd.service", "chrony.service", "nftables.service",
	"systemd-networkd.service", "systemd-resolved.service", "ssh.service")

// diagRules are the kit's own redaction rules, added to the shared ones.
var diagRules = []diag.Rule{}

// diagRedactor masks secrets in the bundle and in journal output.
var diagRedactor diag.Redactor = diag.NewRedactor("easycore-epdg", diagRules...)

// diagConfig is the diag Config of this node.
func (c Config) diagConfig() *diag.Config {
	return &diag.Config{
		Product: "easycore-epdg", JobsDir: filepath.Join(c.State, "hostjobs"), Dir: filepath.Join(c.State, "diag"), GID: -1,
		Units: diagUnits, Packages: []string{"docker.io", "docker-ce*", "docker-compose*", "containerd*", "frr*", "chrony", "iproute2"},
		Versions: func(context.Context) map[string]string { return map[string]string{"api": Version} },
		Files: []diag.FileSpec{
			{Path: "/etc/epdg/site.env"}, {Path: "/etc/epdg/ha/*.yaml"}, {Path: "/etc/default/easycore-epdg"},
			{Path: filepath.Join(c.Prefix, "compose*.yml")}, {Path: filepath.Join(c.Prefix, "epdg/epdg.yaml")}, {Path: filepath.Join(c.Prefix, "aaa/aaa.config")},
			{Path: filepath.Join(c.Etc, "api.env")}, {Path: "/etc/frr/frr.conf"}, {Path: "/etc/frr/daemons"}, {Path: "/etc/netplan/*.yaml"},
			{Path: "/etc/chrony/chrony.conf"}, {Path: "/run/epdg/ha/*"},
		},
		DiskPaths: []string{c.State, c.Prefix, "/var/lib/docker", "/var/log"},
		Collectors: []diag.Collector{{Name: "docker-ps.txt", Collect: func(ctx context.Context) ([]byte, error) {
			return dockerPS(ctx, c.DiagExec)
		}}},
		Redactor: diagRedactor, Exec: c.DiagExec,
	}
}

// dockerPS lists the kit's containers.
func dockerPS(ctx context.Context, ex diag.Exec) ([]byte, error) {
	if ex == nil {
		ex = diag.SysExec{}
	}
	res := ex.Run(ctx, []string{"docker", "ps", "-a", "--format", "table {{.Names}}\t{{.Image}}\t{{.Status}}"}, diag.ExecOpts{MaxOut: 64 << 10})
	if res.Err != nil && len(res.Out) == 0 {
		return nil, res.Err
	}
	return res.Out, nil
}

// diagJob is a diagnostics job, in the shape of the other products' DiagJob.
func diagJob(j *hostjob.Job) map[string]any {
	v := map[string]any{"job_id": j.Request.ID, "kind": j.Request.Kind, "state": string(j.State.Status), "step": j.State.Step,
		"progress": j.State.Progress, "created": j.Request.Created,
		"actor": map[string]any{"type": j.Request.Actor.Type, "id": j.Request.Actor.ID, "via": j.Request.Actor.Via}}
	if j.State.Error != "" {
		v["error"] = j.State.Error
	}
	if j.State.Started != nil {
		v["started"] = j.State.Started
	}
	if j.State.Finished != nil {
		v["finished"] = j.State.Finished
	}
	if len(j.State.Result) > 0 {
		var r map[string]any
		if json.Unmarshal(j.State.Result, &r) == nil {
			v["result"] = r
		}
	}
	if j.State.Status == hostjob.Succeeded {
		switch j.Request.Kind {
		case diag.KindCapture:
			v["download"] = "/api/v1/diag/captures/" + j.Request.ID
		case diag.KindBundle:
			v["download"] = "/api/v1/support/bundle/" + j.Request.ID
		}
	}
	return v
}

type diagRoute struct {
	pat, tool, kind, action string
	wait                    time.Duration
}

var diagTools = []diagRoute{
	{"POST /api/v1/diag/ping", "ping", diag.KindPing, "diag.ping", diagWait},
	{"POST /api/v1/diag/traceroute", "traceroute", diag.KindTraceroute, "diag.traceroute", diagWait},
	{"POST /api/v1/diag/dig", "dig", diag.KindDig, "diag.dig", diagWait},
	{"POST /api/v1/diag/port", "port", diag.KindPort, "diag.port", diagWait},
	{"POST /api/v1/diag/dump", "dump", diag.KindDump, "diag.dump", diagWait},
	{"POST /api/v1/diag/sockets", "sockets", diag.KindSockets, "diag.sockets", diagWait},
	{"POST /api/v1/diag/journal", "journal", diag.KindJournal, "diag.journal", diagWait},
	{"POST /api/v1/diag/capture", "capture", diag.KindCapture, "diag.capture", 2 * time.Second},
	{"POST /api/v1/support/bundle", "bundle", diag.KindBundle, "support.bundle", 2 * time.Second},
}

// diagWait is how long a quick tool's request waits for its result before it answers 202.
const diagWait = 25 * time.Second

func (s *Server) diagRoutes(m *http.ServeMux, own func(func(http.ResponseWriter, *http.Request, *Owner)) http.HandlerFunc) {
	for _, t := range diagTools {
		m.HandleFunc(t.pat, own(s.diagRun(t)))
	}
	m.HandleFunc("GET /api/v1/diag", own(s.diagCatalog))
	m.HandleFunc("GET /api/v1/diag/jobs", own(s.diagJobs))
	m.HandleFunc("GET /api/v1/diag/jobs/{id}", own(s.diagJobGet))
	m.HandleFunc("POST /api/v1/diag/jobs/{id}/cancel", own(s.diagCancel))
	m.HandleFunc("GET /api/v1/diag/captures/{id}", own(s.diagFile("capture", "diag.capture.download")))
	m.HandleFunc("DELETE /api/v1/diag/captures/{id}", own(s.diagPurge("capture", "diag.capture.delete")))
	m.HandleFunc("GET /api/v1/support/bundle/{id}", own(s.diagFile("bundle", "support.bundle.download")))
	m.HandleFunc("DELETE /api/v1/support/bundle/{id}", own(s.diagPurge("bundle", "support.bundle.delete")))
}

func (s *Server) diagErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, hostjob.ErrConflict), errors.Is(err, hostjob.ErrBusy):
		s.problem(w, 409, "diag.busy", "this tool is already running on this node (a capture runs one at a time): wait for it, see GET /api/v1/diag/jobs")
	case errors.Is(err, hostjob.ErrInvalid), errors.Is(err, hostjob.ErrUnknownKind):
		s.problem(w, 422, "diag.invalid", err.Error())
	case errors.Is(err, hostjob.ErrNotFound):
		s.problem(w, 404, "diag.no_job", "there is no such diagnostics job")
	case errors.Is(err, diag.ErrNoFile):
		s.problem(w, 404, "diag.no_file", err.Error())
	case errors.Is(err, hostjob.ErrState), errors.Is(err, hostjob.ErrNotCancelable), errors.Is(err, hostjob.ErrExpired):
		s.problem(w, 409, "diag.job_state", err.Error())
	default:
		s.fail(w, err)
	}
}

func (s *Server) diagMgr() *diag.Manager { return s.os.diag }

func (s *Server) diagAudit(r *http.Request, action, target string, err error, detail map[string]any) {
	res := "success"
	if err != nil {
		res = "failure"
	}
	s.audit.Write(AuditEntry{Action: action, Target: target, Result: res, Remote: clientIP(r), Detail: detail})
}

// diagRun queues one tool and waits for its result.
func (s *Server) diagRun(t diagRoute) func(http.ResponseWriter, *http.Request, *Owner) {
	return func(w http.ResponseWriter, r *http.Request, _ *Owner) {
		body, err := io.ReadAll(io.LimitReader(r.Body, hostjob.MaxArgsBytes+1))
		if err != nil || len(body) > hostjob.MaxArgsBytes {
			s.problem(w, 422, "diag.invalid", "the request body is unreadable or too large")
			return
		}
		if len(body) == 0 {
			body = []byte("{}")
		}
		m := s.diagMgr()
		j, err := m.Submit(r.Context(), t.kind, json.RawMessage(body), hostjob.Actor{Type: "user", ID: "owner", Via: "api"}, r.Header.Get("Idempotency-Key"))
		detail := map[string]any{"args": json.RawMessage(body)}
		if err == nil {
			detail["job_id"] = j.Request.ID
			ctx, cancel := context.WithTimeout(r.Context(), t.wait)
			defer cancel()
			if cur, werr := m.Wait(ctx, j.Request.ID, 50*time.Millisecond); cur != nil && (werr == nil || errors.Is(werr, context.DeadlineExceeded)) {
				j = cur
			}
		}
		s.diagAudit(r, t.action, t.tool, err, detail)
		if err != nil {
			s.diagErr(w, err)
			return
		}
		code := 200
		if !j.State.Status.Terminal() {
			code = 202
		}
		s.json(w, code, diagJob(j))
	}
}

func (s *Server) diagCatalog(w http.ResponseWriter, _ *http.Request, _ *Owner) {
	s.json(w, 200, s.diagMgr().Catalog())
}

func (s *Server) diagJobs(w http.ResponseWriter, _ *http.Request, _ *Owner) {
	js, err := s.diagMgr().Recent(30)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := make([]map[string]any, 0, len(js))
	for i := range js {
		out = append(out, diagJob(&js[i]))
	}
	s.json(w, 200, out)
}

func (s *Server) diagJobGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	id := r.PathValue("id")
	if !hostjob.ValidID(id) {
		s.diagErr(w, hostjob.ErrNotFound)
		return
	}
	j, err := s.diagMgr().Job(id)
	if err != nil {
		s.diagErr(w, err)
		return
	}
	s.json(w, 200, diagJob(j))
}

func (s *Server) diagCancel(w http.ResponseWriter, r *http.Request, _ *Owner) {
	id := r.PathValue("id")
	m := s.diagMgr()
	var j *hostjob.Job
	var err error
	if hostjob.ValidID(id) {
		j, err = m.Job(id)
	} else {
		err = hostjob.ErrNotFound
	}
	if err == nil && j.State.Status != hostjob.Queued {
		err = fmt.Errorf("%w: the job is %s; only a queued job is canceled", hostjob.ErrState, j.State.Status)
	}
	if err == nil {
		err = m.Act(id, hostjob.ActCancel, hostjob.Actor{Type: "user", ID: "owner", Via: "api"})
	}
	if err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		if w2, _ := m.Wait(ctx, id, 50*time.Millisecond); w2 != nil {
			j = w2
		}
	}
	s.diagAudit(r, "diag.cancel", id, err, nil)
	if err != nil {
		s.diagErr(w, err)
		return
	}
	s.json(w, 200, diagJob(j))
}

// diagFile streams a capture or a bundle and audits the download.
func (s *Server) diagFile(want, action string) func(http.ResponseWriter, *http.Request, *Owner) {
	return func(w http.ResponseWriter, r *http.Request, _ *Owner) {
		id := r.PathValue("id")
		f, err := s.diagMgr().Open(id)
		if err == nil && f.Kind != want {
			err = hostjob.ErrNotFound
		}
		s.diagAudit(r, action, id, err, nil)
		if err != nil {
			s.diagErr(w, err)
			return
		}
		fh, err := os.Open(f.Path)
		if err != nil {
			s.diagErr(w, fmt.Errorf("%w: %v", diag.ErrNoFile, err))
			return
		}
		defer fh.Close()
		w.Header().Set("Content-Type", f.ContentType)
		w.Header().Set("Content-Disposition", `attachment; filename="`+f.Name+`"`)
		w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.Copy(w, fh)
	}
}

// diagPurge queues the removal of a capture or a bundle.
func (s *Server) diagPurge(kind, action string) func(http.ResponseWriter, *http.Request, *Owner) {
	return func(w http.ResponseWriter, r *http.Request, _ *Owner) {
		id := r.PathValue("id")
		if !hostjob.ValidID(id) {
			s.diagErr(w, hostjob.ErrNotFound)
			return
		}
		m := s.diagMgr()
		j, err := m.Submit(r.Context(), diag.KindPurge, diag.PurgeArgs{Kind: kind, ID: id}, hostjob.Actor{Type: "user", ID: "owner", Via: "api"}, "")
		if err == nil {
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			if cur, _ := m.Wait(ctx, j.Request.ID, 50*time.Millisecond); cur != nil {
				j = cur
			}
		}
		s.diagAudit(r, action, id, err, nil)
		if err != nil {
			s.diagErr(w, err)
			return
		}
		s.json(w, 202, diagJob(j))
	}
}
