package mgmt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/syslog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Job states.
const (
	JobQueued  = "queued"
	JobRunning = "running"
	JobDone    = "done"
	JobFailed  = "failed"
)

const (
	maxLogLines = 400
	maxJobs     = 100
)

// Job is one operation. Writes run one at a time, as jobs.
type Job struct {
	ID      string         `json:"id"`
	Kind    string         `json:"kind"`
	Title   string         `json:"title"`
	State   string         `json:"state"`
	Created time.Time      `json:"created"`
	Started *time.Time     `json:"started,omitempty"`
	Ended   *time.Time     `json:"ended,omitempty"`
	Error   string         `json:"error,omitempty"`
	Result  map[string]any `json:"result,omitempty"`
	Log     []string       `json:"log"`
	run     func(ctx context.Context, j *JobCtx) error
}

// JobCtx is what a running job writes to.
type JobCtx struct {
	m *Jobs
	j *Job
}

// Write implements io.Writer: output lines go to the job's log tail.
func (c *JobCtx) Write(p []byte) (int, error) {
	for _, l := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		c.Logf("%s", l)
	}
	return len(p), nil
}

// Logf adds a line to the log tail.
func (c *JobCtx) Logf(f string, a ...any) {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	line := fmt.Sprintf(f, a...)
	c.j.Log = append(c.j.Log, line)
	if len(c.j.Log) > maxLogLines {
		c.j.Log = c.j.Log[len(c.j.Log)-maxLogLines:]
	}
	if strings.HasPrefix(line, "== ") {
		c.m.saveLocked(c.j) // a step marker: the file shows how far the job got if the API dies here
	}
}

// SetResult sets a key of the job's result.
func (c *JobCtx) SetResult(k string, v any) {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	if c.j.Result == nil {
		c.j.Result = map[string]any{}
	}
	c.j.Result[k] = v
	c.m.saveLocked(c.j)
}

// ErrBusy: the queue is full.
var ErrBusy = errors.New("too many operations are waiting: try again when the running ones finish")

// Jobs is the serialised job queue.
type Jobs struct {
	mu    sync.Mutex
	byID  map[string]*Job
	order []string
	queue chan *Job
	seq   int
	now   func() time.Time
	audit *Audit
	// opMu is held by every write, running as a job or inline (RunSync).
	opMu sync.Mutex
	// dir keeps one file per job (empty: memory only), so the jobs outlive an API restart.
	dir string
}

// ErrInterrupted is the error a job gets when the API restarted while it ran.
const ErrInterrupted = "the API restarted while this job ran, so its result is unknown: check the node (GET /api/v1/status, /api/v1/ha) and run it again if it did not finish"

// NewJobs starts the worker. dir (when not empty) keeps the jobs on disk: the last maxJobs are read back, and one
// that was queued or running when the API stopped is marked failed (ErrInterrupted), because nothing resumes it.
func NewJobs(now func() time.Time, a *Audit, dir string) *Jobs {
	m := &Jobs{byID: map[string]*Job{}, queue: make(chan *Job, 16), now: now, audit: a, dir: dir}
	m.load()
	go func() {
		for j := range m.queue {
			m.exec(j)
		}
	}()
	return m
}

func (m *Jobs) exec(j *Job) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	t := m.now().UTC()
	j.State, j.Started = JobRunning, &t
	m.saveLocked(j)
	m.mu.Unlock()
	err := j.run(context.Background(), &JobCtx{m: m, j: j})
	m.mu.Lock()
	e := m.now().UTC()
	j.Ended = &e
	if err != nil {
		j.State, j.Error = JobFailed, err.Error()
	} else {
		j.State = JobDone
	}
	res := "ok"
	if j.Error != "" {
		res = "failed: " + j.Error
	}
	m.saveLocked(j)
	m.mu.Unlock()
	m.audit.Write(AuditEntry{Action: j.Kind + ".done", Target: j.ID, Result: res})
}

// Submit queues a job.
func (m *Jobs) Submit(kind, title string, run func(ctx context.Context, j *JobCtx) error) (*Job, error) {
	m.mu.Lock()
	m.seq++
	j := &Job{ID: fmt.Sprintf("%d-%d", m.now().Unix(), m.seq), Kind: kind, Title: title, State: JobQueued, Created: m.now().UTC(), Log: []string{}, run: run}
	m.byID[j.ID] = j
	m.order = append(m.order, j.ID)
	if len(m.order) > maxJobs {
		m.dropLocked(m.order[0])
		m.order = m.order[1:]
	}
	m.saveLocked(j)
	m.mu.Unlock()
	select {
	case m.queue <- j:
		return j, nil
	default:
		m.mu.Lock()
		j.State, j.Error = JobFailed, ErrBusy.Error()
		m.saveLocked(j)
		m.mu.Unlock()
		return nil, ErrBusy
	}
}

// RunSync runs f now, one write at a time with the jobs.
func (m *Jobs) RunSync(f func() error) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return f()
}

// Get returns a copy of a job.
func (m *Jobs) Get(id string) (Job, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.byID[id]
	if !ok {
		return Job{}, false
	}
	c := *j
	c.Log = append([]string{}, j.Log...)
	c.Result = copyResult(j.Result) // the answer encoder fixes empty lists in place: never on the running job's map
	return c, true
}

// List returns the jobs, newest first, without their logs.
func (m *Jobs) List() []Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Job, 0, len(m.order))
	for i := len(m.order) - 1; i >= 0; i-- {
		c := *m.byID[m.order[i]]
		c.Log = nil
		c.Result = copyResult(c.Result)
		out = append(out, c)
	}
	return out
}

// AuditEntry is one line of the audit log. It never carries a secret: the
// callers put names, ids and results here, never tokens, codes or passphrases.
type AuditEntry struct {
	Time   time.Time      `json:"time"`
	Actor  string         `json:"actor"`
	Action string         `json:"action"`
	Target string         `json:"target,omitempty"`
	Result string         `json:"result"`
	Remote string         `json:"remote,omitempty"`
	Detail map[string]any `json:"detail,omitempty"`
}

// Audit writes the local JSONL log and syslog.
type Audit struct {
	mu   sync.Mutex
	path string
	now  func() time.Time
	sl   *syslog.Writer
}

// NewAudit opens the log (the file is made on the first write).
func NewAudit(path string, now func() time.Time) *Audit {
	a := &Audit{path: path, now: now}
	if sl, err := syslog.New(syslog.LOG_INFO|syslog.LOG_AUTHPRIV, "easycore-epdg-api"); err == nil {
		a.sl = sl
	}
	return a
}

// Write appends an entry.
func (a *Audit) Write(e AuditEntry) {
	if a == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = a.now().UTC()
	}
	if e.Actor == "" {
		e.Actor = "owner"
	}
	b, _ := json.Marshal(e)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.path != "" {
		if err := os.MkdirAll(filepath.Dir(a.path), 0o755); err == nil {
			if f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				_, _ = f.Write(append(b, '\n'))
				f.Close()
			}
		}
	}
	if a.sl != nil {
		_ = a.sl.Info(string(b))
	}
}

// ---- the job files

func (m *Jobs) file(id string) string { return filepath.Join(m.dir, id+".json") }

// saveLocked writes the job's file (m.mu is held). A job file never holds a secret: the logs are the scripts' own
// output, which never prints a key, and the results are ids and names.
func (m *Jobs) saveLocked(j *Job) {
	if m.dir == "" {
		return
	}
	c := *j
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	_ = writeFile(m.file(j.ID), b, 0o600)
}

func (m *Jobs) dropLocked(id string) {
	delete(m.byID, id)
	if m.dir != "" {
		_ = os.Remove(m.file(id))
	}
}

// load reads the job files back.
func (m *Jobs) load() {
	if m.dir == "" {
		return
	}
	files, _ := filepath.Glob(filepath.Join(m.dir, "*.json"))
	var all []*Job
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var j Job
		if json.Unmarshal(b, &j) != nil || j.ID == "" {
			_ = os.Remove(f)
			continue
		}
		if j.Log == nil {
			j.Log = []string{}
		}
		all = append(all, &j)
	}
	sort.Slice(all, func(a, b int) bool {
		if !all[a].Created.Equal(all[b].Created) {
			return all[a].Created.Before(all[b].Created)
		}
		return all[a].ID < all[b].ID
	})
	for _, j := range all {
		if i := strings.LastIndexByte(j.ID, '-'); i >= 0 {
			if n, err := strconv.Atoi(j.ID[i+1:]); err == nil && n > m.seq {
				m.seq = n
			}
		}
		if j.State == JobQueued || j.State == JobRunning {
			e := m.now().UTC()
			j.State, j.Error, j.Ended = JobFailed, ErrInterrupted, &e
			m.saveLocked(j)
		}
		m.byID[j.ID] = j
		m.order = append(m.order, j.ID)
	}
	for len(m.order) > maxJobs {
		m.dropLocked(m.order[0])
		m.order = m.order[1:]
	}
}

func copyResult(r map[string]any) map[string]any {
	if r == nil {
		return nil
	}
	c := make(map[string]any, len(r))
	for k, v := range r {
		c[k] = v
	}
	return c
}
