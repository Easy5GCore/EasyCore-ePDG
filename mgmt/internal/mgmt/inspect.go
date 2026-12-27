package mgmt

// Mock restore: unpack a backup into a private stage, then compare every file in it with the live file it would be
// restored over, without writing to the host's live state. See deploy/restore.sh for what a restore does and keeps.

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"filippo.io/age"
)

const (
	inspectTTL      = 30 * time.Minute
	inspectMaxStage = 2
	inspectTextCap  = 1 << 20 // text shown per side
	inspectMaxFiles = 20000
)

var stageRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

type inspectStage struct {
	id      string
	dir     string
	expires time.Time
	key     []byte
	man     backupManifest
}

type backupManifest struct {
	Format   int    `json:"format"`
	SiteFile string `json:"site_file"`
	Files    []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

type inspectMgr struct {
	mu      sync.Mutex
	stages  map[string]*inspectStage
	pending int
	ticking bool
}

// inspectRoots are the places stages are made: tmpfs first, then the kit's state directory.
func (s *Server) inspectRoots() []string {
	if s.cfg.InspectDir != "" {
		return []string{s.cfg.InspectDir, filepath.Join(s.cfg.State, "inspect")}
	}
	return []string{"/run/easycore-epdg-api/inspect", filepath.Join(s.cfg.State, "inspect")}
}

// inspectCleanup removes stages a previous run left behind.
func (s *Server) inspectCleanup() {
	for _, r := range s.inspectRoots() {
		if ents, err := os.ReadDir(r); err == nil {
			for _, e := range ents {
				_ = os.RemoveAll(filepath.Join(r, e.Name()))
			}
		}
	}
}

func freeBytes(dir string) uint64 {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return 0
	}
	return st.Bavail * uint64(st.Bsize)
}

// stageDir makes the 0700 directory of a stage where the backup fits.
func (s *Server) stageDir(id string, need uint64) (string, error) {
	var last error
	for _, r := range s.inspectRoots() {
		if err := os.MkdirAll(r, 0o700); err != nil {
			last = err
			continue
		}
		if freeBytes(r) < need {
			last = fmt.Errorf("not enough space in %s", r)
			continue
		}
		d := filepath.Join(r, id)
		if err := os.Mkdir(d, 0o700); err != nil {
			last = err
			continue
		}
		return d, nil
	}
	return "", last
}

// sweepInspect drops expired stages.
func (s *Server) sweepInspect() {
	now := s.cfg.Now()
	var gone []*inspectStage
	s.insp.mu.Lock()
	for id, st := range s.insp.stages {
		if !now.Before(st.expires) {
			gone = append(gone, st)
			delete(s.insp.stages, id)
		}
	}
	s.insp.mu.Unlock()
	for _, st := range gone {
		_ = os.RemoveAll(st.dir)
	}
}

// tick runs the sweeper while stages exist.
func (s *Server) inspectTick() {
	s.insp.mu.Lock()
	if s.insp.ticking {
		s.insp.mu.Unlock()
		return
	}
	s.insp.ticking = true
	s.insp.mu.Unlock()
	go func() {
		for {
			time.Sleep(time.Minute)
			s.sweepInspect()
			s.insp.mu.Lock()
			if len(s.insp.stages) == 0 {
				s.insp.ticking = false
				s.insp.mu.Unlock()
				return
			}
			s.insp.mu.Unlock()
		}
	}()
}

func (s *Server) getStage(w http.ResponseWriter, r *http.Request) *inspectStage {
	s.sweepInspect()
	id := r.PathValue("stage")
	s.insp.mu.Lock()
	st := s.insp.stages[id]
	s.insp.mu.Unlock()
	if !stageRe.MatchString(id) || st == nil {
		s.problem(w, 404, "inspect.stage", "no such stage (it expires after 30 minutes)")
		return nil
	}
	return st
}

// inspectCreate: POST /api/v1/backups/inspect. Like /restore it takes multipart/form-data with file and passphrase;
// a raw body (application/octet-stream) with the passphrase in X-Backup-Passphrase works too.
func (s *Server) inspectCreate(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.sweepInspect()
	s.insp.mu.Lock()
	if len(s.insp.stages)+s.insp.pending >= inspectMaxStage {
		s.insp.mu.Unlock()
		s.problem(w, 409, "inspect.busy", "two stages exist already: delete one (DELETE /api/v1/backups/inspect/{stage}) or wait for it to expire")
		return
	}
	s.insp.pending++
	s.insp.mu.Unlock()
	defer func() { s.insp.mu.Lock(); s.insp.pending--; s.insp.mu.Unlock() }()

	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	var src io.Reader = r.Body
	pass := r.Header.Get("X-Backup-Passphrase")
	size := r.ContentLength
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "multipart/form-data" {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			s.problem(w, 400, "inspect.form", "send multipart/form-data with file and passphrase: "+err.Error())
			return
		}
		defer r.MultipartForm.RemoveAll()
		pass = r.FormValue("passphrase")
		f, hd, err := r.FormFile("file")
		if err != nil {
			s.problem(w, 422, "inspect.file", "the backup file is required (field file)")
			return
		}
		defer f.Close()
		src, size = f, hd.Size
	}
	if pass == "" {
		s.problem(w, 422, "inspect.passphrase", "the backup's passphrase is required")
		return
	}
	if size <= 0 {
		size = 64 << 20
	}
	idb := make([]byte, 16)
	_, _ = rand.Read(idb)
	id := hex.EncodeToString(idb)
	dir, err := s.stageDir(id, uint64(size)+uint64(size)/2+16<<20)
	if err != nil {
		s.problem(w, 507, "inspect.space", "no room for the stage: "+err.Error())
		return
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	status, code, msg := s.unpack(src, pass, dir)
	if status != 0 {
		s.audit.Write(AuditEntry{Action: "backup.inspect", Result: "failed", Remote: clientIP(r), Detail: map[string]any{"code": code}})
		s.problem(w, status, code, msg)
		return
	}
	man, err := s.checkStage(dir)
	if err != nil {
		s.problem(w, 400, "inspect.backup", err.Error())
		return
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	st := &inspectStage{id: id, dir: dir, expires: s.cfg.Now().Add(inspectTTL), key: key, man: man}
	s.insp.mu.Lock()
	if s.insp.stages == nil {
		s.insp.stages = map[string]*inspectStage{}
	}
	s.insp.stages[id] = st
	s.insp.mu.Unlock()
	ok = true
	s.inspectTick()
	s.audit.Write(AuditEntry{Action: "backup.inspect", Target: id, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"files": len(man.Files)}})
	s.json(w, 200, map[string]any{"stage": id, "expires": st.expires.UTC().Format(time.RFC3339)})
}

// unpack decrypts and untars the backup into dir. A wrong passphrase is 422, a file that is not a backup is 400.
func (s *Server) unpack(src io.Reader, pass, dir string) (int, string, string) {
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return 422, "inspect.passphrase", "the passphrase is not usable"
	}
	br := io.Reader(src)
	pr, err := age.Decrypt(br, id)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return 422, "inspect.passphrase", "the passphrase does not open this backup"
		}
		return 400, "inspect.corrupt", "this is not an age backup: " + err.Error()
	}
	tr := tar.NewReader(pr)
	var total int64
	n := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return 0, "", ""
		}
		if err != nil {
			return 400, "inspect.corrupt", "the backup is damaged: " + err.Error()
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag != tar.TypeReg || path.Clean(name) != name || (name != "manifest.json" && !strings.HasPrefix(name, "files/")) {
			return 400, "inspect.corrupt", "the archive holds an entry this kit never writes: " + h.Name
		}
		if n++; n > inspectMaxFiles {
			return 400, "inspect.corrupt", "the archive holds too many files"
		}
		dst := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return 500, "internal", err.Error()
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return 400, "inspect.corrupt", "the archive lists a file twice: " + name
		}
		c, err := io.Copy(f, io.LimitReader(tr, maxUpload-total+1))
		f.Close()
		total += c
		if total > maxUpload {
			return 400, "inspect.corrupt", "the archive is too large"
		}
		if err != nil {
			return 400, "inspect.corrupt", "the backup is damaged: " + err.Error()
		}
	}
}

// allowedPath is the list restore.sh accepts.
func (s *Server) allowedPath(p, site string) bool {
	switch {
	case strings.HasPrefix(p, "/etc/epdg/"), strings.HasPrefix(p, "/opt/epdg/"), p == "/etc/default/easycore-epdg", p == "/etc/systemd/network/epdg-ha0.key":
		return true
	case p == s.cfg.Etc+"/owner.json", p == s.cfg.Etc+"/api.env", strings.HasPrefix(p, s.cfg.Etc+"/tls/"):
		return true
	}
	return p == site
}

// checkStage reads the manifest and checks it the way restore.sh does: allowed places, no . or .., every file there with its checksum, nothing else.
func (s *Server) checkStage(dir string) (backupManifest, error) {
	var m backupManifest
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil || json.Unmarshal(b, &m) != nil || m.Format != 1 {
		return m, errors.New("the archive has no manifest of format 1: this is not a backup of this kit")
	}
	for _, f := range m.Files {
		if !path.IsAbs(f.Path) || path.Clean(f.Path) != f.Path || !s.allowedPath(f.Path, m.SiteFile) {
			return m, fmt.Errorf("the backup lists %q, which this kit never saves", f.Path)
		}
		p := filepath.Join(dir, "files", filepath.FromSlash(f.Path))
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			return m, fmt.Errorf("the backup lacks %s", f.Path)
		}
		sd, err := sideOf(p)
		if err != nil || sd.sha != f.SHA256 {
			return m, fmt.Errorf("checksum mismatch for %s: the backup is damaged or was changed", f.Path)
		}
	}
	n := 0
	_ = filepath.WalkDir(filepath.Join(dir, "files"), func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	if n != len(m.Files) {
		return m, errors.New("the archive holds files the manifest does not list")
	}
	return m, nil
}

// side is one copy of a file: the live one or the backup's.
type side struct {
	exists, regular bool
	size            int64
	sha             string
	head            []byte // up to inspectTextCap bytes
	truncated       bool
	binary          bool
}

func sideOf(p string) (side, error) {
	var sd side
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return sd, nil
	}
	if err != nil {
		return sd, err
	}
	sd.exists = true
	if !st.Mode().IsRegular() {
		return sd, nil
	}
	sd.regular = true
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return sd, err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, inspectTextCap+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return sd, err
	}
	h.Write(buf[:n])
	rest, err := io.Copy(h, f)
	if err != nil {
		return sd, err
	}
	sd.size = int64(n) + rest
	sd.sha = hex.EncodeToString(h.Sum(nil))
	sd.head = buf[:n]
	if n > inspectTextCap {
		sd.truncated = true
		sd.head = buf[:inspectTextCap]
		if i := bytes.LastIndexByte(sd.head, '\n'); i > 0 {
			sd.head = sd.head[:i+1]
		}
	}
	sd.binary = bytes.IndexByte(sd.head, 0) >= 0 || !utf8.Valid(sd.head)
	return sd, nil
}

// ---- items

type inspectItem struct {
	ID       string `json:"id"`
	Group    string `json:"group"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Diffable bool   `json:"diffable"`
	Summary  string `json:"summary"`
}

type itemSides struct {
	it       inspectItem
	cur, bak side
	curText  string
	bakText  string
	masked   bool
	note     string
	language string
}

func (s *Server) liveOf(p string, st *inspectStage) string {
	if p == st.man.SiteFile {
		p = s.cfg.Site
	}
	return filepath.Join(s.cfg.HostRoot, filepath.FromSlash(p))
}

// keyClass is a file restore.sh never replaces: private keys and the owner record.
func (s *Server) keyClass(p string) bool {
	switch {
	case strings.HasPrefix(p, s.cfg.Prefix+"/certs/"), strings.HasPrefix(p, "/etc/epdg/ha/") && (strings.HasSuffix(p, ".key") || strings.HasSuffix(p, ".pending")),
		p == "/etc/systemd/network/epdg-ha0.key", p == s.cfg.Etc+"/owner.json", strings.HasPrefix(p, s.cfg.Etc+"/tls/"):
		return true
	}
	return false
}

func languageOf(p string) string {
	b := path.Base(p)
	switch {
	case strings.HasSuffix(b, ".yaml"), strings.HasSuffix(b, ".yml"), strings.HasSuffix(b, ".yaml.in"):
		return "yaml"
	case strings.HasSuffix(b, ".json"):
		return "json"
	case strings.HasSuffix(b, ".env"), b == "easycore-epdg", strings.HasSuffix(b, ".sh"), strings.HasSuffix(b, ".pending"):
		return "shell"
	case strings.HasSuffix(b, ".conf"), strings.HasSuffix(b, ".config"), strings.HasSuffix(b, ".ini"), strings.HasSuffix(b, ".network"), strings.HasSuffix(b, ".netdev"):
		return "ini"
	case strings.HasSuffix(b, ".xml"):
		return "xml"
	}
	return "text"
}

func (s *Server) compare(st *inspectStage, p string) (*itemSides, error) {
	live := s.liveOf(p, st)
	m := &masker{key: st.key}
	is := &itemSides{language: languageOf(p)}
	var err error
	if is.bak, err = sideOf(filepath.Join(st.dir, "files", filepath.FromSlash(p))); err != nil {
		return nil, err
	}
	if is.cur, err = sideOf(live); err != nil {
		return nil, err
	}
	dst := p
	if p == st.man.SiteFile {
		dst = s.cfg.Site
	}
	kind, group := "file", "files"
	if s.keyClass(p) || wholeSecret(p) {
		group = "secrets"
	}
	if bytes.Contains(is.bak.head, []byte("-----BEGIN ")) && strings.Contains(string(is.bak.head), "CERTIFICATE") && !strings.Contains(string(is.bak.head), "PRIVATE KEY") {
		kind = "certificate"
	} else if group == "secrets" && (strings.HasSuffix(p, ".key") || strings.Contains(string(is.bak.head), "PRIVATE KEY")) {
		kind = "private-key"
	}
	// the status, as install.sh --restore would act
	var status, note string
	switch {
	case !is.cur.exists:
		status = "added"
	case is.cur.regular && is.cur.sha == is.bak.sha:
		status = "unchanged"
	case s.keyClass(p):
		status, note = "kept", "A key, certificate or owner record already on the host is never replaced; the backup's copy is written as "+dst+".new."
	default:
		status = "changed"
		if base, e := sideOf(filepath.Join(s.cfg.HostRoot, s.cfg.Prefix, ".base", filepath.FromSlash(dst))); e == nil && !(base.regular && is.cur.regular && base.sha == is.cur.sha) {
			status, note = "kept", "The file was edited by hand since the last install, so the restore keeps it and writes the backup's version as "+dst+".new."
		}
	}
	is.note = note
	is.it = inspectItem{ID: "f:" + p, Group: group, Kind: kind, Name: dst, Status: status}
	if !is.bak.regular || (is.cur.exists && !is.cur.regular) {
		is.note = strings.TrimSpace(is.note + " The live path is not a regular file.")
	}
	render := func(sd side) string {
		switch {
		case !sd.regular:
			return ""
		case sd.binary:
			return fmt.Sprintf("binary file: %d bytes, sha256 %s\n", sd.size, sd.sha)
		}
		return m.render(p, sd.head)
	}
	is.curText, is.bakText = render(is.cur), render(is.bak)
	is.masked = m.hit
	is.it.Diffable = !is.bak.binary && !is.cur.binary
	switch {
	case is.bak.binary || is.cur.binary:
		is.it.Summary = fmt.Sprintf("binary: backup %d bytes sha256 %.12s, now %d bytes sha256 %.12s", is.bak.size, is.bak.sha, is.cur.size, is.cur.sha)
	case status == "added":
		is.it.Summary = fmt.Sprintf("not on this host (%d bytes in the backup)", is.bak.size)
	case is.cur.sha == is.bak.sha:
		is.it.Summary = "same as the live file"
	default:
		n := diffCount(is.curText, is.bakText)
		switch {
		case n == 0:
			is.it.Summary = "differs only in layout"
		case n == 1:
			is.it.Summary = "1 line differs"
		default:
			is.it.Summary = fmt.Sprintf("%d lines differ", n)
		}
		if status == "kept" {
			is.it.Summary += "; the host's file is kept, the backup's goes to " + path.Base(dst) + ".new"
		}
	}
	return is, nil
}

func (s *Server) inspectItems(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st := s.getStage(w, r)
	if st == nil {
		return
	}
	var items []inspectItem
	for _, f := range st.man.Files {
		if strings.HasPrefix(f.Path, s.cfg.Prefix+"/.base/") {
			continue // the restore puts these back beside their files; they are not a setting
		}
		is, err := s.compare(st, f.Path)
		if err != nil {
			s.fail(w, err)
			return
		}
		items = append(items, is.it)
	}
	rank := map[string]int{"changed": 0, "added": 0, "removed": 0, "kept": 1, "unchanged": 2}
	sort.SliceStable(items, func(i, j int) bool {
		if rank[items[i].Status] != rank[items[j].Status] {
			return rank[items[i].Status] < rank[items[j].Status]
		}
		return items[i].Name < items[j].Name
	})
	s.json(w, 200, map[string]any{"stage": st.id, "items": items})
}

func (s *Server) inspectItem(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st := s.getStage(w, r)
	if st == nil {
		return
	}
	// the id is only ever looked up in the manifest, never joined into a path
	p := strings.TrimPrefix(r.PathValue("id"), "f:")
	found := false
	for _, f := range st.man.Files {
		if f.Path == p && !strings.HasPrefix(p, s.cfg.Prefix+"/.base/") {
			found = true
			break
		}
	}
	if !found {
		s.problem(w, 404, "inspect.item", "no such item in this backup")
		return
	}
	is, err := s.compare(st, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	note := is.note
	if is.bak.truncated || is.cur.truncated {
		note = strings.TrimSpace(note + " Only the first 1 MiB of each side is shown.")
	}
	s.json(w, 200, map[string]any{"id": is.it.ID, "name": is.it.Name, "language": is.language, "current": is.curText, "backup": is.bakText,
		"masked": is.masked, "truncated": is.bak.truncated || is.cur.truncated, "note": note})
}

func (s *Server) inspectDelete(w http.ResponseWriter, r *http.Request, _ *Owner) {
	id := r.PathValue("stage")
	s.insp.mu.Lock()
	st := s.insp.stages[id]
	delete(s.insp.stages, id)
	s.insp.mu.Unlock()
	if st == nil {
		s.problem(w, 404, "inspect.stage", "no such stage")
		return
	}
	_ = os.RemoveAll(st.dir)
	s.audit.Write(AuditEntry{Action: "backup.inspect.delete", Target: id, Result: "ok", Remote: clientIP(r)})
	w.WriteHeader(204)
}
