package mgmt

// The kit's managed files, by API. deploy/lib.sh `put` writes every file the kit renders and keeps, under
// $PREFIX/.base/<target>, the last version it wrote: a target that differs from its base was edited by hand, and a
// re-render then leaves it alone and writes the new version next to it as <target>.new. This file lists those targets
// (and only those: the allow-list is what has a base copy, plus two read-only extras), reads them, lets an admin hand
// edit the few that are safe to edit, and resolves a kept <target>.new (adopt it, or discard it and keep the edit).
//
// Network files (networkd, FRR, sysctl) and units are read only here: changing them from a file would skip the 120 s
// confirm of a network change (settings apply) or the OS settings. Their kept .new files can be discarded, not adopted.

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// FileInfo is one managed file.
type FileInfo struct {
	Path string `json:"path" doc:"absolute path on the node"`
	// Kind says what the file is: stack (the ePDG's and AAA's configuration), compose, unit, network, frr, sysctl, script, env.
	Kind     string `json:"kind"`
	Language string `json:"language" doc:"editor language: yaml, erlang, ini, shell, plaintext"`
	Exists   bool   `json:"exists"`
	Size     int64  `json:"size"`
	Mode     string `json:"mode,omitempty"`
	SHA256   string `json:"sha256" doc:"of the live file (raw, before the masking of secrets in the content)"`
	// Tracked: the kit wrote it (it has a base copy), so a hand edit is detected.
	Tracked    bool   `json:"tracked"`
	BaseSHA256 string `json:"base_sha256,omitempty"`
	// State: in_sync (the live file is what the kit last wrote), hand_edited (it differs: a re-render keeps it),
	// untracked (not written by the kit: a read-only extra), missing (the kit wrote it, it is gone).
	State string `json:"state" enum:"in_sync,hand_edited,untracked,missing"`
	// NewPending: a re-render wrote a newer version next to the kept one (<path>.new).
	NewPending bool   `json:"new_pending"`
	NewSHA256  string `json:"new_sha256,omitempty"`
	Writable   bool   `json:"writable" doc:"PUT /files/{path} may hand edit it"`
	Applies    string `json:"applies,omitempty" doc:"what to restart for an edit to take effect"`
}

// FileContent is a file with its text, the base and the kept new version (secrets masked).
type FileContent struct {
	FileInfo
	Content string  `json:"content"`
	Base    *string `json:"base,omitempty" doc:"the version the kit last wrote (a diff source)"`
	New     *string `json:"new,omitempty" doc:"the kept newer rendering (<path>.new)"`
}

type fileSpec struct {
	kind, language, applies string
	writable                bool
}

// classify decides what a managed target is. ok false: not an allow-listed kind of file.
func (s *Server) classify(p string) (fileSpec, bool) {
	pre := filepath.ToSlash(s.cfg.Prefix) + "/"
	switch {
	case p == pre+"epdg/epdg.yaml":
		return fileSpec{"stack", "yaml", "the ePDG", true}, true
	case p == pre+"aaa/aaa.config":
		return fileSpec{"stack", "erlang", "the AAA", true}, true
	case p == pre+"compose.yml" || p == pre+"compose.ha.yml" || p == pre+"compose.aa.yml":
		return fileSpec{"compose", "yaml", "the stack (restart both services)", true}, true
	case p == "/etc/epdg/ha/epdg.yaml":
		return fileSpec{"stack", "yaml", "the pair controller and the stack", true}, true
	case p == pre+"epdg-cleanup.sh":
		return fileSpec{"script", "shell", "", false}, true
	case p == "/etc/default/easycore-epdg":
		return fileSpec{"env", "plaintext", "the stack", false}, true
	case p == "/etc/frr/frr.conf", p == "/etc/frr/daemons":
		return fileSpec{"frr", "plaintext", "FRR (settings apply)", false}, true
	case p == "/etc/docker/daemon.json":
		return fileSpec{"docker", "json", "Docker", false}, true
	case strings.HasPrefix(p, "/etc/systemd/network/"), strings.HasPrefix(p, "/etc/systemd/networkd.conf.d/"):
		return fileSpec{"network", "ini", "networkd (settings apply)", false}, true
	case strings.HasPrefix(p, "/etc/systemd/system/"):
		return fileSpec{"unit", "ini", "systemd (daemon-reload)", false}, true
	case strings.HasPrefix(p, "/etc/sysctl.d/"):
		return fileSpec{"sysctl", "ini", "sysctl --system", false}, true
	}
	return fileSpec{}, false
}

// baseOf is where lib.sh keeps the last written version of target.
func (s *Server) baseOf(target string) string { return filepath.Join(s.cfg.Prefix, ".base") + target }

// extraFiles are read-only files the kit's host setup depends on but does not track.
var extraFiles = []string{"/etc/docker/daemon.json", "/etc/frr/daemons"}

// managedFiles lists the allow-listed targets: everything with a base copy, plus the extras.
func (s *Server) managedFiles() []string {
	seen := map[string]bool{}
	root := filepath.Join(s.cfg.Prefix, ".base")
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		t := strings.TrimPrefix(p, root)
		if _, ok := s.classify(t); ok {
			seen[t] = true
		}
		return nil
	})
	for _, t := range extraFiles {
		seen[t] = true
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// cleanTarget turns a request path into an allow-listed absolute target ("" when it is none).
func (s *Server) cleanTarget(raw string) string {
	p := filepath.Clean("/" + strings.TrimPrefix(raw, "/"))
	for _, t := range s.managedFiles() {
		if t == p {
			return t
		}
	}
	return ""
}

// reControllerCostIf: the interfaces whose "ip ospf cost" line the HA controller writes in frr.conf (the floating
// svc0, and in dual-active each bucket's swu<i>).
var reControllerCostIf = regexp.MustCompile(`^interface (svc0|swu[0-9]+)$`)

// withoutControllerCosts is frr.conf without the HA controller's cost lines.
func withoutControllerCosts(b []byte) []byte {
	var out bytes.Buffer
	in := false
	for _, l := range strings.SplitAfter(string(b), "\n") {
		t := strings.TrimRight(l, "\n")
		switch {
		case reControllerCostIf.MatchString(t):
			in = true
		case t == "exit":
			in = false
		case in && strings.HasPrefix(t, " ip ospf cost "):
			continue
		}
		out.WriteString(l)
	}
	return out.Bytes()
}

func (s *Server) fileInfo(target string) FileInfo {
	spec, _ := s.classify(target)
	fi := FileInfo{Path: target, Kind: spec.kind, Language: spec.language, Applies: spec.applies}
	live, err := os.ReadFile(target)
	if err == nil {
		fi.Exists, fi.Size, fi.SHA256 = true, int64(len(live)), sha(live)
		if st, e := os.Stat(target); e == nil {
			fi.Mode = st.Mode().Perm().String()
		}
	}
	base, berr := os.ReadFile(s.baseOf(target))
	fi.Tracked = berr == nil
	switch {
	case !fi.Tracked:
		fi.State = "untracked"
	case !fi.Exists:
		fi.State = "missing"
	case sha(base) == fi.SHA256:
		fi.State = "in_sync"
	case target == "/etc/frr/frr.conf" && bytes.Equal(withoutControllerCosts(base), withoutControllerCosts(live)):
		// the HA controller's OSPF cost lines are its own state, not a hand edit (network.sh carries them over)
		fi.State = "in_sync"
	default:
		fi.State = "hand_edited"
	}
	if fi.Tracked {
		fi.BaseSHA256 = sha(base)
	}
	if nb, e := os.ReadFile(target + ".new"); e == nil {
		fi.NewPending, fi.NewSHA256 = true, sha(nb)
	}
	fi.Writable = spec.writable && fi.Tracked && fi.Exists
	return fi
}

var reFileSecret = regexp.MustCompile(`(?m)((?:message-digest-key\s+\d+\s+md5|authentication-key|password|secret)\s+)\S+`)

// maskFile hides the secrets a managed file can hold (an OSPF key in frr.conf).
func maskFile(s string) string { return reFileSecret.ReplaceAllString(s, "${1}<redacted>") }

func (s *Server) listFiles(w http.ResponseWriter, _ *http.Request, _ *Owner) {
	out := []FileInfo{}
	for _, t := range s.managedFiles() {
		fi := s.fileInfo(t)
		if !fi.Exists && !fi.Tracked {
			continue
		}
		out = append(out, fi)
	}
	s.json(w, 200, map[string]any{"files": out, "kept_new_files": s.renderedConflicts()})
}

func (s *Server) fileOr404(w http.ResponseWriter, r *http.Request) string {
	t := s.cleanTarget(r.PathValue("path"))
	if t == "" {
		s.problem(w, 404, "files.unknown", "that is not a file the kit manages (GET /api/v1/files lists them)")
	}
	return t
}

func (s *Server) getFile(w http.ResponseWriter, r *http.Request, _ *Owner) {
	t := s.fileOr404(w, r)
	if t == "" {
		return
	}
	fi := s.fileInfo(t)
	if !fi.Exists && !fi.Tracked {
		s.problem(w, 404, "files.absent", t+" is not on this node")
		return
	}
	live, _ := os.ReadFile(t)
	fc := FileContent{FileInfo: fi, Content: maskFile(string(live))}
	if b, err := os.ReadFile(s.baseOf(t)); err == nil {
		m := maskFile(string(b))
		fc.Base = &m
	}
	if n, err := os.ReadFile(t + ".new"); err == nil {
		m := maskFile(string(n))
		fc.New = &m
	}
	s.json(w, 200, fc)
}

type putFileIn struct {
	Content string `json:"content"`
	// Hash is the sha256 GET returned: the write is refused when the file changed since.
	Hash string `json:"hash"`
}

const maxFile = 1 << 20

func (s *Server) putFile(w http.ResponseWriter, r *http.Request, _ *Owner) {
	t := s.fileOr404(w, r)
	if t == "" {
		return
	}
	var in putFileIn
	if !s.decode(w, r, &in) {
		return
	}
	var status int
	var code, detail string
	var resp any
	_ = s.jobs.RunSync(func() error {
		resp, status, code, detail = s.writeManaged(t, in)
		return nil
	})
	if status != 200 {
		s.problem(w, status, code, detail)
		return
	}
	s.audit.Write(AuditEntry{Action: "files.put", Target: t, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, resp)
}

// validateManaged checks a hand edit of a stack file the way the overrides are checked: it must parse, and what it
// sets must be valid. Other files are checked for being text only.
func (s *Server) validateManaged(target, content string) []string {
	if strings.ContainsRune(content, 0) || len(content) > maxFile {
		return []string{"the file must be text of at most 1 MiB"}
	}
	pre := filepath.ToSlash(s.cfg.Prefix) + "/"
	switch target {
	case pre + "epdg/epdg.yaml":
		return Stacks["epdg"].validateAll(parseYAMLValues(content))
	case pre + "aaa/aaa.config":
		eff := map[string]string{}
		for _, f := range Stacks["aaa"].Fields {
			if v, ok := f.aaaRead(content); ok {
				eff[f.Key] = v
			}
		}
		return Stacks["aaa"].validateAll(eff)
	}
	return nil
}

func (s *Server) writeManaged(target string, in putFileIn) (any, int, string, string) {
	fi := s.fileInfo(target)
	if !fi.Writable {
		return nil, 405, "files.read_only", target + " is read only here: it is rendered from the settings (change them and apply), or it is not a file the kit wrote"
	}
	live, err := os.ReadFile(target)
	if err != nil {
		return nil, 404, "files.absent", err.Error()
	}
	if in.Hash != "" && in.Hash != sha(live) {
		return nil, 409, "files.changed", "the file changed since you read it: read it again"
	}
	if errs := s.validateManaged(target, in.Content); len(errs) > 0 {
		return nil, 422, "files.invalid", strings.Join(errs, "; ")
	}
	mode := os.FileMode(0o644)
	if st, e := os.Stat(target); e == nil {
		mode = st.Mode().Perm()
	}
	// The base copy stays what the kit last wrote: the file now differs from it, so a re-render keeps the edit.
	if err := writeFile(target, []byte(in.Content), mode); err != nil {
		return nil, 500, "internal", err.Error()
	}
	out := s.fileInfo(target)
	return map[string]any{"file": out, "applies": out.Applies,
		"note": "A hand edit: a re-render keeps it and writes its own version next to it (" + target + ".new). Restart " + out.Applies + " for it to take effect."}, 200, "", ""
}

type keptIn struct {
	Action string `json:"action" enum:"adopt,discard" doc:"adopt: the kit's new version replaces the file (the hand edit is lost); discard: the hand edit stays and the .new file is removed"`
	// Hash is the new_sha256 GET /files returned: the call is refused when the kept file changed since.
	Hash string `json:"hash"`
}

func (s *Server) resolveKept(w http.ResponseWriter, r *http.Request, _ *Owner) {
	t := s.fileOr404(w, r)
	if t == "" {
		return
	}
	var in keptIn
	if !s.decode(w, r, &in) {
		return
	}
	var status int
	var code, detail string
	var resp any
	_ = s.jobs.RunSync(func() error {
		resp, status, code, detail = s.keptResolve(t, in)
		return nil
	})
	if status != 200 {
		s.problem(w, status, code, detail)
		return
	}
	s.audit.Write(AuditEntry{Action: "files.kept." + in.Action, Target: t, Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, resp)
}

func (s *Server) keptResolve(target string, in keptIn) (any, int, string, string) {
	nb, err := os.ReadFile(target + ".new")
	if err != nil {
		return nil, 404, "files.no_new", "there is no kept new version of " + target
	}
	if in.Hash != "" && in.Hash != sha(nb) {
		return nil, 409, "files.changed", "the kept version changed since you read it: read it again"
	}
	switch in.Action {
	case "discard":
		if err := os.Remove(target + ".new"); err != nil {
			return nil, 500, "internal", err.Error()
		}
	case "adopt":
		fi := s.fileInfo(target)
		if !fi.Writable {
			return nil, 405, "files.read_only", target + " is a network, unit or system file: adopting it from here would skip its confirm; re-run the deployment (settings apply) instead, or discard the new version"
		}
		mode := os.FileMode(0o644)
		if st, e := os.Stat(target); e == nil {
			mode = st.Mode().Perm()
		}
		if err := writeFile(target, nb, mode); err != nil {
			return nil, 500, "internal", err.Error()
		}
		// What the kit wrote is now what is on the host: the base follows, so the file is in sync again.
		if err := writeFile(s.baseOf(target), nb, 0o644); err != nil {
			return nil, 500, "internal", err.Error()
		}
		_ = os.Remove(target + ".new")
	default:
		return nil, 422, "files.action", "action is adopt or discard"
	}
	return map[string]any{"file": s.fileInfo(target), "kept_new_files": s.renderedConflicts()}, 200, "", ""
}
