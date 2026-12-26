package mgmt

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func (s *Server) overridesFile(st *Stack) string {
	return filepath.Join(filepath.Dir(s.cfg.Site), st.Overrides)
}
func (s *Server) appliedOverrides(st *Stack) string {
	return filepath.Join(s.cfg.State, "overrides.applied."+st.Kind)
}

// readOverrides returns the parsed overrides (empty when the file is missing or unreadable).
func (s *Server) readOverrides(st *Stack) map[string]string {
	b, err := os.ReadFile(s.overridesFile(st))
	if err != nil {
		return map[string]string{}
	}
	o, err := st.ParseOverrides(string(b))
	if err != nil {
		return map[string]string{}
	}
	return o
}

type stackField struct {
	SField
	Default    string `json:"default" doc:"the kit's value (template and site file), else the program's own default"`
	Value      string `json:"value" doc:"the effective value"`
	Overridden bool   `json:"overridden" doc:"set in the overrides file"`
	Changed    bool   `json:"changed" doc:"the effective value differs from the default"`
}

func (s *Server) stackModel(st *Stack) (map[string]any, int, string) {
	site, err := s.readSite()
	if err != nil {
		return nil, 404, "no site file " + s.cfg.Site + ": the kit is not installed on this node"
	}
	base, baseText, err := st.baseline(s.cfg.Kit, site)
	if err != nil {
		return nil, 500, err.Error()
	}
	raw, _ := os.ReadFile(s.overridesFile(st))
	o, perr := st.ParseOverrides(string(raw))
	if perr != nil {
		o = map[string]string{}
	}
	eff := effective(base, o)
	fields := make([]stackField, 0, len(st.Fields))
	for _, f := range st.Fields {
		def, ok := base[f.Key]
		if !ok {
			def = f.Builtin
		}
		val, has := eff[f.Key]
		if !has {
			val = f.Builtin
		}
		_, ov := o[f.Key]
		fields = append(fields, stackField{SField: f, Default: def, Value: val, Overridden: ov, Changed: val != def})
	}
	merged, merr := st.Merge(baseText, o)
	val := st.validateAll(eff)
	if perr != nil {
		val = append(val, "the overrides file does not parse: "+perr.Error())
	}
	if merr != nil {
		val = append(val, merr.Error())
	}
	applied, _ := os.ReadFile(s.appliedOverrides(st))
	m := map[string]any{
		"kind": st.Kind, "fields": fields, "overrides_text": string(raw), "hash": sha(raw), "applied_hash": sha(applied),
		"pending_apply": sha(raw) != sha(applied), "effective_text": merged, "baseline_text": baseText,
		"validation": val, "restart_note": "Applying restarts " + st.Restart + ": connected Wi-Fi Calling phones reconnect.",
		"overrides_path": s.overridesFile(st), "kept_new_files": s.renderedConflicts(),
	}
	return m, 200, ""
}

func (s *Server) stackKind(w http.ResponseWriter, r *http.Request) *Stack {
	st := Stacks[r.PathValue("kind")]
	if st == nil {
		s.problem(w, 404, "settings.kind", "the stack settings are epdg and aaa")
	}
	return st
}

func (s *Server) getStack(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st := s.stackKind(w, r)
	if st == nil {
		return
	}
	m, code, msg := s.stackModel(st)
	if code != 200 {
		s.problem(w, code, "settings.none", msg)
		return
	}
	s.json(w, 200, m)
}

type putStackIn struct {
	// Values sets keys (a value equal to the kit's own drops the override).
	Values map[string]string `json:"values"`
	// Reset drops the overrides of these keys.
	Reset []string `json:"reset"`
	// OverridesText replaces the whole overrides file (the Advanced editor); with Values/Reset it is applied first.
	OverridesText *string `json:"overrides_text"`
	// Hash is the hash GET returned: the write is refused when the file changed since.
	Hash string `json:"hash"`
}

func (s *Server) putStack(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st := s.stackKind(w, r)
	if st == nil {
		return
	}
	var in putStackIn
	if !s.decode(w, r, &in) {
		return
	}
	var resp map[string]any
	var status int
	var code, detail string
	_ = s.jobs.RunSync(func() error {
		resp, status, code, detail = s.writeStack(st, in)
		return nil
	})
	if status != 200 {
		s.problem(w, status, code, detail)
		return
	}
	s.audit.Write(AuditEntry{Action: "settings.stack." + st.Kind, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"keys": resp["changed"]}})
	s.json(w, 200, resp)
}

func (s *Server) writeStack(st *Stack, in putStackIn) (map[string]any, int, string, string) {
	site, err := s.readSite()
	if err != nil {
		return nil, 404, "settings.none", "no site file " + s.cfg.Site
	}
	base, _, err := st.baseline(s.cfg.Kit, site)
	if err != nil {
		return nil, 500, "internal", err.Error()
	}
	file := s.overridesFile(st)
	raw, _ := os.ReadFile(file)
	if in.Hash != "" && in.Hash != sha(raw) {
		return nil, 409, "settings.changed", "the overrides changed since you read them: read them again"
	}
	cur, err := st.ParseOverrides(string(raw))
	if err != nil {
		cur = map[string]string{}
	}
	next := map[string]string{}
	for k, v := range cur {
		next[k] = v
	}
	if in.OverridesText != nil {
		o, err := st.ParseOverrides(*in.OverridesText)
		if err != nil {
			return nil, 422, "settings.invalid", err.Error()
		}
		next = o
	}
	for _, k := range in.Reset {
		if _, ok := st.field(k); !ok {
			return nil, 422, "settings.key", "unknown setting " + k
		}
		delete(next, k)
	}
	for k, v := range in.Values {
		f, ok := st.field(k)
		if !ok {
			return nil, 422, "settings.key", "unknown setting " + k
		}
		n, err := f.normalize(v)
		if err != nil {
			return nil, 422, "settings.invalid", k + " " + err.Error()
		}
		next[k] = n
	}
	for k, v := range next { // a value the kit already has is no override
		if b, ok := base[k]; ok && b == v {
			delete(next, k)
		}
	}
	if errs := st.validateAll(effective(base, next)); len(errs) > 0 {
		return nil, 422, "settings.invalid", strings.Join(errs, "; ")
	}
	changed := []string{}
	for k := range cur {
		if next[k] != cur[k] {
			changed = append(changed, k)
		}
	}
	for k := range next {
		if _, ok := cur[k]; !ok {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	text := st.FormatOverrides(next)
	if text == "" {
		_ = os.Remove(file)
	} else if err := writeFile(file, []byte(text), 0o644); err != nil {
		return nil, 500, "internal", err.Error()
	}
	return map[string]any{"changed": changed, "hash": sha([]byte(text)), "pending_apply": sha([]byte(text)) != sha(s.readApplied(st))}, 200, "", ""
}

func (s *Server) readApplied(st *Stack) []byte {
	b, _ := os.ReadFile(s.appliedOverrides(st))
	return b
}

// markApplied remembers the overrides the stack was last applied with.
func (s *Server) markApplied() {
	for _, st := range Stacks {
		b, _ := os.ReadFile(s.overridesFile(st))
		_ = writeFile(s.appliedOverrides(st), b, 0o600)
	}
}
