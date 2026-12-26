package mgmt

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEmptyListsNeverNull(t *testing.T) {
	type unit struct {
		Name  string   `json:"name"`
		Notes []string `json:"notes"`
	}
	type view struct {
		Validation []string          `json:"validation"`
		Kept       []string          `json:"kept_new_files"`
		Units      []unit            `json:"units"`
		ByNode     map[string]unit   `json:"by_node"`
		Pending    *struct{ N int }  `json:"pending_confirm"`
		Raw        json.RawMessage   `json:"raw,omitempty"`
		Any        any               `json:"any"`
		Bytes      []byte            `json:"bytes"`
		Nested     *view             `json:"nested,omitempty"`
		Opt        map[string]string `json:"opt"`
	}
	v := view{Units: []unit{{Name: "epdg"}}, ByNode: map[string]unit{"a": {Name: "x"}}, Any: unit{Name: "y"}, Nested: &view{}}
	b, err := json.Marshal(emptyLists(v))
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{`"validation":[]`, `"kept_new_files":[]`, `"units":[{"name":"epdg","notes":[]}]`, `"by_node":{"a":{"name":"x","notes":[]}}`, `"pending_confirm":null`, `"any":{"name":"y","notes":[]}`, `"bytes":null`, `"opt":null`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, `"raw"`) {
		t.Errorf("an omitted RawMessage reappeared: %s", got)
	}
	if !strings.Contains(got, `"nested":{"validation":[]`) {
		t.Errorf("nested pointer not filled: %s", got)
	}
	if v.Validation != nil {
		t.Error("the caller's value changed")
	}
	if emptyLists(nil) != nil {
		t.Error("nil in, nil out")
	}
	m := map[string]any{"list": []string(nil)}
	if b, _ := json.Marshal(emptyLists(m)); string(b) != `{"list":[]}` {
		t.Errorf("map of any: %s", b)
	}
}
