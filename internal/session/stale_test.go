package session

// EasyCore fix: FindStale picks the sessions that still hold state for the
// same UE or the same PAA, and nothing else.

import "testing"

func mk(m *Manager, id, imsi, apn, paa string, st State) {
	s := m.GetOrCreate(id)
	s.Lock()
	s.IMSI, s.APN, s.State = imsi, apn, st
	if paa != "" {
		s.S2B = &S2BContext{PAA: paa}
	}
	s.Unlock()
}

func ids(ss []*Session) map[string]bool {
	out := map[string]bool{}
	for _, s := range ss {
		out[s.ID] = true
	}
	return out
}

func TestFindStale(t *testing.T) {
	m := NewManager()
	mk(m, "cur", "999700000000003", "ims", "198.51.100.75", StateS2BAccepted)
	mk(m, "old", "999700000000003", "ims", "198.51.100.75", StateActive)
	mk(m, "old-other-apn", "999700000000003", "internet", "198.51.100.80", StateActive)
	mk(m, "same-paa-other-imsi", "999700000000009", "ims", "198.51.100.75", StateActive)
	mk(m, "half-open", "999700000000003", "ims", "", StateEAPAuthenticated)
	mk(m, "cleaning", "999700000000003", "ims", "198.51.100.75", StateCleaningUp)
	mk(m, "other-ue", "999700000000005", "ims", "198.51.100.99", StateActive)

	got := ids(m.FindStale("cur", "999700000000003", "ims", "198.51.100.75"))
	want := map[string]bool{"old": true, "same-paa-other-imsi": true}
	if len(got) != len(want) {
		t.Fatalf("stale = %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Fatalf("stale = %v, want %v", got, want)
		}
	}
}

func TestFindStaleNeverReturnsCurrentOrEmptyKeys(t *testing.T) {
	m := NewManager()
	mk(m, "cur", "999700000000003", "ims", "198.51.100.75", StateActive)
	if got := m.FindStale("cur", "999700000000003", "ims", "198.51.100.75"); len(got) != 0 {
		t.Fatalf("current session returned: %v", ids(got))
	}
	mk(m, "x", "", "", "", StateActive)
	if got := m.FindStale("cur", "", "", ""); len(got) != 0 {
		t.Fatalf("empty keys matched: %v", ids(got))
	}
}
