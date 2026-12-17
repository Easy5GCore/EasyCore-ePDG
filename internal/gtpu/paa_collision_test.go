package gtpu

// EasyCore fix: the PAA index and the PAA route belong to the session that
// holds the PAA.

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"

	"vectorcore-epdg/internal/session"
)

func newPAAManager() *Manager {
	return &Manager{
		log:                 slog.New(slog.NewTextHandler(io.Discard, nil)),
		sessionsByID:        map[string]*Session{},
		sessionsByPAA:       map[string]*Session{},
		bearersByLocalTEID:  map[uint32]*BearerRef{},
		bearersByRemoteTEID: map[uint32]*BearerRef{},
	}
}

func TestPAAHolderLocked(t *testing.T) {
	m := newPAAManager()
	paa := net.ParseIP("198.51.100.75")
	old := &Session{ID: "old", PAA: paa}
	m.sessionsByPAA[paa.String()] = old
	if h := m.paaHolderLocked(paa, "new"); h != old {
		t.Fatalf("holder = %v, want old", h)
	}
	if h := m.paaHolderLocked(paa, "old"); h != nil {
		t.Fatalf("a session is not its own holder, got %v", h)
	}
	if h := m.paaHolderLocked(net.ParseIP("198.51.100.76"), "new"); h != nil {
		t.Fatalf("free PAA reported held by %v", h)
	}
}

// A session that no longer holds the PAA must leave the index entry of the
// session that does hold it alone when it is removed.
func TestRemoveSessionKeepsNewerHoldersPAAEntry(t *testing.T) {
	m := newPAAManager()
	paa := net.ParseIP("198.51.100.75")
	oldDS := &Session{ID: "old", PAA: paa, Bearers: map[uint8]*Bearer{}}
	newDS := &Session{ID: "new", PAA: paa, Bearers: map[uint8]*Bearer{}}
	m.sessionsByID["old"], m.sessionsByID["new"] = oldDS, newDS
	m.sessionsByPAA[paa.String()] = newDS

	if err := m.RemoveSession(context.Background(), &session.Session{ID: "old"}); err != nil {
		t.Fatal(err)
	}
	if m.sessionsByPAA[paa.String()] != newDS {
		t.Fatal("removing the old session dropped the new session's PAA entry")
	}
	if m.sessionsByID["old"] != nil || m.sessionsByID["new"] != newDS {
		t.Fatal("wrong session removed")
	}
	if err := m.RemoveSession(context.Background(), &session.Session{ID: "new"}); err != nil {
		t.Fatal(err)
	}
	if len(m.sessionsByPAA) != 0 {
		t.Fatal("holder's own removal must clear the PAA entry")
	}
}

func TestRollbackKeepsOtherSessionsPAAEntry(t *testing.T) {
	m := newPAAManager()
	paa := net.ParseIP("198.51.100.75")
	holder := &Session{ID: "holder", PAA: paa}
	m.sessionsByPAA[paa.String()] = holder
	rb := newRollbackState(m, "failed", paa)
	rb.removeSessionState("failed", paa.String())
	if m.sessionsByPAA[paa.String()] != holder {
		t.Fatal("rollback of a failed add removed another session's PAA entry")
	}
}
