package ikev2

// EasyCore fix: a UE that comes back to Wi-Fi while its old IKE SA is still
// up (same IMSI+APN, same PAA). The old SA and session go before the new SA
// installs anything; the new SA is untouched.

import (
	"net"
	"testing"

	"vectorcore-epdg/internal/session"
)

func addSess(mgr *session.Manager, id, imsi, paa string, spiI uint64, st session.State) {
	s := mgr.GetOrCreate(id)
	s.Lock()
	s.IMSI, s.APN, s.IkeSPII, s.State = imsi, "ims", spiI, st
	if paa != "" {
		s.S2B = &session.S2BContext{PAA: paa}
	}
	s.Unlock()
}

func TestTeardownStaleSessionsRemovesOldKeepsNew(t *testing.T) {
	srv := newLoadTestServer(t)
	mgr := session.NewManager()
	srv.SetSessionManager(mgr)
	const imsi = "999700000000003"
	paa := net.ParseIP("198.51.100.75")

	addSess(mgr, "old", imsi, "198.51.100.75", 1, session.StateActive)
	addSess(mgr, "new", imsi, "198.51.100.75", 2, session.StateS2BAccepted)
	oldSA := &ikeSA{spiI: 1, state: ikeStateEstablished, sessionID: "old", imsi: imsi, apn: "ims"}
	newSA := &ikeSA{spiI: 2, state: ikeStateEstablished, sessionID: "new", imsi: imsi, apn: "ims"}
	srv.storeSA(oldSA)
	srv.storeSA(newSA)

	newSA.mu.Lock()
	n := srv.teardownStaleSessions(newSA, paa)
	newSA.mu.Unlock()

	if n != 1 {
		t.Fatalf("torn down %d sessions, want 1", n)
	}
	if srv.lookupSA(1) != nil || mgr.Get("old") != nil {
		t.Error("old IKE SA or session still present")
	}
	if srv.lookupSA(2) == nil || mgr.Get("new") == nil {
		t.Error("the new SA or session was removed")
	}
}

// A session whose IKE SA is already gone (nothing refers to it) is removed too.
func TestTeardownStaleSessionsOrphan(t *testing.T) {
	srv := newLoadTestServer(t)
	mgr := session.NewManager()
	srv.SetSessionManager(mgr)
	addSess(mgr, "orphan", "999700000000009", "198.51.100.75", 77, session.StateActive)
	addSess(mgr, "new", "999700000000003", "198.51.100.75", 2, session.StateS2BAccepted)
	newSA := &ikeSA{spiI: 2, sessionID: "new", imsi: "999700000000003", apn: "ims"}
	srv.storeSA(newSA)

	newSA.mu.Lock()
	n := srv.teardownStaleSessions(newSA, net.ParseIP("198.51.100.75"))
	newSA.mu.Unlock()
	if n != 1 || mgr.Get("orphan") != nil || mgr.Get("new") == nil {
		t.Fatalf("n=%d orphan=%v new=%v", n, mgr.Get("orphan"), mgr.Get("new"))
	}
}

// Nothing stale: nothing happens.
func TestTeardownStaleSessionsNoneStale(t *testing.T) {
	srv := newLoadTestServer(t)
	mgr := session.NewManager()
	srv.SetSessionManager(mgr)
	addSess(mgr, "new", "999700000000003", "198.51.100.75", 2, session.StateS2BAccepted)
	addSess(mgr, "other-ue", "999700000000005", "198.51.100.99", 5, session.StateActive)
	newSA := &ikeSA{spiI: 2, sessionID: "new", imsi: "999700000000003", apn: "ims"}
	if n := srv.teardownStaleSessions(newSA, net.ParseIP("198.51.100.75")); n != 0 || mgr.Get("other-ue") == nil {
		t.Fatalf("n=%d, other UE's session must survive", n)
	}
}

// removeXFRMChildSA must do nothing for an SA whose CHILD SA was never
// installed: its selectors equal another SA's, and the SA has no keys here, so
// reaching the kernel path would panic.
func TestRemoveXFRMChildSASkipsUninstalledSA(t *testing.T) {
	srv := newLoadTestServer(t)
	sa := &ikeSA{espProp: &childProposal{}, localIP: net.IPv4(192, 0, 2, 1), localESPSPI: 0x1234, imsi: "999700000000003"}
	srv.removeXFRMChildSA(sa) // would panic on nil saKey if it went on
	if sa.xfrmInstalled {
		t.Fatal("flag must stay false")
	}
}
