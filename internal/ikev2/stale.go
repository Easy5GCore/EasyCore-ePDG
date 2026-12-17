package ikev2

// EasyCore fix: a UE that moves from Wi-Fi to LTE/5G does not always delete
// its IKE SA, so the ePDG keeps the SA, its XFRM states and policies, the GTP-U
// session and the PAA host route. The core keeps the UE's IP address across the
// move, so when the UE comes back (handover indication, same IMSI+APN, same
// PAA) the new tunnel collided with the old one's kernel entries: EEXIST on the
// XFRM policy or on the PAA host route, the GTP-U session was not installed,
// and the PGW (which had already moved the session to the new S2b context)
// saw Error Indications and deleted the PDN connection.
//
// The old SA is now torn down locally before the new one installs anything.
//
// S2b: no Delete Session Request is sent for the replaced SA. The PGW already
// replaces the old PDN connection when the Create Session Request for the same
// IMSI+APN arrives, and the Delete Session for it would be sent at, or after,
// the moment the new session exists: a PGW matching on IMSI/APN/EBI could take
// it for the new one's and delete it. Where no Create Session has been sent yet
// (non-handover implicit detach) the existing path in handleAuthFinal still
// sends one, before the Create Session.

import (
	"context"
	"net"
	"time"

	"vectorcore-epdg/internal/session"
)

// teardownStaleSessions removes, locally, every other session that holds
// state for the UE of cur (same IMSI+APN) or for paa (the PAA the PGW just
// assigned): XFRM states and policies, GTP-U session with its PAA route, TC
// map entries and TFT rules, SWm session, session table entry, IKE SA entry.
// Returns how many sessions were removed. Must be called with cur.mu held.
func (s *Server) teardownStaleSessions(cur *ikeSA, paa net.IP) int {
	if s.sessions == nil {
		return 0
	}
	paaStr := ""
	if paa != nil {
		paaStr = paa.String()
	}
	n := 0
	for _, old := range s.sessions.FindStale(cur.sessionID, cur.imsi, cur.apn, paaStr) {
		old.RLock()
		oldSpiI := old.IkeSPII
		oldID := old.ID
		old.RUnlock()

		oldSA := s.lookupSA(oldSpiI)
		if oldSA == cur {
			continue
		}
		if oldSA != nil && oldSA.sessionID == oldID {
			oldSA.mu.Lock()
			oldSA.state = ikeStateDeleting
			s.fullTeardownOpts(oldSA, "stale_replaced_by_new_sa", false)
			oldSA.mu.Unlock()
		} else {
			// No IKE SA owns the session any more: remove what is left of it.
			s.removeOrphanSession(old)
		}
		s.log.Info("IKE_AUTH final: stale session torn down before install",
			"imsi", cur.imsi, "old_session_id", oldID, "new_session_id", cur.sessionID, "paa", paa)
		n++
	}
	return n
}

// removeOrphanSession removes the GTP-U state and the table entry of a session
// that no IKE SA refers to. No S2b Delete Session (see above).
func (s *Server) removeOrphanSession(sess *session.Session) {
	sess.RLock()
	hasS2B := sess.S2B != nil
	sess.RUnlock()
	if s.gtpuMgr != nil && hasS2B {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := s.gtpuMgr.RemoveSession(ctx, sess); err != nil {
			s.log.Warn("stale session: GTP-U remove failed", "err", err, "session_id", sess.ID)
		}
		cancel()
	}
	sess.Lock()
	_ = sess.Transition(session.StateDeleted)
	sess.Unlock()
	s.sessions.Delete(sess.ID)
}
