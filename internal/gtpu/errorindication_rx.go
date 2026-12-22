package gtpu

import (
	"encoding/binary"
	"net"
	"time"
)

// errorIndicationDedupWindow: further Error Indications for a session this
// soon after one that was acted on are dropped, so a burst triggers one
// release.
const errorIndicationDedupWindow = 30 * time.Second

// ErrorIndicationHandler is called, in its own goroutine, for a GTP-U Error
// Indication from a session's PGW that names one of its TEIDs.
type ErrorIndicationHandler func(sessionID string, ebi uint8, teid uint32)

// SetErrorIndicationHandler sets the function that releases a session whose
// PGW answered with an Error Indication. Without one, Error Indications are
// only logged.
func (m *Manager) SetErrorIndicationHandler(h ErrorIndicationHandler) {
	m.eiMu.Lock()
	m.eiHandler = h
	m.eiMu.Unlock()
}

// parseErrorIndicationTEID returns the TEID Data I IE (TS 29.281 §8.3) of an
// Error Indication payload. IEs below type 128 are TV with a fixed length,
// the rest TLV (§6); an unknown TV IE ends the walk since its length is not
// known.
func parseErrorIndicationTEID(payload []byte) (uint32, bool) {
	for off := 0; off < len(payload); {
		t := payload[off]
		switch {
		case t == ieTypeTEIDDataI:
			if off+5 > len(payload) {
				return 0, false
			}
			return binary.BigEndian.Uint32(payload[off+1 : off+5]), true
		case t >= 128:
			if off+3 > len(payload) {
				return 0, false
			}
			off += 3 + int(binary.BigEndian.Uint16(payload[off+1:off+3]))
		default:
			return 0, false
		}
	}
	return 0, false
}

// handleErrorIndication acts on a GTP-U Error Indication (TS 29.281 §7.3.1)
// received on the UDP socket. XDP passes every GTP-U message that is not a
// G-PDU or Echo to the kernel, so Error Indications arrive here. The TEID Data
// I IE is the TEID the PGW had no context for, which is the PGW-side TEID the
// ePDG sends uplink to (Bearer.RemoteTXTEID). Only an Error Indication from
// the session's own PGW GTP-U address counts, so a third party cannot release
// sessions.
func (m *Manager) handleErrorIndication(payload []byte, peer *net.UDPAddr) {
	teid, ok := parseErrorIndicationTEID(payload)
	if !ok {
		m.log.Debug("GTP-U Error Indication without TEID Data I", "peer", peer.String())
		return
	}
	m.mu.RLock()
	var sessionID string
	var ebi uint8
	known := false
	if ref := m.bearersByRemoteTEID[teid]; ref != nil {
		if ds := m.sessionsByID[ref.SessionID]; ds != nil {
			if b := ds.Bearers[ref.BearerEBI]; b != nil && peer.IP.Equal(b.PGWGTPUIP) {
				sessionID, ebi, known = ds.ID, ref.BearerEBI, true
			}
		}
	}
	m.mu.RUnlock()
	if !known {
		m.log.Debug("GTP-U Error Indication for an unknown TEID or from another peer ignored", "teid", teid, "peer", peer.String())
		return
	}
	m.eiMu.Lock()
	h := m.eiHandler
	now := time.Now()
	for id, at := range m.eiSeen {
		if now.Sub(at) >= errorIndicationDedupWindow {
			delete(m.eiSeen, id)
		}
	}
	if _, dup := m.eiSeen[sessionID]; dup {
		m.eiMu.Unlock()
		m.log.Debug("GTP-U Error Indication for a session already being released", "session_id", sessionID, "teid", teid)
		return
	}
	if h != nil {
		if m.eiSeen == nil {
			m.eiSeen = map[string]time.Time{}
		}
		m.eiSeen[sessionID] = now
	}
	m.eiMu.Unlock()
	m.log.Warn("GTP-U Error Indication from the PGW", "session_id", sessionID, "ebi", ebi, "teid", teid, "peer", peer.String())
	if h != nil {
		go h(sessionID, ebi, teid)
	}
}
