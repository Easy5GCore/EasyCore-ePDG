package ikev2

// Network-initiated release of the SWu tunnel.
//
// Based on itskimffs/vectorcore-ePDG commit 2ebeabc ("IKE SA Delete to the UE
// when the PGW releases the PDN connection"). Differences from that commit:
//   - the handover case (Delete Bearer with "Access changed from Non-3GPP to
//     3GPP") is released at once as well, instead of waiting for the UE or DPD;
//   - the IKE Delete is never sent under the Message ID of a request of ours
//     that is still outstanding (see sendNetworkIKEDelete).

import (
	"sync"
	"time"

	"github.com/free5gc/ike/message"

	"vectorcore-epdg/internal/events"
	"vectorcore-epdg/internal/xfrm"
)

// ReleaseSessionByNetwork tears down the IKE SA of a PDN connection the PGW
// has already released (Delete Session Request, or Delete Bearer Request for
// the default bearer). TS 24.302 §7.4.3.1: the ePDG releases the tunnel with
// an INFORMATIONAL request carrying a Delete payload for the IKE SA; its
// response is not waited for. The CHILD SA's XFRM states and policies are
// removed here.
//
// GTP-U, S2b and SWm are the caller's: no Delete Session Request goes back to
// the PGW and no STR is sent here. The caller must call this before it clears
// the session's S2B context, because the XFRM policy selectors are rebuilt
// from its PAA.
// Reports whether an IKE SA was found for the session.
func (s *Server) ReleaseSessionByNetwork(sessionID, reason string) bool {
	if sessionID == "" {
		return false
	}
	var sa *ikeSA
	s.mu.RLock()
	for _, cand := range s.sas {
		if cand.sessionID == sessionID {
			sa = cand
			break
		}
	}
	s.mu.RUnlock()
	if sa == nil {
		return false
	}

	sa.mu.Lock()
	defer sa.mu.Unlock()
	if sa.state == ikeStateDeleting || sa.sessionID != sessionID {
		return false
	}
	if sa.state == ikeStateEstablished {
		s.sendNetworkIKEDelete(sa)
	}
	sa.state = ikeStateDeleting

	s.removeXFRMChildSA(sa)
	if sa.pendingESPProp != nil && sa.localIP != nil {
		pending := xfrm.ChildSAParams{
			LocalIP:     sa.localIP,
			RemoteIP:    sa.remoteAddr.IP,
			InboundSPI:  sa.pendingLocalESPSPI,
			OutboundSPI: sa.pendingPeerESPSPI,
			NATT:        sa.natT,
			NATTSrcPort: nattPort,
			NATTDstPort: sa.remoteAddr.Port,
			IfID:        xfrm.IfID,
		}
		if err := xfrm.RemoveChildSAStates(pending); err != nil && !xfrm.IsNotFound(err) {
			s.log.Warn("network release: remove pending CHILD SA states failed", "err", err, "imsi", sa.imsi)
		}
	}

	s.recordDown(sa, "network:"+reason)
	s.deleteSA(sa.spiI)
	s.log.Info("IKE SA torn down", "imsi", sa.imsi, "reason", reason, "spi_i", sa.spiI)
	return true
}

// sendNetworkIKEDelete sends the UE an INFORMATIONAL request with a Delete
// payload for the IKE SA (RFC 7296 §1.4.1, §3.11; deleting the IKE SA deletes
// its CHILD SAs). It is sent once and not waited for.
//
// With a request of ours still outstanding (DPD probe or MOBIKE check) the
// window is full (RFC 7296 §2.3): a new Message ID would be dropped, and a
// different message under the outstanding ID would be taken for a
// retransmission by a UE that already answered it. Nothing is sent then; the
// UE learns the SA is gone from the INVALID_IKE_SPI answer to its next
// request.
// Must be called with sa.mu held.
func (s *Server) sendNetworkIKEDelete(sa *ikeSA) {
	if sa.reqPacket != nil {
		s.log.Info("IKE Delete to UE not sent: a request of ours is outstanding",
			"imsi", sa.imsi, "outstanding_msg_id", sa.reqMsgID)
		return
	}
	s.sendIKEDelete(sa, false)
}

// notifyReactivationRequestedCause is the private status notify of TS 24.302
// section 8.1.2.3: the tunnel is released and the UE shall set it up again for
// the same PDN connection (section 7.2.4.2). Its payload (section 8.2.9.6) has
// SPI size 0 and no data.
const notifyReactivationRequestedCause uint16 = 40961

// buildIKEDeletePlain builds the inner payloads of the ePDG's release request:
// a Delete payload for the IKE SA (TS 24.302 section 7.4.3.1 i: protocol ID 1,
// no SPIs, which also deletes every CHILD SA) and, with reactivation, the
// REACTIVATION_REQUESTED_CAUSE notify after it. It returns the type of the
// first payload and the encoded chain.
func buildIKEDeletePlain(reactivation bool) (uint8, []byte, error) {
	var payloads message.IKEPayloadContainer
	payloads.BuildDeletePayload(message.TypeIKE, 0, 0, nil)
	if reactivation {
		payloads.BuildNotification(message.TypeNone, notifyReactivationRequestedCause, nil, nil)
	}
	plain, err := payloads.Encode()
	if err != nil {
		return 0, nil, err
	}
	return uint8(message.TypeD), plain, nil
}

// sendIKEDelete sends the release request once under a fresh Message ID. The
// caller has checked that no request of ours is outstanding.
// Must be called with sa.mu held. It reports whether a packet went out.
func (s *Server) sendIKEDelete(sa *ikeSA, reactivation bool) bool {
	if sa.saKey == nil || sa.remoteAddr == nil {
		return false
	}
	conn, marker := s.ikeConn(sa)
	if conn == nil {
		return false
	}
	first, plain, err := buildIKEDeletePlain(reactivation)
	if err != nil {
		s.log.Warn("IKE Delete encode failed", "imsi", sa.imsi, "err", err)
		return false
	}
	msgID := sa.ourMsgID
	pkt, err := buildEncryptedRequest(sa, message.INFORMATIONAL, msgID, first, plain)
	if err != nil {
		s.log.Warn("IKE Delete build failed", "imsi", sa.imsi, "err", err)
		return false
	}
	sa.ourMsgID++
	sa.reqMsgID, sa.reqPacket = msgID, pkt
	s.send(conn, sa.remoteAddr, pkt, marker)
	s.log.Info("IKE Delete sent to UE", "imsi", sa.imsi, "msg_id", msgID, "remote", sa.remoteAddr,
		"reactivation_requested", reactivation)
	return true
}

// ReleaseResult is the outcome of an administrative release of one tunnel.
type ReleaseResult struct {
	SPII         string `json:"spi_i"`
	Remote       string `json:"remote"`
	State        string `json:"state"`        // IKE SA state when the release began
	DeleteSent   bool   `json:"delete_sent"`  // the IKE Delete reached the socket
	Reactivation bool   `json:"reactivation"` // it carried REACTIVATION_REQUESTED_CAUSE
	WaitedMS     int64  `json:"waited_ms"`    // time spent behind an outstanding request of ours
	Released     bool   `json:"released"`     // S2b Delete Session, SWm STR and the local state are done
	Note         string `json:"note,omitempty"`
}

// releaseWaitStep is how often a release looks again for the outstanding request of ours to be answered.
const releaseWaitStep = 50 * time.Millisecond

// ReleaseByIMSI tears down every tunnel of a subscriber: for an established
// IKE SA the UE first gets the INFORMATIONAL request with the Delete payload
// (and, with reactivation, REACTIVATION_REQUESTED_CAUSE), then the S2b Delete
// Session Request, the SWm STR and the local state follow, as in every other
// teardown. When a request of ours (DPD probe, MOBIKE check) is outstanding on
// that IKE SA the window is full (RFC 7296 section 2.3), so the Delete waits for
// its response, for at most maxWait; after that the tunnel is torn down without
// the Delete and the result says so. Tunnels are released in parallel. The
// result is empty when the IMSI has no tunnel.
func (s *Server) ReleaseByIMSI(imsi string, reactivation bool, maxWait time.Duration) []ReleaseResult {
	if imsi == "" {
		return nil
	}
	var sas []*ikeSA
	s.mu.RLock()
	for _, sa := range s.sas {
		sas = append(sas, sa)
	}
	s.mu.RUnlock()
	var mine []*ikeSA
	for _, sa := range sas {
		sa.mu.Lock()
		match := sa.imsi == imsi
		sa.mu.Unlock()
		if match {
			mine = append(mine, sa)
		}
	}
	out := make([]ReleaseResult, len(mine))
	var wg sync.WaitGroup
	for i, sa := range mine {
		wg.Add(1)
		go func(i int, sa *ikeSA) {
			defer wg.Done()
			out[i] = s.releaseOne(sa, reactivation, maxWait)
		}(i, sa)
	}
	wg.Wait()
	return out
}

func stateName(st ikeState) string {
	switch st {
	case ikeStateInit:
		return "init"
	case ikeStateAuth:
		return "auth"
	case ikeStateEstablished:
		return "established"
	default:
		return "deleting"
	}
}

func (s *Server) releaseOne(sa *ikeSA, reactivation bool, maxWait time.Duration) ReleaseResult {
	start := time.Now()
	res := ReleaseResult{SPII: hex64(sa.spiI), Reactivation: reactivation}
	for {
		sa.mu.Lock()
		if sa.remoteAddr != nil {
			res.Remote = sa.remoteAddr.String()
		}
		if res.State == "" {
			res.State = stateName(sa.state)
		}
		if sa.state == ikeStateDeleting {
			sa.mu.Unlock()
			res.Note = "already being torn down"
			return res
		}
		busy := sa.state == ikeStateEstablished && (sa.reqPacket != nil || sa.rrPending)
		if busy && time.Since(start) < maxWait {
			sa.mu.Unlock()
			time.Sleep(releaseWaitStep)
			continue
		}
		res.WaitedMS = time.Since(start).Milliseconds()
		switch {
		case sa.state != ikeStateEstablished:
			res.Note = "IKE SA not established: no Delete sent"
		case busy:
			res.Note = "a request of ours stayed unanswered: no Delete sent"
		default:
			res.DeleteSent = s.sendIKEDelete(sa, reactivation)
		}
		sa.state = ikeStateDeleting
		if sa.downCause.Load() == nil {
			sa.downCause.Store(events.CauseRelease)
		}
		s.fullTeardown(sa, "admin_release")
		res.Released = true
		sa.mu.Unlock()
		return res
	}
}
