package gtpu

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// buildErrorIndication builds an Error Indication as a PGW sends it (TS
// 29.281 §7.3.1): header TEID 0, TEID Data I and GTP-U Peer Address IEs.
func buildErrorIndication(teid uint32, peerAddr net.IP) []byte {
	payload := []byte{ieTypeTEIDDataI}
	payload = binary.BigEndian.AppendUint32(payload, teid)
	payload = append(payload, ieTypeGTPUPeerAddr, 0, 4)
	payload = append(payload, peerAddr.To4()...)
	pkt := make([]byte, 12, 12+len(payload))
	pkt[0] = 0x32 // version 1, PT 1, S flag
	pkt[1] = gtpuMsgErrorIndication
	binary.BigEndian.PutUint16(pkt[2:4], uint16(4+len(payload)))
	return append(pkt, payload...)
}

func newEITestManager(t *testing.T, pgwIP net.IP, teid uint32) (*Manager, chan string) {
	t.Helper()
	m, _ := newTestManagerWithUDP(t, "192.0.2.10")
	m.sessionsByID = map[string]*Session{
		"s1": {ID: "s1", Bearers: map[uint8]*Bearer{5: {EBI: 5, RemoteTXTEID: teid, PGWGTPUIP: pgwIP}}},
	}
	m.bearersByRemoteTEID = map[uint32]*BearerRef{teid: {SessionID: "s1", BearerEBI: 5}}
	got := make(chan string, 8)
	m.SetErrorIndicationHandler(func(id string, ebi uint8, teid uint32) { got <- id })
	return m, got
}

func expectRelease(t *testing.T, got chan string, want int) {
	t.Helper()
	deadline := time.After(300 * time.Millisecond)
	n := 0
	for {
		select {
		case <-got:
			n++
		case <-deadline:
			if n != want {
				t.Fatalf("releases = %d, want %d", n, want)
			}
			return
		}
	}
}

func TestErrorIndicationReleasesLiveSessionOnce(t *testing.T) {
	pgw := net.ParseIP("198.51.100.20")
	m, got := newEITestManager(t, pgw, 0x1234)
	peer := &net.UDPAddr{IP: pgw, Port: 2152}
	for i := 0; i < 5; i++ { // a burst
		m.handleDownlink(buildErrorIndication(0x1234, net.ParseIP("192.0.2.10")), peer)
	}
	expectRelease(t, got, 1)
}

func TestErrorIndicationUnknownTEIDIgnored(t *testing.T) {
	pgw := net.ParseIP("198.51.100.20")
	m, got := newEITestManager(t, pgw, 0x1234)
	m.handleDownlink(buildErrorIndication(0x9999, net.ParseIP("192.0.2.10")), &net.UDPAddr{IP: pgw, Port: 2152})
	expectRelease(t, got, 0)
}

func TestErrorIndicationFromOtherPeerIgnored(t *testing.T) {
	m, got := newEITestManager(t, net.ParseIP("198.51.100.20"), 0x1234)
	m.handleDownlink(buildErrorIndication(0x1234, net.ParseIP("192.0.2.10")), &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 2152})
	expectRelease(t, got, 0)
}

func TestErrorIndicationDedupWindowExpires(t *testing.T) {
	pgw := net.ParseIP("198.51.100.20")
	m, got := newEITestManager(t, pgw, 0x1234)
	peer := &net.UDPAddr{IP: pgw, Port: 2152}
	m.handleDownlink(buildErrorIndication(0x1234, pgw), peer)
	m.eiMu.Lock()
	m.eiSeen["s1"] = time.Now().Add(-errorIndicationDedupWindow - time.Second)
	m.eiMu.Unlock()
	m.handleDownlink(buildErrorIndication(0x1234, pgw), peer)
	expectRelease(t, got, 2)
}

func TestParseErrorIndicationTEID(t *testing.T) {
	if _, ok := parseErrorIndicationTEID([]byte{ieTypeGTPUPeerAddr, 0, 1, 7}); ok {
		t.Fatal("found a TEID in a payload without one")
	}
	if v, ok := parseErrorIndicationTEID([]byte{ieTypeGTPUPeerAddr, 0, 1, 7, ieTypeTEIDDataI, 0, 0, 0, 9}); !ok || v != 9 {
		t.Fatalf("got %d, %v", v, ok)
	}
	if _, ok := parseErrorIndicationTEID([]byte{ieTypeTEIDDataI, 0, 0}); ok {
		t.Fatal("truncated IE accepted")
	}
}
