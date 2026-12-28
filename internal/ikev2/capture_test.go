package ikev2

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/free5gc/ike/message"
)

func TestCaptureInitAuth(t *testing.T) {
	var c saCapture
	c.noteInit([]*message.Notification{{NotifyMessageType: message.NAT_DETECTION_SOURCE_IP}, {NotifyMessageType: 16406}},
		[][]byte{{0xde, 0xad}, {0xde, 0xad}, {0x01}})
	info, first := c.noteAuth([]*message.Notification{{NotifyMessageType: message.MOBIKE_SUPPORTED}}, nil)
	if !first || !info.RedirectSupported || !info.MobikeSupported {
		t.Fatalf("info = %+v first=%v", info, first)
	}
	if len(info.VendorIDs) != 2 || info.VendorIDs[0] != "dead" {
		t.Fatalf("vendors = %v", info.VendorIDs)
	}
	if _, again := c.noteAuth(nil, nil); again {
		t.Fatal("the capability line must be logged once")
	}
}

func TestCaptureBounds(t *testing.T) {
	var c saCapture
	var ns []*message.Notification
	for i := 0; i < 1000; i++ {
		ns = append(ns, &message.Notification{NotifyMessageType: uint16(i)})
	}
	c.noteInit(ns, nil)
	var vs [][]byte
	for i := 0; i < 100; i++ {
		vs = append(vs, make([]byte, 500+i))
		vs[i][0] = byte(i)
	}
	c.noteInit(nil, vs)
	s := c.snapshot()
	if len(s.NotifiesInit) != capMaxNotifies || len(s.VendorIDs) != capMaxVendors || len(s.VendorIDs[0]) != 2*capMaxVendorB {
		t.Fatalf("not bounded: %d notifies, %d vendors", len(s.NotifiesInit), len(s.VendorIDs))
	}
}

func TestCaptureInformationalIntervals(t *testing.T) {
	var c saCapture
	t0 := time.Unix(1000, 0)
	c.noteInformational(1, true, t0)
	c.noteInformational(1, true, t0.Add(time.Second)) // retransmission
	c.noteInformational(2, true, t0.Add(10*time.Second))
	c.noteInformational(3, false, t0.Add(11*time.Second)) // MOBIKE etc: not liveness
	c.noteInformational(4, true, t0.Add(40*time.Second))
	s := c.snapshot()
	if s.UEInformational != 4 || s.UELiveness != 3 || s.DuplicateRequests != 1 {
		t.Fatalf("counts = %+v", s)
	}
	if s.MinIntervalMS != 10000 || s.AvgIntervalMS != 20000 || !s.LastUELiveness.Equal(t0.Add(40*time.Second)) {
		t.Fatalf("intervals = %+v", s)
	}
}

func TestUnknownSPIRingAndLogLimit(t *testing.T) {
	var tr unknownSPITracker
	now := time.Unix(5000, 0)
	logs := 0
	for i := 0; i < unknownRingSize+10; i++ {
		if ok, _ := tr.note(UnknownSPIEntry{MessageID: uint32(i)}, "192.0.2.1", now.Add(time.Duration(i)*time.Millisecond)); ok {
			logs++
		}
	}
	if logs != 1 {
		t.Fatalf("log lines = %d, want 1 inside 10 s", logs)
	}
	ok, sup := tr.note(UnknownSPIEntry{}, "192.0.2.1", now.Add(11*time.Second))
	if !ok || sup != unknownRingSize+9 {
		t.Fatalf("after the interval: log=%v suppressed=%d", ok, sup)
	}
	if ok, _ := tr.note(UnknownSPIEntry{}, "192.0.2.2", now); !ok {
		t.Fatal("another address must log")
	}
	list, total := tr.list()
	if len(list) != unknownRingSize || total != uint64(unknownRingSize+12) {
		t.Fatalf("ring %d total %d", len(list), total)
	}
	if list[0].MessageID != 12 { // 268 entries went in, the first 12 are gone
		t.Fatalf("oldest message id = %d, want 12", list[0].MessageID)
	}
}

func TestNoteUnknownSPIIgnoresResponses(t *testing.T) {
	s := NewServer(&Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	remote := &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 500}
	s.noteUnknownSPI(nil, remote, &message.IKEHeader{Flags: message.ResponseBitCheck, ExchangeType: message.INFORMATIONAL}, 80)
	s.noteUnknownSPI(nil, remote, &message.IKEHeader{ExchangeType: message.INFORMATIONAL, MessageID: 7, InitiatorSPI: 0x1234}, 96)
	list, total := s.UnknownSPI()
	if total != 1 || len(list) != 1 || list[0].MessageID != 7 || list[0].Size != 96 || list[0].SPII != "0x0000000000001234" {
		t.Fatalf("list = %+v total=%d", list, total)
	}
}
