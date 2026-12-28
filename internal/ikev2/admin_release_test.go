package ikev2

import (
	"bytes"
	"testing"
	"time"

	"github.com/free5gc/ike/message"
)

// The release request of TS 24.302 section 7.4.3.1: a Delete payload for the IKE SA (protocol ID 1, no SPIs)
// and REACTIVATION_REQUESTED_CAUSE (section 8.1.2.3, 40961 = 0xA001; section 8.2.9.6: SPI size 0, no data).
func TestBuildIKEDeletePlainReactivation(t *testing.T) {
	first, plain, err := buildIKEDeletePlain(true)
	if err != nil {
		t.Fatal(err)
	}
	if first != uint8(message.TypeD) {
		t.Fatalf("first payload = %d, want Delete (%d)", first, message.TypeD)
	}
	// Delete: next payload = N (41), flags 0, length 8, protocol ID 1, SPI size 0, 0 SPIs.
	// Notify: next payload 0, flags 0, length 8, protocol ID 0, SPI size 0, type 0xA001.
	want := []byte{41, 0, 0, 8, 1, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0xA0, 0x01}
	if !bytes.Equal(plain, want) {
		t.Fatalf("plain = % x, want % x", plain, want)
	}
	var inner message.IKEPayloadContainer
	if err := inner.Decode(first, plain); err != nil {
		t.Fatal(err)
	}
	if len(inner) != 2 {
		t.Fatalf("payloads = %d, want Delete and Notify", len(inner))
	}
	del, ok := inner[0].(*message.Delete)
	if !ok || del.ProtocolID != message.TypeIKE || del.NumberOfSPI != 0 {
		t.Fatalf("payload 0 = %#v, want Delete for the IKE SA", inner[0])
	}
	n, ok := inner[1].(*message.Notification)
	if !ok || n.NotifyMessageType != 40961 || len(n.NotificationData) != 0 || len(n.SPI) != 0 {
		t.Fatalf("payload 1 = %#v, want REACTIVATION_REQUESTED_CAUSE without data", inner[1])
	}
}

func TestBuildIKEDeletePlainNoCause(t *testing.T) {
	first, plain, err := buildIKEDeletePlain(false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, []byte{0, 0, 0, 8, 1, 0, 0, 0}) {
		t.Fatalf("plain = % x", plain)
	}
	var inner message.IKEPayloadContainer
	if err := inner.Decode(first, plain); err != nil || len(inner) != 1 {
		t.Fatalf("decode: %v, %d payloads", err, len(inner))
	}
}

func TestReleaseByIMSISendsReactivation(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.imsi = "001010000000001"
	msgID := e.sa.ourMsgID

	res := e.srv.ReleaseByIMSI("001010000000001", true, time.Second)
	if len(res) != 1 || !res[0].DeleteSent || !res[0].Released || !res[0].Reactivation {
		t.Fatalf("result = %+v", res)
	}
	req := readRequest(t, e.ueOld)
	if got := msgIDOf(req); got != msgID {
		t.Fatalf("message ID = %d, want %d", got, msgID)
	}
	innerType, plain, err := decryptSK(e.sa.saKey, req)
	if err != nil {
		t.Fatal(err)
	}
	var inner message.IKEPayloadContainer
	if err := inner.Decode(innerType, plain); err != nil || len(inner) != 2 {
		t.Fatalf("decode: %v, %d payloads", err, len(inner))
	}
	if n, ok := inner[1].(*message.Notification); !ok || n.NotifyMessageType != 40961 {
		t.Fatalf("payload 1 = %#v", inner[1])
	}
	if e.srv.lookupSA(e.sa.spiI) != nil {
		t.Fatal("IKE SA still stored")
	}
	if res := e.srv.ReleaseByIMSI("001010000000001", true, time.Second); len(res) != 0 {
		t.Fatalf("second release found %d tunnels", len(res))
	}
}

func TestReleaseByIMSIUnknown(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.imsi = "001010000000001"
	if res := e.srv.ReleaseByIMSI("001010000000002", true, time.Second); len(res) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if e.srv.lookupSA(e.sa.spiI) == nil {
		t.Fatal("another subscriber's SA removed")
	}
}

// With a DPD probe outstanding the Delete goes out only after the UE answered it.
func TestReleaseByIMSIWaitsForOutstandingRequest(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.imsi = "001010000000001"
	e.sa.mu.Lock()
	e.srv.sendDPDProbe(e.sa)
	probeID := e.sa.reqMsgID
	e.sa.mu.Unlock()
	probe := readRequest(t, e.ueOld)
	if msgIDOf(probe) != probeID {
		t.Fatal("unexpected probe")
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		e.sa.mu.Lock()
		e.sa.reqPacket = nil // the UE's response arrived
		e.sa.mu.Unlock()
	}()
	res := e.srv.ReleaseByIMSI("001010000000001", true, 3*time.Second)
	if len(res) != 1 || !res[0].DeleteSent || res[0].WaitedMS < 150 {
		t.Fatalf("result = %+v", res)
	}
	del := readRequest(t, e.ueOld)
	if got := msgIDOf(del); got != probeID+1 {
		t.Fatalf("Delete message ID = %d, want %d", got, probeID+1)
	}
}

// A request that stays unanswered past maxWait: no Delete in parallel, the tunnel is torn down anyway.
func TestReleaseByIMSIOutstandingTimeout(t *testing.T) {
	e := newMobikeTestEnv(t)
	e.sa.imsi = "001010000000001"
	e.sa.mu.Lock()
	e.srv.sendDPDProbe(e.sa)
	next := e.sa.ourMsgID
	e.sa.mu.Unlock()
	readRequest(t, e.ueOld)
	res := e.srv.ReleaseByIMSI("001010000000001", true, 150*time.Millisecond)
	if len(res) != 1 || res[0].DeleteSent || !res[0].Released || res[0].Note == "" {
		t.Fatalf("result = %+v", res)
	}
	if e.sa.ourMsgID != next {
		t.Fatal("a message ID was used with the window full")
	}
	if e.srv.lookupSA(e.sa.spiI) != nil {
		t.Fatal("IKE SA still stored")
	}
}
