package s2b

import (
	"bytes"
	"net"
	"testing"
)

// TS 29.274 §7.2.1: on a handover to untrusted non-3GPP access over S2b the
// PAA carries the address the UE asked to keep; otherwise it is 0.0.0.0.
func TestPAARequestIE(t *testing.T) {
	if got := paaIPv4RequestIE(nil).Payload; !bytes.Equal(got, []byte{pdnTypeIPv4, 0, 0, 0, 0}) {
		t.Fatalf("new PDN: PAA payload %v", got)
	}
	if got := paaIPv4RequestIE(net.ParseIP("198.51.100.74")).Payload; !bytes.Equal(got, []byte{pdnTypeIPv4, 198, 51, 100, 74}) {
		t.Fatalf("handover: PAA payload %v", got)
	}
}
