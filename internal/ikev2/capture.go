package ikev2

// Per-phone measurement data (Phase 0 of the ePDG active-active plan): what each UE sends in IKE_SA_INIT and
// IKE_AUTH (notify types, vendor IDs), how often it probes liveness, how often it retransmits, and what
// arrives for an IKE SA the ePDG has no state for. Everything is bounded and lives and dies with the IKE SA;
// the unknown-SPI ring is one fixed-size buffer for the whole server.

import (
	"encoding/hex"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/free5gc/ike/message"
)

// IKEv2 notify types the daemon does not name elsewhere.
const (
	notifyRedirectSupported uint16 = 16406 // RFC 5685 REDIRECT_SUPPORTED
)

// Bounds on what is remembered per IKE SA (a hostile peer cannot grow it).
const (
	capMaxNotifies = 32 // distinct notify types per message kind
	capMaxVendors  = 8  // distinct vendor ID payloads
	capMaxVendorB  = 64 // bytes of one vendor ID kept
)

// SAInfo is what the ePDG learned about one UE's IKE SA. All fields are additive API output.
type SAInfo struct {
	NotifiesInit      []uint16  `json:"notifies_init"`
	NotifiesAuth      []uint16  `json:"notifies_auth"`
	VendorIDs         []string  `json:"vendor_ids"`
	RedirectSupported bool      `json:"redirect_supported"`
	MobikeSupported   bool      `json:"mobike_supported"`
	UEInformational   int       `json:"ue_informational_count"`
	UELiveness        int       `json:"ue_liveness_count"` // the empty ones: the UE's own DPD
	LastUELiveness    time.Time `json:"last_ue_liveness,omitzero"`
	MinIntervalMS     int64     `json:"ue_liveness_min_interval_ms"`
	AvgIntervalMS     int64     `json:"ue_liveness_avg_interval_ms"`
	DuplicateRequests int       `json:"duplicate_requests"`
	// LocalAddr is the ePDG's SWu address of this IKE SA (EasyCore): the address the UE connected to, used for
	// the IKE replies, the ePDG's own requests and the ESP SAs.
	LocalAddr string `json:"local_addr,omitempty"`
}

// saCapture is the mutable form of SAInfo, under its own lock so that reading it never waits for the SA's lock.
type saCapture struct {
	mu          sync.Mutex
	info        SAInfo
	logged      bool
	lastReqID   uint32 // message ID of the last UE INFORMATIONAL request
	haveReqID   bool
	intervalSum int64 // ms, over the gaps between UE liveness requests
	intervals   int64
}

func addUniqueU16(list []uint16, v uint16) []uint16 {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	if len(list) >= capMaxNotifies {
		return list
	}
	return append(list, v)
}

func (c *saCapture) addVendors(ids [][]byte) {
	for _, v := range ids {
		if len(v) > capMaxVendorB {
			v = v[:capMaxVendorB]
		}
		h := hex.EncodeToString(v)
		dup := false
		for _, x := range c.info.VendorIDs {
			if x == h {
				dup = true
				break
			}
		}
		if !dup && len(c.info.VendorIDs) < capMaxVendors {
			c.info.VendorIDs = append(c.info.VendorIDs, h)
		}
	}
}

// noteInit records the IKE_SA_INIT request.
func (c *saCapture) noteInit(notifies []*message.Notification, vendors [][]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range notifies {
		c.info.NotifiesInit = addUniqueU16(c.info.NotifiesInit, n.NotifyMessageType)
		if n.NotifyMessageType == notifyRedirectSupported {
			c.info.RedirectSupported = true
		}
	}
	c.addVendors(vendors)
}

// noteAuth records an IKE_AUTH request. It reports true the first time it is called after the capability set
// became complete enough to log (the first IKE_AUTH request carries MOBIKE_SUPPORTED).
func (c *saCapture) noteAuth(notifies []*message.Notification, vendors [][]byte) (info SAInfo, first bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range notifies {
		c.info.NotifiesAuth = addUniqueU16(c.info.NotifiesAuth, n.NotifyMessageType)
		switch n.NotifyMessageType {
		case message.MOBIKE_SUPPORTED:
			c.info.MobikeSupported = true
		case notifyRedirectSupported:
			c.info.RedirectSupported = true
		}
	}
	c.addVendors(vendors)
	if c.logged {
		return SAInfo{}, false
	}
	c.logged = true
	return c.snapshotLocked(), true
}

// noteDuplicate counts a retransmitted request.
func (c *saCapture) noteDuplicate() {
	c.mu.Lock()
	c.info.DuplicateRequests++
	c.mu.Unlock()
}

// noteInformational records a UE INFORMATIONAL request. A message ID equal to the previous request's is a
// retransmission. An empty one (no payloads) is the UE's liveness check.
func (c *saCapture) noteInformational(msgID uint32, empty bool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.haveReqID && msgID == c.lastReqID {
		c.info.DuplicateRequests++
		return
	}
	c.lastReqID, c.haveReqID = msgID, true
	c.info.UEInformational++
	if !empty {
		return
	}
	if !c.info.LastUELiveness.IsZero() {
		d := now.Sub(c.info.LastUELiveness).Milliseconds()
		if d < 0 {
			d = 0
		}
		if c.intervals == 0 || d < c.info.MinIntervalMS {
			c.info.MinIntervalMS = d
		}
		c.intervals++
		c.intervalSum += d
		c.info.AvgIntervalMS = c.intervalSum / c.intervals
	}
	c.info.UELiveness++
	c.info.LastUELiveness = now
}

func (c *saCapture) snapshotLocked() SAInfo {
	out := c.info
	out.NotifiesInit = append([]uint16{}, c.info.NotifiesInit...)
	out.NotifiesAuth = append([]uint16{}, c.info.NotifiesAuth...)
	out.VendorIDs = append([]string{}, c.info.VendorIDs...)
	sort.Slice(out.NotifiesInit, func(i, j int) bool { return out.NotifiesInit[i] < out.NotifiesInit[j] })
	sort.Slice(out.NotifiesAuth, func(i, j int) bool { return out.NotifiesAuth[i] < out.NotifiesAuth[j] })
	return out
}

func (c *saCapture) snapshot() SAInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshotLocked()
}

// SAInfo returns the measurement data of the IKE SA with the initiator SPI spiI.
func (s *Server) SAInfo(spiI uint64) (SAInfo, bool) {
	sa := s.lookupSA(spiI)
	if sa == nil {
		return SAInfo{}, false
	}
	info := sa.cap.snapshot()
	if sa.localIP != nil { // set before the SA is stored and never changed
		info.LocalAddr = sa.localIP.String()
	}
	return info, true
}

// logCapabilities writes the one capability line of an IKE SA.
func (s *Server) logCapabilities(sa *ikeSA, info SAInfo, remote *net.UDPAddr) {
	s.log.Info("UE IKE capabilities",
		"imsi", sa.imsi, "spi_i", sa.spiI, "remote", remote,
		"redirect_supported", info.RedirectSupported, "mobike_supported", info.MobikeSupported,
		"notifies_init", info.NotifiesInit, "notifies_auth", info.NotifiesAuth, "vendor_ids", info.VendorIDs)
}

// ---- messages for an IKE SA the ePDG has no state for

const (
	unknownRingSize   = 256
	unknownLogEvery   = 10 * time.Second
	unknownLogMaxAddr = 1024 // remote addresses tracked for the log limiter
)

// UnknownSPIEntry is one request that arrived for an IKE SA the ePDG does not know.
type UnknownSPIEntry struct {
	Time         time.Time `json:"time"`
	Remote       string    `json:"remote"`
	ExchangeType uint8     `json:"exchange_type"`
	MessageID    uint32    `json:"message_id"`
	Flags        uint8     `json:"flags"`
	Size         int       `json:"size"`
	SPII         string    `json:"spi_i"`
	SPIR         string    `json:"spi_r"`
	Port4500     bool      `json:"port_4500"`
}

type unknownLogState struct {
	last       time.Time
	suppressed int
}

// unknownSPITracker is the ring and the log limiter.
type unknownSPITracker struct {
	mu    sync.Mutex
	ring  [unknownRingSize]UnknownSPIEntry
	next  int
	count int
	total uint64
	logs  map[string]*unknownLogState
}

// note stores e and reports whether a log line is due for its remote address, with the number of lines
// suppressed since the last one.
func (t *unknownSPITracker) note(e UnknownSPIEntry, addr string, now time.Time) (logIt bool, suppressed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ring[t.next] = e
	t.next = (t.next + 1) % unknownRingSize
	if t.count < unknownRingSize {
		t.count++
	}
	t.total++
	if t.logs == nil {
		t.logs = make(map[string]*unknownLogState)
	}
	st := t.logs[addr]
	if st == nil {
		if len(t.logs) >= unknownLogMaxAddr {
			for k, v := range t.logs {
				if now.Sub(v.last) >= unknownLogEvery {
					delete(t.logs, k)
				}
			}
			if len(t.logs) >= unknownLogMaxAddr {
				return false, 0 // table full of recent addresses: stay silent, the ring still has it
			}
		}
		st = &unknownLogState{}
		t.logs[addr] = st
	}
	if !st.last.IsZero() && now.Sub(st.last) < unknownLogEvery {
		st.suppressed++
		return false, 0
	}
	suppressed = st.suppressed
	st.last, st.suppressed = now, 0
	return true, suppressed
}

// list returns the ring, oldest first, and the number of entries seen since start.
func (t *unknownSPITracker) list() ([]UnknownSPIEntry, uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]UnknownSPIEntry, 0, t.count)
	start := 0
	if t.count == unknownRingSize {
		start = t.next
	}
	for i := 0; i < t.count; i++ {
		out = append(out, t.ring[(start+i)%unknownRingSize])
	}
	return out, t.total
}

// noteUnknownSPI records a request for an unknown IKE SA (responses are not recorded: the answer to our own
// Delete arrives after the SA is gone).
func (s *Server) noteUnknownSPI(conn *net.UDPConn, remote *net.UDPAddr, hdr *message.IKEHeader, size int) {
	if remote == nil || hdr.Flags&message.ResponseBitCheck != 0 {
		return
	}
	now := time.Now()
	e := UnknownSPIEntry{
		Time: now.UTC(), Remote: remote.String(), ExchangeType: hdr.ExchangeType, MessageID: hdr.MessageID,
		Flags: hdr.Flags, Size: size, SPII: hex64(hdr.InitiatorSPI), SPIR: hex64(hdr.ResponderSPI),
		Port4500: s.isPort4500(conn),
	}
	logIt, suppressed := s.unknown.note(e, remote.IP.String(), now)
	if logIt {
		s.log.Info("message for an unknown IKE SA", slog.String("remote", e.Remote), "exchange", e.ExchangeType,
			"msg_id", e.MessageID, "flags", e.Flags, "size", e.Size, "spi_i", e.SPII, "suppressed", suppressed,
			"time", e.Time.Format(time.RFC3339Nano))
	}
}

// UnknownSPI returns the recent requests for unknown IKE SAs (oldest first) and the count since start.
func (s *Server) UnknownSPI() ([]UnknownSPIEntry, uint64) { return s.unknown.list() }

func hex64(v uint64) string {
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	return "0x" + hex.EncodeToString(b[:])
}
