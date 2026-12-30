// Package events is the ePDG's in-memory history of tunnels and calls (EasyCore active-active): which node served
// which subscriber on which SWu address, and when a call ran: a dedicated bearer with QCI 1 or 2, or, on a tunnel
// without one, voice media found by its ESP rate (MediaCall). It feeds
// GET /api/v1/events; EasyManager pulls it and stores it.
//
// Recording never blocks the data path: the ring is a fixed array under a mutex held for a few assignments, and a
// reader copies out its page under the same short lock. A reader that falls behind loses the oldest events, which
// the answer reports (lost).
package events

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// Event types.
const (
	TunnelUp   = "tunnel_up"
	TunnelDown = "tunnel_down"
	CallStart  = "call_start"
	CallEnd    = "call_end"
)

// Causes of tunnel_down.
const (
	CauseUE       = "ue"       // the phone deleted the tunnel, or re-attached
	CauseEPDG     = "epdg"     // the ePDG or the PGW ended it (PDN release, internal failure)
	CauseRelease  = "release"  // administrative release (per subscriber or per address)
	CauseMove     = "move"     // the address was moved to the peer node
	CauseDPD      = "dpd"      // the phone stopped answering liveness probes
	CauseFailover = "failover" // released by the controller during a failover
	CauseRestart  = "restart"  // the ePDG is shutting down
)

// Causes of call_end besides a tunnel_down cause.
const (
	CallPGW        = "pgw"         // the PGW deleted the dedicated bearer
	CallTunnelDown = "tunnel_down" // the tunnel went down with the call open
	CallMediaEnd   = "media_end"   // a media call: its ESP traffic stopped
	CallBearer     = "bearer"      // a media call: a dedicated bearer took it over (a call of its own from then on)
)

// MediaEBI is the EBI of a media call: a call found by its ESP rate on a tunnel with no QCI 1 or 2 bearer (the IMS
// asked for no QoS on Wi-Fi, so all of it runs on the default bearer). EBIs of real bearers are 5 to 15.
const MediaEBI uint8 = 0

// MediaCallGap is how long a media call's traffic must stay below the rate before the call ends; its end is the
// last time the traffic was seen.
const MediaCallGap = 10 * time.Second

// Event is one history record. Fields not used by a type are omitted.
type Event struct {
	Seq       uint64    `json:"seq"`
	At        time.Time `json:"at"`
	Type      string    `json:"type"`
	IMSI      string    `json:"imsi,omitempty"`
	Address   string    `json:"address,omitempty" doc:"the SWu address of the IKE SA"`
	Node      string    `json:"node" doc:"this node's id in epdg.nodes; empty on a single node"`
	InnerIP   string    `json:"inner_ip,omitempty"`
	APN       string    `json:"apn,omitempty"`
	EBI       uint8     `json:"ebi,omitempty"`
	QCI       uint8     `json:"qci,omitempty"`
	Media     bool      `json:"media,omitempty" doc:"a call found by its ESP media rate on a tunnel without a QCI 1 or 2 bearer (EBI 0, no QCI)"`
	Cause     string    `json:"cause,omitempty"`
	DurationS *int64    `json:"duration_s,omitempty"`
}

// Page is the answer of Since.
type Page struct {
	BootID string  `json:"boot_id"`
	Next   uint64  `json:"next" doc:"pass as after= to get the events that follow"`
	Lost   uint64  `json:"lost,omitempty" doc:"events between after and the oldest one kept, overwritten before they were read"`
	Events []Event `json:"events"`
}

type tunnel struct {
	imsi, address, inner, apn string
	sessionID                 string
	since                     time.Time
	calls                     map[uint8]call
	mediaSeen                 time.Time // the last time MediaCall saw media (open media call only)
}

type call struct {
	qci   uint8
	media bool
	since time.Time
}

// Recorder keeps the ring and the open tunnels and calls.
type Recorder struct {
	mu     sync.Mutex
	bootID string
	node   string
	buf    []Event
	next   uint64 // seq of the next event; the first is 1
	now    func() time.Time

	tunnels map[uint64]*tunnel // by IKE initiator SPI
	bySess  map[string]uint64  // session ID -> the tunnel's key (the newest one for that session)
}

// New returns a recorder with room for size events, for the node with the given id ("" on a single node).
func New(size int, node string) *Recorder {
	if size < 1 {
		size = 100000
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return &Recorder{
		bootID:  hex.EncodeToString(b[:]),
		node:    node,
		buf:     make([]Event, size),
		next:    1,
		now:     time.Now,
		tunnels: map[uint64]*tunnel{},
		bySess:  map[string]uint64{},
	}
}

func (r *Recorder) add(e Event) {
	if e.At.IsZero() {
		e.At = r.now()
	}
	e.Seq, e.At, e.Node = r.next, e.At.UTC(), r.node
	r.buf[(r.next-1)%uint64(len(r.buf))] = e
	r.next++
}

func secs(from, to time.Time) *int64 {
	d := int64(to.Sub(from).Round(time.Second) / time.Second)
	return &d
}

// TunnelUp records an established tunnel (key: the IKE initiator SPI).
func (r *Recorder) TunnelUp(key uint64, sessionID, imsi, address, innerIP, apn string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.tunnels[key] = &tunnel{imsi: imsi, address: address, inner: innerIP, apn: apn, sessionID: sessionID, since: now, calls: map[uint8]call{}}
	if sessionID != "" {
		r.bySess[sessionID] = key
	}
	r.add(Event{Type: TunnelUp, IMSI: imsi, Address: address, InnerIP: innerIP, APN: apn})
}

// TunnelDown records the end of a tunnel, first closing the calls it still has open. A tunnel that is not (or no
// longer) open records nothing, so the several teardown paths can all report.
func (r *Recorder) TunnelDown(key uint64, cause string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tunnels[key]
	if t == nil {
		return
	}
	now := r.now()
	for ebi, c := range t.calls {
		r.add(Event{Type: CallEnd, IMSI: t.imsi, Address: t.address, InnerIP: t.inner, APN: t.apn, EBI: ebi, QCI: c.qci, Media: c.media, Cause: CallTunnelDown, DurationS: secs(c.since, now)})
	}
	r.add(Event{Type: TunnelDown, IMSI: t.imsi, Address: t.address, InnerIP: t.inner, APN: t.apn, Cause: cause, DurationS: secs(t.since, now)})
	delete(r.tunnels, key)
	if r.bySess[t.sessionID] == key {
		delete(r.bySess, t.sessionID)
	}
}

// CallStart records a call: a dedicated bearer with QCI 1 or 2 the PGW created. Other QCIs and sessions without an
// open tunnel record nothing.
func (r *Recorder) CallStart(sessionID string, ebi, qci uint8) {
	if r == nil || (qci != 1 && qci != 2) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tunnels[r.bySess[sessionID]]
	if t == nil {
		return
	}
	if _, open := t.calls[ebi]; open {
		return
	}
	now := r.now()
	if m, open := t.calls[MediaEBI]; open && m.media {
		// the media call becomes this bearer's call
		r.add(Event{Type: CallEnd, IMSI: t.imsi, Address: t.address, InnerIP: t.inner, APN: t.apn, EBI: MediaEBI, Media: true, Cause: CallBearer, DurationS: secs(m.since, now)})
		delete(t.calls, MediaEBI)
	}
	t.calls[ebi] = call{qci: qci, since: now}
	r.add(Event{Type: CallStart, IMSI: t.imsi, Address: t.address, InnerIP: t.inner, APN: t.apn, EBI: ebi, QCI: qci})
}

// MediaCall reports whether the tunnel (key: the IKE initiator SPI) carries voice media now, judged by its ESP
// rate. A tunnel with media and no open call opens a media call; one whose media stayed away for MediaCallGap
// closes it, at the last time the media was seen. A tunnel with a bearer call records nothing (the bearer is the
// call).
func (r *Recorder) MediaCall(key uint64, active bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tunnels[key]
	if t == nil {
		return
	}
	now := r.now()
	m, open := t.calls[MediaEBI]
	open = open && m.media
	switch {
	case active && open:
		t.mediaSeen = now
	case active && len(t.calls) == 0:
		t.calls[MediaEBI] = call{media: true, since: now}
		t.mediaSeen = now
		r.add(Event{Type: CallStart, IMSI: t.imsi, Address: t.address, InnerIP: t.inner, APN: t.apn, EBI: MediaEBI, Media: true})
	case !active && open && now.Sub(t.mediaSeen) >= MediaCallGap:
		delete(t.calls, MediaEBI)
		r.add(Event{At: t.mediaSeen, Type: CallEnd, IMSI: t.imsi, Address: t.address, InnerIP: t.inner, APN: t.apn, EBI: MediaEBI, Media: true, Cause: CallMediaEnd, DurationS: secs(m.since, t.mediaSeen)})
	}
}

// CallEnd records the end of an open call (the PGW deleted its bearer).
func (r *Recorder) CallEnd(sessionID string, ebi uint8, cause string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tunnels[r.bySess[sessionID]]
	if t == nil {
		return
	}
	c, open := t.calls[ebi]
	if !open {
		return
	}
	delete(t.calls, ebi)
	r.add(Event{Type: CallEnd, IMSI: t.imsi, Address: t.address, InnerIP: t.inner, APN: t.apn, EBI: ebi, QCI: c.qci, Cause: cause, DurationS: secs(c.since, r.now())})
}

// Since returns up to limit events with seq greater than after, oldest first. next is the seq to pass as after on
// the following call (after itself when nothing new, so a poller can always use it). A page older than the ring
// reports the gap in lost and starts at the oldest event kept.
func (r *Recorder) Since(after uint64, limit int) Page {
	if limit < 1 || limit > 10000 {
		limit = 1000
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	last := r.next - 1 // newest seq (0: none yet)
	p := Page{BootID: r.bootID, Next: after, Events: []Event{}}
	if after > last { // a poller from before a restart with another boot id: start over is its decision
		p.Next = last
		return p
	}
	first := uint64(1)
	if last > uint64(len(r.buf)) {
		first = last - uint64(len(r.buf)) + 1
	}
	from := after + 1
	if from < first {
		p.Lost = first - from
		from = first
	}
	for seq := from; seq <= last && len(p.Events) < limit; seq++ {
		p.Events = append(p.Events, r.buf[(seq-1)%uint64(len(r.buf))])
		p.Next = seq
	}
	if p.Next < after {
		p.Next = after
	}
	return p
}
