package swm

import (
	"math/rand/v2"
	"time"
)

// originStateID is the Origin-State-Id this process sends in every CER (RFC 6733 8.16): set once when the process
// starts and kept across reconnects, so the AAA can tell a reconnect (same value: the ePDG still holds its
// sessions) from a restart (a new value: the sessions of the previous process are gone).
var originStateID = uint32(time.Now().Unix())

// OriginStateID returns the Origin-State-Id of this process.
func OriginStateID() uint32 { return originStateID }

// The reconnect backoff: from backoffMin, doubling up to backoffMax, each wait drawn in [d/2, d] so a pair of
// ePDGs (or many clients of one AAA) do not reconnect in lockstep. A connection that stays up backoffStable resets it.
// backoffMax is short: the AAA address moves to the other node with the control role, and every second until the
// ePDG reconnects is a second without authentications (the lab, 2026-12-29: 22 s after a failover at 30 s).
const (
	backoffMin    = time.Second
	backoffMax    = 5 * time.Second
	backoffStable = 30 * time.Second
)

type backoff struct {
	cur  time.Duration
	rand func(n int64) int64 // [0, n); a seam for tests
}

func newBackoff() *backoff { return &backoff{rand: rand.Int64N} }

// next returns the wait before the next attempt and grows the backoff.
func (b *backoff) next() time.Duration {
	if b.cur < backoffMin {
		b.cur = backoffMin
	}
	d := b.cur
	b.cur = min(b.cur*2, backoffMax)
	half := d / 2
	return half + time.Duration(b.rand(int64(d-half)+1))
}

func (b *backoff) reset() { b.cur = 0 }
