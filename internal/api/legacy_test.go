package api

import (
	"net"
	"testing"
	"time"
)

func TestLocalAddrsSourceFilter(t *testing.T) {
	now := time.Unix(1000, 0)
	cur := []net.Addr{&net.IPNet{IP: net.ParseIP("198.51.100.5"), Mask: net.CIDRMask(24, 32)}}
	l := &localAddrs{list: func() ([]net.Addr, error) { return cur, nil }, now: func() time.Time { return now }, maxAge: 30 * time.Second, minMiss: time.Second}
	if !l.has(net.ParseIP("127.0.0.1")) || !l.has(net.ParseIP("198.51.100.5")) {
		t.Fatal("loopback and a bound address are local")
	}
	if l.has(net.ParseIP("203.0.113.9")) || l.has(nil) {
		t.Fatal("a foreign address must not be local")
	}
	// an address added later (a floating one) is found on a miss, but not before minMiss has passed
	cur = append(cur, &net.IPNet{IP: net.ParseIP("192.0.2.77"), Mask: net.CIDRMask(32, 32)})
	if l.has(net.ParseIP("192.0.2.77")) {
		t.Fatal("refreshed again inside minMiss")
	}
	now = now.Add(2 * time.Second)
	if !l.has(net.ParseIP("192.0.2.77")) {
		t.Fatal("a new local address must be found on a miss")
	}
}

type fakeConn struct {
	net.Conn
	remote net.Addr
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }
func (c *fakeConn) Close() error         { c.closed = true; return nil }

type fakeListener struct {
	net.Listener
	conns []*fakeConn
}

func (f *fakeListener) Accept() (net.Conn, error) {
	if len(f.conns) == 0 {
		return nil, net.ErrClosed
	}
	c := f.conns[0]
	f.conns = f.conns[1:]
	return c, nil
}

// A foreign source is closed before the handler sees it; a local one is handed on.
func TestLocalOnlyListenerClosesForeignSources(t *testing.T) {
	foreign := &fakeConn{remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 5000}}
	local := &fakeConn{remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5001}}
	la := &localAddrs{list: func() ([]net.Addr, error) { return nil, nil }, now: time.Now, maxAge: time.Hour, minMiss: time.Hour}
	ln := newLocalOnlyListener(&fakeListener{conns: []*fakeConn{foreign, local}}, la)
	got, err := ln.Accept()
	if err != nil || got != net.Conn(local) {
		t.Fatalf("accepted %v, %v", got, err)
	}
	if !foreign.closed || local.closed {
		t.Fatalf("foreign closed=%v local closed=%v", foreign.closed, local.closed)
	}
}
