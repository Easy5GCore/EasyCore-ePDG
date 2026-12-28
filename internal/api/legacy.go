package api

// TRANSITIONAL (one release): the admin API's second listener on the SWu service address.
//
// The admin API moved to the loopback address because the service address is the one the phones reach over Wi-Fi.
// During an upgrade of a pair the old controller (status_url on the service address) and the old management API
// still read it there, and a node can run the old daemon with the new management API or the other way round. This
// listener keeps both working: it accepts a connection only when its source address is an address of this host.
// Any other connection is closed at once, before a byte is read. Remove it in a later release.

import (
	"net"
	"sync"
	"time"
)

// localAddrs is the set of this host's own addresses, refreshed when stale or on a miss.
type localAddrs struct {
	mu      sync.Mutex
	set     map[string]bool
	at      time.Time
	list    func() ([]net.Addr, error) // net.InterfaceAddrs
	now     func() time.Time
	maxAge  time.Duration
	minMiss time.Duration // a miss refreshes at most this often
}

func newLocalAddrs() *localAddrs {
	return &localAddrs{list: net.InterfaceAddrs, now: time.Now, maxAge: 30 * time.Second, minMiss: time.Second}
}

func (l *localAddrs) refresh() {
	addrs, err := l.list()
	if err != nil {
		return
	}
	set := map[string]bool{"127.0.0.1": true, "::1": true}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			set[ipn.IP.String()] = true
		}
	}
	l.set, l.at = set, l.now()
}

// has reports whether ip is an address of this host.
func (l *localAddrs) has(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	key := ip.String()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.set == nil || l.now().Sub(l.at) > l.maxAge {
		l.refresh()
	}
	if l.set[key] {
		return true
	}
	// a miss: an address may have been added since (a floating address arriving), look again, but not on every miss
	if l.now().Sub(l.at) >= l.minMiss {
		l.refresh()
		return l.set[key]
	}
	return false
}

// localOnlyListener closes every connection whose source is not an address of this host.
type localOnlyListener struct {
	net.Listener
	local *localAddrs
}

func newLocalOnlyListener(ln net.Listener, local *localAddrs) net.Listener {
	if local == nil {
		local = newLocalAddrs()
	}
	return &localOnlyListener{Listener: ln, local: local}
}

func (l *localOnlyListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok && l.local.has(ta.IP) {
			return c, nil
		}
		_ = c.Close()
	}
}
