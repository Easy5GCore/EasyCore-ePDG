package ikev2

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"

	"vectorcore-epdg/internal/xfrm"
)

// listener is one SWu address: its IKE (500) and NAT-T (4500) sockets (EasyCore, multi-address SWu). An IKE SA
// keeps the listener of its IKE_SA_INIT, so the ePDG answers, probes and installs its ESP SAs from the address the
// UE connected to, whichever of the node's SWu addresses that was.
type listener struct {
	addr     net.IP // the bound address (unspecified for a wildcard socket)
	v6       bool
	freebind bool
	conn500  *net.UDPConn
	conn4500 *net.UDPConn

	// refused: IKE_SA_INIT on this address is dropped silently (per-address accept, EasyCore active-active). Not
	// persisted: a restart accepts everything. dropped counts the IKE_SA_INITs dropped for it.
	refused atomic.Bool
	dropped atomic.Uint64
}

type listenSpec struct {
	addr     string
	network  string // udp4 or udp6; empty: from the address
	freebind bool
}

func (l *listener) close() {
	if l.conn500 != nil {
		l.conn500.Close()
	}
	if l.conn4500 != nil {
		l.conn4500.Close()
	}
}

// openListener binds the 500/4500 pair of one address. IP_FREEBIND lets an address that is not (yet) on the host
// be bound: an SWu address that arrives later (moved to this node) is served without a restart.
func openListener(sp listenSpec, ikeP, nattP int) (*listener, error) {
	ip := net.ParseIP(sp.addr)
	if ip == nil {
		return nil, fmt.Errorf("ikev2: listen address %q is not an IP address", sp.addr)
	}
	network := sp.network
	if network == "" {
		network = "udp4"
		if ip.To4() == nil {
			network = "udp6"
		}
	}
	l := &listener{addr: ip, v6: network == "udp6", freebind: sp.freebind}
	lc := net.ListenConfig{}
	if sp.freebind {
		lc.Control = func(network, address string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) {
				if l.v6 {
					serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1)
				} else {
					serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1)
				}
			}); err != nil {
				return err
			}
			return serr
		}
	}
	listen := func(port int) (*net.UDPConn, error) {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		pc, err := lc.ListenPacket(context.Background(), network, addr)
		if err != nil {
			return nil, fmt.Errorf("ikev2: listen %s: %w", addr, err)
		}
		return pc.(*net.UDPConn), nil
	}
	var err error
	if l.conn500, err = listen(ikeP); err != nil {
		return nil, err
	}
	if l.conn4500, err = listen(nattP); err != nil {
		l.close()
		return nil, err
	}
	if err := setUDPEncapESP(l.conn4500); err != nil {
		l.close()
		return nil, fmt.Errorf("ikev2: set UDP_ENCAP_ESPINUDP on %s: %w", l.conn4500.LocalAddr(), err)
	}
	return l, nil
}

// saLocalIP is the ePDG's outer address of an IKE SA whose IKE_SA_INIT came in on conn: the address of that socket
// when it is bound to one, else (a wildcard socket) the source of the route toward the UE, as before.
func (s *Server) saLocalIP(conn *net.UDPConn, remote *net.UDPAddr) net.IP {
	if conn != nil {
		if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && !la.IP.IsUnspecified() {
			if ip4 := la.IP.To4(); ip4 != nil {
				return ip4
			}
			return la.IP
		}
	}
	ip, _ := xfrm.LocalIPFor(remote.IP)
	return ip
}

// ListenAddrs returns the bound IKE addresses, one per listener (for the status API).
func (s *Server) ListenAddrs() []string {
	var out []string
	for _, l := range s.listeners {
		out = append(out, l.conn500.LocalAddr().(*net.UDPAddr).IP.String())
	}
	return out
}
