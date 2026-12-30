package ikev2

// IKEv2 UDP server — listens on port 500 (plain IKE) and port 4500 (NAT-T).
// RFC 7296 §2.23: if NAT is detected, subsequent IKE and ESP use port 4500.

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"vectorcore-epdg/internal/config"
	"vectorcore-epdg/internal/events"
	"vectorcore-epdg/internal/gtpu"
	"vectorcore-epdg/internal/s2b"
	"vectorcore-epdg/internal/session"
	"vectorcore-epdg/internal/swm"
	"vectorcore-epdg/internal/xfrm"

	"github.com/free5gc/ike/message"
	"golang.org/x/sys/unix"
)

const (
	ikePort  = 500
	nattPort = 4500

	// Non-ESP marker prepended to IKE packets on port 4500 (RFC 3948 §2.2).
	nonESPMarker uint32 = 0x00000000

	// Defaults used when fullCfg is nil (tests) or a value is unset (<=0).
	// See config.IKEv2Config for the matching production config fields.
	defaultMaxConcurrentPackets = 2048
	defaultHalfOpenSATimeout    = 30 * time.Second
	defaultMaxHalfOpenSAs       = 4096
	defaultCookieThreshold      = 2048
)

// Server is the IKEv2 responder.
type Server struct {
	invalidSPI invalidSPILimiter // rate limit for INVALID_IKE_SPI answers
	unknown    unknownSPITracker // requests for IKE SAs we have no state for (Phase 0 measurement)

	cfg     *Config
	fullCfg *config.Config

	mu  sync.RWMutex
	sas map[uint64]*ikeSA // keyed by initiator SPI

	conn500  *net.UDPConn
	conn4500 *net.UDPConn

	conn500v6  *net.UDPConn // IKEv2 port 500, IPv6 (nil unless ListenAddrV6 is set)
	conn4500v6 *net.UDPConn // NAT-T port 4500, IPv6 (nil unless ListenAddrV6 is set)

	// listeners is one socket pair per SWu address (EasyCore): conn500/conn4500 above are the first IPv4 pair and
	// conn500v6/conn4500v6 the first IPv6 pair. Set in ListenAndServe and not changed after; byConn finds the pair a
	// packet arrived on, so an IKE SA keeps the address the UE connected to.
	listeners []*listener
	byConn    map[*net.UDPConn]*listener

	// Per-SWu-address operations (swu_addr.go). All optional: nil takes the production source.
	rec       *events.Recorder                                                        // tunnel and call history (nil: off)
	media     *mediaTracker                                                           // ESP byte counters over time (active media)
	qciFn     func(sessionID string) bool                                             // true: the session has a bearer of QCI 1 or 2
	localFn   func(ip net.IP) bool                                                    // true: ip is on a host interface now
	releaseFn func(sa *ikeSA, reactivation bool, maxWait time.Duration) ReleaseResult // the per-SA release (default releaseOne)

	// Dependencies injected via Set* after construction.
	swm      *swm.Client
	sessions *session.Manager
	s2b      *s2b.Client
	gtpuMgr  *gtpu.Manager

	// DER-encoded ePDG X.509 certificate (nil → no CERT payload sent).
	certDER []byte

	// RSA private key matching certDER's public key, used to sign the
	// responder AUTH payload in the first IKE_AUTH response (TS 33.402 §8.2.1/8.2.2).
	privateKey *rsa.PrivateKey

	// workers bounds concurrent packet-processing goroutines (one per inbound
	// IKE packet otherwise has no ceiling). Sized in ListenAndServe.
	workers chan struct{}
	// cookies issues/verifies RFC 7296 §2.6 COOKIE challenges under load.
	cookies *cookieState

	ctx context.Context // cancelled on Close; drives reaperLoop lifetime

	log *slog.Logger
}

// Config holds IKEv2 server configuration.
type Config struct {
	ListenAddr   string // e.g. "0.0.0.0"
	ListenAddrV6 string // e.g. "::"; empty = IPv6 disabled
	// ListenAddrs, when set, replaces ListenAddr: one 500/4500 socket pair per address, each bound with IP_FREEBIND
	// (EasyCore, multi-address SWu). ListenAddrV6 still adds its pair.
	ListenAddrs []string
	IKEPort     int // 0 → 500
	NATTPort    int // 0 → 4500
}

func NewServer(cfg *Config, log *slog.Logger) *Server {
	return &Server{
		cfg:     cfg,
		sas:     make(map[uint64]*ikeSA),
		cookies: newCookieState(),
		log:     log,
	}
}

// saCount returns the total number of tracked IKE SAs (half-open and
// established), used as the load signal for the COOKIE and half-open-cap
// gates. Using the total rather than filtering by state avoids touching
// each ikeSA's own lock just to estimate load.
func (s *Server) saCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sas)
}

func (s *Server) maxConcurrentPackets() int {
	if s.fullCfg != nil && s.fullCfg.IKEv2.MaxConcurrentPackets > 0 {
		return s.fullCfg.IKEv2.MaxConcurrentPackets
	}
	return defaultMaxConcurrentPackets
}

func (s *Server) halfOpenSATimeout() time.Duration {
	if s.fullCfg != nil && s.fullCfg.IKEv2.HalfOpenSATimeout > 0 {
		return time.Duration(s.fullCfg.IKEv2.HalfOpenSATimeout) * time.Second
	}
	return defaultHalfOpenSATimeout
}

func (s *Server) maxHalfOpenSAs() int {
	if s.fullCfg != nil && s.fullCfg.IKEv2.MaxHalfOpenSAs > 0 {
		return s.fullCfg.IKEv2.MaxHalfOpenSAs
	}
	return defaultMaxHalfOpenSAs
}

func (s *Server) cookieThreshold() int {
	if s.fullCfg != nil && s.fullCfg.IKEv2.CookieThreshold > 0 {
		return s.fullCfg.IKEv2.CookieThreshold
	}
	return defaultCookieThreshold
}

// SetFullConfig loads and validates the ePDG certificate and private key.
// TS 33.402 §8.2.1 requires public-key signature authentication of the ePDG:
// the certificate's dNSName SAN must match the ePDG's IKEv2 ID_FQDN identity,
// and the private key must be available to sign the responder AUTH payload
// (§8.2.4.3 additionally requires the digitalSignature key usage bit).
func (s *Server) SetFullConfig(cfg *config.Config) error {
	s.fullCfg = cfg
	if cfg.IKEv2.CertFile == "" {
		return fmt.Errorf("IKEv2: cert_file is required but not configured")
	}
	if cfg.IKEv2.KeyFile == "" {
		return fmt.Errorf("IKEv2: key_file is required but not configured")
	}

	certPEM, err := os.ReadFile(cfg.IKEv2.CertFile)
	if err != nil {
		return fmt.Errorf("IKEv2: failed to read cert %q: %w", cfg.IKEv2.CertFile, err)
	}
	der, err := pemToDER(certPEM)
	if err != nil {
		return fmt.Errorf("IKEv2: failed to decode cert %q: %w", cfg.IKEv2.CertFile, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("IKEv2: failed to parse cert %q: %w", cfg.IKEv2.CertFile, err)
	}

	keyPEM, err := os.ReadFile(cfg.IKEv2.KeyFile)
	if err != nil {
		return fmt.Errorf("IKEv2: failed to read key %q: %w", cfg.IKEv2.KeyFile, err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("IKEv2: no PEM block found in key %q", cfg.IKEv2.KeyFile)
	}
	var rsaKey *rsa.PrivateKey
	switch keyBlock.Type {
	case "RSA PRIVATE KEY":
		rsaKey, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if err != nil {
			return fmt.Errorf("IKEv2: failed to parse key %q: %w", cfg.IKEv2.KeyFile, err)
		}
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			return fmt.Errorf("IKEv2: failed to parse key %q: %w", cfg.IKEv2.KeyFile, err)
		}
		var ok bool
		rsaKey, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("IKEv2: key %q is not an RSA key (got %T)", cfg.IKEv2.KeyFile, parsed)
		}
	default:
		return fmt.Errorf("IKEv2: unsupported key PEM block type %q in %q", keyBlock.Type, cfg.IKEv2.KeyFile)
	}

	certPub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || certPub.N.Cmp(rsaKey.N) != 0 {
		return fmt.Errorf("IKEv2: private key %q does not match certificate %q", cfg.IKEv2.KeyFile, cfg.IKEv2.CertFile)
	}

	if cfg.EPDG.Name == "" {
		return fmt.Errorf("IKEv2: epdg.name must be configured to validate the certificate SAN")
	}
	if err := cert.VerifyHostname(cfg.EPDG.Name); err != nil {
		return fmt.Errorf("IKEv2: certificate %q SAN does not match epdg.name %q: %w", cfg.IKEv2.CertFile, cfg.EPDG.Name, err)
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("IKEv2: certificate %q is missing the digitalSignature key usage required by TS 33.402 §8.2.4.3", cfg.IKEv2.CertFile)
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fmt.Errorf("IKEv2: certificate %q is not currently valid (notBefore=%s notAfter=%s)", cfg.IKEv2.CertFile, cert.NotBefore, cert.NotAfter)
	}

	s.certDER = der
	s.privateKey = rsaKey
	s.log.Info("IKEv2: loaded ePDG certificate and private key",
		"cert", cfg.IKEv2.CertFile, "key", cfg.IKEv2.KeyFile,
		"subject", cert.Subject.CommonName, "not_after", cert.NotAfter)
	return nil
}

func (s *Server) SetSWM(c *swm.Client)                 { s.swm = c }
func (s *Server) SetSessionManager(m *session.Manager) { s.sessions = m }
func (s *Server) SetS2B(c *s2b.Client)                 { s.s2b = c }
func (s *Server) SetGTPU(m *gtpu.Manager)              { s.gtpuMgr = m }

// SetEvents connects the history recorder (tunnel_up / tunnel_down).
func (s *Server) SetEvents(r *events.Recorder) { s.rec = r }

func (s *Server) ListenAndServe(ctx context.Context) error {
	s.ctx = ctx
	s.workers = make(chan struct{}, s.maxConcurrentPackets())
	ikeP := s.cfg.IKEPort
	if ikeP == 0 {
		ikeP = ikePort
	}
	nattP := s.cfg.NATTPort
	if nattP == 0 {
		nattP = nattPort
	}
	var specs []listenSpec
	if len(s.cfg.ListenAddrs) > 0 {
		for _, a := range s.cfg.ListenAddrs {
			specs = append(specs, listenSpec{addr: a, freebind: true})
		}
	} else {
		specs = append(specs, listenSpec{addr: s.cfg.ListenAddr, network: "udp4"})
	}
	if s.cfg.ListenAddrV6 != "" {
		specs = append(specs, listenSpec{addr: s.cfg.ListenAddrV6, network: "udp6"})
	}
	var lst []*listener
	for _, sp := range specs {
		l, err := openListener(sp, ikeP, nattP)
		if err != nil {
			for _, o := range lst {
				o.close()
			}
			return err
		}
		lst = append(lst, l)
	}
	s.listeners = lst
	s.byConn = make(map[*net.UDPConn]*listener, 2*len(lst))
	for _, l := range lst {
		s.byConn[l.conn500], s.byConn[l.conn4500] = l, l
		if l.v6 && s.conn500v6 == nil {
			s.conn500v6, s.conn4500v6 = l.conn500, l.conn4500
		} else if !l.v6 && s.conn500 == nil {
			s.conn500, s.conn4500 = l.conn500, l.conn4500
		}
	}
	for _, l := range lst {
		s.log.Info("IKEv2 listening", "ike", l.conn500.LocalAddr().String(), "natt", l.conn4500.LocalAddr().String(),
			"ipv6", l.v6, "freebind", l.freebind)
		go s.readLoop(l.conn500, false)
		go s.readLoop(l.conn4500, true)
	}

	s.media = newMediaTracker(xfrm.SPICounters)
	go s.media.run(ctx)
	go s.mediaCallLoop(ctx)
	go s.reaperLoop()
	go s.halfOpenReaperLoop()
	return nil
}

func (s *Server) Close() {
	if len(s.listeners) > 0 {
		for _, l := range s.listeners {
			l.close()
		}
		return
	}
	for _, c := range []*net.UDPConn{s.conn500, s.conn4500, s.conn500v6, s.conn4500v6} {
		if c != nil {
			c.Close()
		}
	}
}

func (s *Server) readLoop(conn *net.UDPConn, natt bool) {
	buf := make([]byte, 65536)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		// Bound concurrent packet processing: an unbounded goroutine-per-packet
		// dispatch lets unauthenticated UDP traffic exhaust goroutines/memory.
		// When saturated, drop rather than block the read loop.
		select {
		case s.workers <- struct{}{}:
			go func() {
				defer func() { <-s.workers }()
				s.handlePacket(conn, remote, pkt, natt)
			}()
		default:
			s.log.Warn("IKEv2 packet dropped: worker pool saturated", "remote", remote)
		}
	}
}

func (s *Server) handlePacket(conn *net.UDPConn, remote *net.UDPAddr, pkt []byte, natt bool) {
	// Strip the 4-byte non-ESP marker on port 4500 (RFC 3948 §2.2).
	if natt {
		if len(pkt) < 4 {
			return
		}
		if binary.BigEndian.Uint32(pkt[:4]) != nonESPMarker {
			// ESP packet — kernel XFRM handles this, not us.
			return
		}
		pkt = pkt[4:]
	}

	if len(pkt) < message.IKE_HEADER_LEN {
		return
	}

	hdr, err := message.ParseHeader(pkt)
	if err != nil {
		s.log.Debug("IKEv2 bad header", "remote", remote, "err", err)
		return
	}

	switch hdr.ExchangeType {
	case message.IKE_SA_INIT:
		s.handleIKESAInit(conn, remote, pkt, hdr, natt)
	case message.IKE_AUTH:
		s.handleIKEAuth(conn, remote, pkt, hdr, natt)
	case message.CREATE_CHILD_SA:
		s.handleCreateChildSA(conn, remote, pkt, hdr)
	case message.INFORMATIONAL:
		s.handleInformational(conn, remote, pkt, hdr)
	default:
		s.log.Debug("IKEv2 unknown exchange", "type", hdr.ExchangeType, "remote", remote)
	}
}

// send writes a response to the remote peer.
// On NAT-T connections a non-ESP marker is prepended.
func (s *Server) send(conn *net.UDPConn, remote *net.UDPAddr, data []byte, natt bool) {
	var out []byte
	if natt {
		out = make([]byte, 4+len(data))
		binary.BigEndian.PutUint32(out, nonESPMarker)
		copy(out[4:], data)
	} else {
		out = data
	}
	if _, err := conn.WriteToUDP(out, remote); err != nil {
		s.log.Warn("IKEv2 send failed", "remote", remote, "err", err)
	}
}

func (s *Server) lookupSA(spiI uint64) *ikeSA {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sas[spiI]
}

func (s *Server) storeSA(sa *ikeSA) {
	s.mu.Lock()
	s.sas[sa.spiI] = sa
	s.mu.Unlock()
}

func (s *Server) deleteSA(spiI uint64) {
	s.mu.Lock()
	delete(s.sas, spiI)
	s.mu.Unlock()
}

// setUDPEncapESP sets UDP_ENCAP_ESPINUDP on the socket so the kernel routes
// incoming ESP-in-UDP packets through XFRM instead of delivering them as plain UDP.
func setUDPEncapESP(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var setSockOptErr error
	err = raw.Control(func(fd uintptr) {
		setSockOptErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_ENCAP, unix.UDP_ENCAP_ESPINUDP)
	})
	if err != nil {
		return err
	}
	return setSockOptErr
}

// isPort4500 reports whether conn is one of the NAT-T (port 4500) sockets, on
// which every IKE message carries the non-ESP marker (RFC 3948 §2.2).
func (s *Server) isPort4500(conn *net.UDPConn) bool {
	if l := s.byConn[conn]; l != nil {
		return conn == l.conn4500
	}
	return conn != nil && (conn == s.conn4500 || conn == s.conn4500v6)
}

// ikeConn returns the socket for a request of ours to the UE, and whether it
// needs the non-ESP marker: port 4500 once the UE uses it for IKE, port 500
// otherwise, in the UE's address family.
func (s *Server) ikeConn(sa *ikeSA) (*net.UDPConn, bool) {
	if l := sa.lst; l != nil {
		// the pair of the address the UE connected to: our requests come from the address it knows
		if sa.ikeOn4500 {
			return l.conn4500, true
		}
		return l.conn500, false
	}
	v6 := sa.remoteAddr != nil && sa.remoteAddr.IP.To4() == nil
	switch {
	case sa.ikeOn4500 && v6:
		return s.conn4500v6, true
	case sa.ikeOn4500:
		return s.conn4500, true
	case v6:
		return s.conn500v6, false
	default:
		return s.conn500, false
	}
}
