package mgmt

// The API's TLS key, and how it changes.
//
// The certificate is the one deploy/api.sh made (self-signed, 3650 days). A pin on it should hold for its life, so
// the kit never changes the key behind the owner's back: `api.sh install --new-cert` signs the same key again, and
// a deliberate key change is made in two steps over the old, trusted connection:
//
//	POST /api/v1/tls/stage      makes the next key and certificate (not served), answers its SPKI;
//	POST /api/v1/owner/pins/ack the owner confirms it recorded it as the next pin;
//	POST /api/v1/tls/activate   serves it, after the acknowledgement or with force.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ownerclaim"
)

// spkiOf is the SHA-256 of the DER SubjectPublicKeyInfo, in the fingerprint's colon-hex form. It names the key.
func spkiOf(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	const digits = "0123456789ABCDEF"
	var b strings.Builder
	for i, x := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteByte(digits[x>>4])
		b.WriteByte(digits[x&15])
	}
	return b.String()
}

// normPin accepts a pin with or without colons or a sha256: prefix, in any case.
func normPin(s string) string {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "sha256:")
	s = strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	if len(s) != 64 {
		return ""
	}
	out := make([]byte, 32)
	for i := range out {
		var v byte
		for _, c := range []byte{s[2*i], s[2*i+1]} {
			switch {
			case c >= '0' && c <= '9':
				v = v<<4 | (c - '0')
			case c >= 'a' && c <= 'f':
				v = v<<4 | (c - 'a' + 10)
			default:
				return ""
			}
		}
		out[i] = v
	}
	return fmtColon(out)
}

func fmtColon(b []byte) string {
	const digits = "0123456789ABCDEF"
	var sb strings.Builder
	for i, x := range b {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteByte(digits[x>>4])
		sb.WriteByte(digits[x&15])
	}
	return sb.String()
}

// tlsStage is what is staged (<api.crt>.next, .key.next and .next.json beside the served pair).
type tlsStage struct {
	Source      string               `json:"source"`
	Fingerprint string               `json:"fingerprint"`
	SPKI        string               `json:"spki"`
	NotAfter    time.Time            `json:"not_after"`
	StagedAt    time.Time            `json:"staged_at"`
	KeyChanged  bool                 `json:"key_changed"`
	Acks        map[string]time.Time `json:"acks"`
}

func (c Config) stageFiles() (crt, key, meta string) {
	return c.certFile() + ".next", c.keyFile() + ".next", c.certFile() + ".next.json"
}

func (s *Server) loadStage() (*tlsStage, error) {
	_, _, meta := s.cfg.stageFiles()
	b, err := os.ReadFile(meta)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st tlsStage
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("the staged certificate's record is damaged: %w", err)
	}
	if st.Acks == nil {
		st.Acks = map[string]time.Time{}
	}
	return &st, nil
}

func (s *Server) saveStage(st *tlsStage) error {
	_, _, meta := s.cfg.stageFiles()
	b, _ := json.Marshal(st)
	return writeFile(meta, b, 0o600)
}

func (s *Server) discardStage() {
	crt, key, meta := s.cfg.stageFiles()
	for _, p := range []string{crt, key, meta} {
		_ = os.Remove(p)
	}
}

// servedLeaf is the certificate the API serves now.
func (s *Server) servedLeaf() (*x509.Certificate, error) {
	c, err := tls.LoadX509KeyPair(s.cfg.certFile(), s.cfg.keyFile())
	if err != nil {
		return nil, fmt.Errorf("the API certificate: %w", err)
	}
	return x509.ParseCertificate(c.Certificate[0])
}

// certHolder serves the API certificate and picks up a new pair written to disk (an activation) without a restart.
type certHolder struct {
	mu         sync.Mutex
	crt, key   string
	cert       *tls.Certificate
	crtM, keyM time.Time
}

func (h *certHolder) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cs, e1 := os.Stat(h.crt)
	ks, e2 := os.Stat(h.key)
	if e1 == nil && e2 == nil && h.cert != nil && cs.ModTime().Equal(h.crtM) && ks.ModTime().Equal(h.keyM) {
		return h.cert, nil
	}
	c, err := tls.LoadX509KeyPair(h.crt, h.key)
	if err != nil {
		if h.cert != nil {
			return h.cert, nil // a pair being replaced: keep serving the last good one
		}
		return nil, err
	}
	h.cert = &c
	if e1 == nil && e2 == nil {
		h.crtM, h.keyM = cs.ModTime(), ks.ModTime()
	}
	return h.cert, nil
}

// tlsView is GET /tls.
type tlsView struct {
	Certificate certView2 `json:"certificate"`
	Staged      *tlsStage `json:"staged,omitempty"`
}

type certView2 struct {
	Subject         string    `json:"subject"`
	DNSNames        []string  `json:"dns_names"`
	IPs             []string  `json:"ips"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
	Fingerprint     string    `json:"fingerprint"`
	SPKI            string    `json:"spki"`
	NextSPKI        string    `json:"next_spki,omitempty"`
	NextFingerprint string    `json:"next_fingerprint,omitempty"`
}

func (s *Server) tlsView() (*tlsView, error) {
	leaf, err := s.servedLeaf()
	if err != nil {
		return nil, err
	}
	cv := certView2{Subject: leaf.Subject.CommonName, DNSNames: append([]string{}, leaf.DNSNames...), IPs: []string{}, NotBefore: leaf.NotBefore,
		NotAfter: leaf.NotAfter, Fingerprint: ownerclaim.Fingerprint(leaf.Raw), SPKI: spkiOf(leaf)}
	for _, ip := range leaf.IPAddresses {
		cv.IPs = append(cv.IPs, ip.String())
	}
	st, err := s.loadStage()
	if err != nil {
		return nil, err
	}
	if st != nil {
		cv.NextSPKI, cv.NextFingerprint = st.SPKI, st.Fingerprint
	}
	return &tlsView{Certificate: cv, Staged: st}, nil
}

func (s *Server) tlsGet(w http.ResponseWriter, _ *http.Request, _ *Owner) {
	v, err := s.tlsView()
	if err != nil {
		s.fail(w, err)
		return
	}
	s.json(w, 200, v)
}

type stageIn struct {
	Source      string   `json:"source"`
	DNSNames    []string `json:"dns_names"`
	IPs         []string `json:"ips"`
	Certificate string   `json:"certificate"`
	Key         string   `json:"key"`
}

func (s *Server) tlsStagePost(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in stageIn
	if !s.decode(w, r, &in) {
		return
	}
	cur, err := s.servedLeaf()
	if err != nil {
		s.fail(w, err)
		return
	}
	var crtPEM, keyPEM []byte
	switch in.Source {
	case "upload":
		crtPEM, keyPEM, err = checkTLSPair([]byte(in.Certificate), []byte(in.Key), s.cfg.Now())
	case "", "issue":
		in.Source = "issue"
		crtPEM, keyPEM, err = newSelfSigned(cur, in.DNSNames, in.IPs)
	default:
		err = errors.New("source is issue or upload")
	}
	if err != nil {
		s.problem(w, 422, "tls.invalid", err.Error())
		return
	}
	pair, err := tls.X509KeyPair(crtPEM, keyPEM)
	if err != nil {
		s.problem(w, 422, "tls.invalid", "the certificate and key don't form a pair: "+err.Error())
		return
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	cp, kp, _ := s.cfg.stageFiles()
	if err := writeFile(kp, keyPEM, 0o600); err != nil {
		s.fail(w, err)
		return
	}
	if err := writeFile(cp, crtPEM, 0o600); err != nil {
		s.fail(w, err)
		return
	}
	st := &tlsStage{Source: in.Source, Fingerprint: ownerclaim.Fingerprint(leaf.Raw), SPKI: spkiOf(leaf), NotAfter: leaf.NotAfter,
		StagedAt: s.cfg.Now().UTC(), KeyChanged: spkiOf(leaf) != spkiOf(cur), Acks: map[string]time.Time{}}
	if err := s.saveStage(st); err != nil {
		s.fail(w, err)
		return
	}
	s.audit.Write(AuditEntry{Action: "tls.stage", Target: st.Fingerprint, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"source": st.Source, "next_spki": st.SPKI, "key_changed": st.KeyChanged}})
	v, err := s.tlsView()
	if err != nil {
		s.fail(w, err)
		return
	}
	s.json(w, 201, v)
}

func (s *Server) tlsStageDelete(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.discardStage()
	s.audit.Write(AuditEntry{Action: "tls.stage_discard", Result: "ok", Remote: clientIP(r)})
	s.tlsGet(w, r, nil)
}

func (s *Server) pinAck(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		SPKI string `json:"spki"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	st, err := s.loadStage()
	if err != nil {
		s.fail(w, err)
		return
	}
	if st == nil {
		s.problem(w, 409, "tls.not_staged", "no certificate is staged: POST /api/v1/tls/stage first")
		return
	}
	if normPin(in.SPKI) != st.SPKI {
		s.problem(w, 422, "tls.spki", "that is not the staged key's SPKI (GET /api/v1/tls shows it)")
		return
	}
	st.Acks["owner"] = s.cfg.Now().UTC()
	if err := s.saveStage(st); err != nil {
		s.fail(w, err)
		return
	}
	s.audit.Write(AuditEntry{Action: "owner.pin_ack", Target: st.Fingerprint, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"next_spki": st.SPKI}})
	s.json(w, 200, st)
}

func (s *Server) tlsActivate(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		SPKI  string `json:"spki"`
		Force bool   `json:"force"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	st, err := s.loadStage()
	if err != nil {
		s.fail(w, err)
		return
	}
	if st == nil {
		s.problem(w, 409, "tls.not_staged", "no certificate is staged: POST /api/v1/tls/stage first")
		return
	}
	if normPin(in.SPKI) != st.SPKI {
		s.problem(w, 422, "tls.spki", "that is not the staged key's SPKI (GET /api/v1/tls shows it)")
		return
	}
	var missing []string
	if st.KeyChanged {
		if _, ok := st.Acks["owner"]; !ok {
			missing = append(missing, "owner")
		}
		sort.Strings(missing)
		if len(missing) > 0 && !in.Force {
			s.problem(w, 409, "tls.not_acknowledged", "the staged key is not acknowledged by the owner (it would stop trusting this node): POST /api/v1/owner/pins/ack, or send force to switch anyway")
			return
		}
	}
	cp, kp, _ := s.cfg.stageFiles()
	crt, err := os.ReadFile(cp)
	if err == nil {
		var key []byte
		if key, err = os.ReadFile(kp); err == nil {
			// The key first: a reader that sees the new key with the old certificate fails the pair check and keeps the last good one.
			if err = os.WriteFile(s.cfg.keyFile()+".prev", mustRead(s.cfg.keyFile()), 0o600); err == nil {
				_ = os.WriteFile(s.cfg.certFile()+".prev", mustRead(s.cfg.certFile()), 0o600)
				if err = writeFile(s.cfg.keyFile(), key, 0o600); err == nil {
					err = writeFile(s.cfg.certFile(), crt, 0o644)
				}
			}
		}
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.discardStage()
	warn := []string{}
	for _, m := range missing {
		warn = append(warn, m+" has not acknowledged the new key and stops trusting this node until it pins it again")
	}
	s.audit.Write(AuditEntry{Action: "tls.activate", Target: st.Fingerprint, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"spki": st.SPKI, "forced": in.Force, "unacknowledged": missing}})
	v, err := s.tlsView()
	if err != nil {
		s.fail(w, err)
		return
	}
	s.json(w, 200, map[string]any{"certificate": v.Certificate, "warnings": warn})
}

func mustRead(p string) []byte { b, _ := os.ReadFile(p); return b }

// checkTLSPair checks an administrator's certificate chain and key and returns the chain as given and the key as PKCS#8.
func checkTLSPair(certPEM, keyPEM []byte, now time.Time) (crt, key []byte, err error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("the certificate and key don't form a pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	if now.After(leaf.NotAfter) {
		return nil, nil, fmt.Errorf("the certificate expired on %s", leaf.NotAfter.Format(time.DateOnly))
	}
	if now.Before(leaf.NotBefore) {
		return nil, nil, fmt.Errorf("the certificate is valid only from %s", leaf.NotBefore.Format(time.DateOnly))
	}
	kb, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	var chain []byte
	for _, der := range pair.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}

// newSelfSigned makes a self-signed certificate with a NEW P-256 key for the served certificate's names (or the names given).
func newSelfSigned(cur *x509.Certificate, dnsNames, ips []string) (crt, key []byte, err error) {
	var ipn []net.IP
	for _, x := range ips {
		ip := net.ParseIP(strings.TrimSpace(x))
		if ip == nil {
			return nil, nil, fmt.Errorf("%s is not an IP address", x)
		}
		ipn = append(ipn, ip)
	}
	if len(dnsNames) == 0 && len(ipn) == 0 {
		dnsNames, ipn = cur.DNSNames, cur.IPAddresses
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "easycore-epdg-api"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, DNSNames: dnsNames, IPAddresses: ipn}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}
