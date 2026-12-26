package mgmt

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ownerclaim"
)

// Spec is the ePDG's owner claim: the same protocol as the packet core and
// EasyIMS (EasyCore-HA ownerclaim), with the ePDG's own code prefix. A code
// made here is refused by every other product, and the other way round.
var Spec = ownerclaim.Spec{
	Product:    "easycore-epdg",
	CodePrefix: "eepdg-owner1:",
	Name:       "EasyCore-ePDG",
	PathHello:  "/api/v1/owner/claim/hello",
	PathClaim:  "/api/v1/owner/claim",
	NoCodeHint: " (run `easycore-epdg-api owner-code` as root on the node)",
}

// CodeTTL is how long an owner code takes a claim.
const CodeTTL = time.Hour

// OwnerNode is one node of the owning EasyManager or of this pair.
type OwnerNode = ownerclaim.OwnerNode

// Owner is /etc/easycore-epdg/owner.json: who owns this node. Its existence
// is what the kit's scripts check (deploy/lib.sh); the token itself is never
// stored, only its hash.
type Owner struct {
	InstanceID      string      `json:"instance_id"`
	ManagerName     string      `json:"manager_name"`
	ManagerURL      string      `json:"manager_url,omitempty"`
	Fingerprint     string      `json:"fingerprint,omitempty"`
	Product         string      `json:"product"`
	Version         string      `json:"version"`
	Nodes           []OwnerNode `json:"nodes"`
	CallerAddresses []string    `json:"caller_addresses"`
	Management      string      `json:"management,omitempty"`
	Transit         string      `json:"transit,omitempty"`
	Address         string      `json:"address,omitempty"`
	ClaimedAt       time.Time   `json:"claimed_at"`
	ClaimedFrom     string      `json:"claimed_from"`
	UpdatedAt       time.Time   `json:"updated_at"`
	Account         string      `json:"account"`
	TokenPrefix     string      `json:"token_prefix"`
	TokenHash       string      `json:"token_hash"`
}

// AccountName names the owner's token.
const AccountName = "easymanager-owner"

func (s *Server) loadOwner() (*Owner, error) {
	b, err := os.ReadFile(s.cfg.ownerFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var o Owner
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, fmt.Errorf("%s is not valid: %w", s.cfg.ownerFile(), err)
	}
	return &o, nil
}

func (s *Server) saveOwner(o *Owner) error {
	b, _ := json.MarshalIndent(o, "", "  ")
	return writeFile(s.cfg.ownerFile(), append(b, '\n'), 0o600)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func newToken() (token, prefix string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token = "eepdg_" + base64.RawURLEncoding.EncodeToString(b)
	return token, token[:10]
}

// storedOffer is the code's state on disk (the secret is the code's, root only).
type storedOffer struct {
	Offer  *ownerclaim.Offer `json:"offer"`
	Secret []byte            `json:"secret"`
	// Verifier is a preseed offer's verifier (the offer has no code and no secret).
	Verifier []byte `json:"verifier,omitempty"`
}

func (s *Server) loadOffer() (*ownerclaim.Offer, error) {
	b, err := os.ReadFile(s.cfg.offerFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var so storedOffer
	if err := json.Unmarshal(b, &so); err != nil || so.Offer == nil {
		return nil, nil
	}
	so.Offer.Secret, so.Offer.Verifier = so.Secret, so.Verifier
	return Spec.Bind(so.Offer), nil
}

func (s *Server) saveOffer(o *ownerclaim.Offer) error {
	b, _ := json.Marshal(storedOffer{Offer: o, Secret: o.Secret, Verifier: o.Verifier})
	return writeFile(s.cfg.offerFile(), b, 0o600)
}

// certFingerprint is the SHA-256 of the API's certificate.
func (s *Server) certFingerprint() (string, error) {
	c, err := tls.LoadX509KeyPair(s.cfg.certFile(), s.cfg.keyFile())
	if err != nil {
		return "", fmt.Errorf("the API certificate: %w", err)
	}
	return ownerclaim.Fingerprint(c.Certificate[0]), nil
}

// ErrOwnedAlready: the node has an owner.
var ErrOwnedAlready = errors.New("this node is owned already: release it first (POST /api/v1/owner/release as the owner, or `easycore-epdg-api owner-release` as root)")

// CodeInfo is a made owner code: the pasteable code and what to check it against.
type CodeInfo struct {
	Code        string    `json:"code"`
	Expires     time.Time `json:"expires"`
	Address     string    `json:"address"`
	Fingerprint string    `json:"fingerprint"`
}

// MakeCode makes the node's one open owner code (a new one replaces the old).
func (s *Server) MakeCode() (code string, expires time.Time, err error) {
	ci, err := s.MakeCodeInfo()
	if err != nil {
		return "", time.Time{}, err
	}
	return ci.Code, ci.Expires, nil
}

// MakeCodeInfo is MakeCode with the node's address and certificate fingerprint (owner-code --json).
func (s *Server) MakeCodeInfo() (CodeInfo, error) {
	o, err := s.loadOwner()
	if err != nil {
		return CodeInfo{}, err
	}
	if o != nil {
		return CodeInfo{}, ErrOwnedAlready
	}
	ap, err := netip.ParseAddrPort(s.cfg.Listen)
	if err != nil {
		return CodeInfo{}, fmt.Errorf("the listen address %q is not an address and port: %w", s.cfg.Listen, err)
	}
	fp, err := s.certFingerprint()
	if err != nil {
		return CodeInfo{}, err
	}
	of, err := Spec.NewOffer(ap, fp, s.cfg.Now(), CodeTTL)
	if err != nil {
		return CodeInfo{}, err
	}
	if err := s.saveOffer(of); err != nil {
		return CodeInfo{}, err
	}
	s.audit.Write(AuditEntry{Actor: "root", Action: "owner.code", Target: of.ID, Result: "ok"})
	return CodeInfo{Code: of.Code(), Expires: of.Expires, Address: of.Address, Fingerprint: of.Fingerprint}, nil
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func isLocal(r *http.Request) bool {
	a, err := netip.ParseAddr(clientIP(r))
	return err == nil && a.Unmap().IsLoopback()
}

func covers(cidrs []string, a netip.Addr) bool {
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a) {
			return true
		}
		if x, err := netip.ParseAddr(c); err == nil && x == a {
			return true
		}
	}
	return false
}

func checkOwnerIn(in ownerclaim.Owner) (*Owner, error) {
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 128 || in.InstanceID == "" {
		return nil, errors.New("the owner record needs the manager's name and instance ID")
	}
	if len(in.Nodes) > 4 || len(in.CallerAddresses) > 16 {
		return nil, errors.New("the owner record lists too many nodes or caller addresses")
	}
	for _, c := range in.CallerAddresses {
		if _, err := netip.ParsePrefix(c); err != nil {
			if _, err2 := netip.ParseAddr(c); err2 != nil {
				return nil, fmt.Errorf("caller address %q is not an address or CIDR", c)
			}
		}
	}
	o := &Owner{InstanceID: in.InstanceID, ManagerName: in.Name, Product: in.Product, Version: in.Version, Nodes: in.Nodes, CallerAddresses: in.CallerAddresses}
	if o.Nodes == nil {
		o.Nodes = []OwnerNode{}
	}
	if o.CallerAddresses == nil {
		o.CallerAddresses = []string{}
	}
	if len(in.Nodes) > 0 {
		o.ManagerURL, o.Fingerprint = in.Nodes[0].URL, in.Nodes[0].Fingerprint
	}
	return o, nil
}

// hello and claim are the public claim endpoints: the proof of the code is the authentication.
func (s *Server) hello(w http.ResponseWriter, r *http.Request) {
	var h ownerclaim.Hello
	if !s.decode(w, r, &h) || !s.allowClaim(w, r) {
		return
	}
	s.claimMu.Lock()
	defer s.claimMu.Unlock()
	if o, err := s.loadOwner(); err != nil {
		s.fail(w, err)
		return
	} else if o != nil {
		s.problem(w, 409, "owner.owned", "this node is owned already by "+o.ManagerName)
		return
	}
	of, err := s.loadOffer()
	if err != nil {
		s.fail(w, err)
		return
	}
	if of == nil {
		s.protoErr(w, ownerclaim.ErrNoCode)
		return
	}
	if !s.callerAllowed(w, r, of) {
		return
	}
	self := s.nodeInfo(of)
	rep, perr := of.AcceptHello(h, self, s.cfg.Now())
	_ = s.saveOffer(of)
	if perr != nil {
		s.auditRefused(r, "hello", of, perr)
		s.protoErr(w, perr)
		return
	}
	s.json(w, 200, rep)
}

func (s *Server) claim(w http.ResponseWriter, r *http.Request) {
	var c ownerclaim.Claim
	if !s.decode(w, r, &c) || !s.allowClaim(w, r) {
		return
	}
	s.claimMu.Lock()
	defer s.claimMu.Unlock()
	if o, err := s.loadOwner(); err != nil {
		s.fail(w, err)
		return
	} else if o != nil {
		s.problem(w, 409, "owner.owned", "this node is owned already by "+o.ManagerName)
		return
	}
	of, err := s.loadOffer()
	if err != nil {
		s.fail(w, err)
		return
	}
	if of == nil {
		s.protoErr(w, ownerclaim.ErrNoCode)
		return
	}
	if !s.callerAllowed(w, r, of) {
		return
	}
	now := s.cfg.Now()
	acc, perr := of.AcceptClaim(c, now)
	_ = s.saveOffer(of)
	if perr != nil {
		s.auditRefused(r, "claim", of, perr)
		s.protoErr(w, perr)
		return
	}
	rec, err := checkOwnerIn(c.Owner)
	if err != nil {
		s.problem(w, 422, "owner.invalid", err.Error())
		return
	}
	ip := clientIP(r)
	if a, e := netip.ParseAddr(ip); e == nil && len(rec.CallerAddresses) > 0 && !covers(rec.CallerAddresses, a.Unmap()) {
		s.problem(w, 422, "owner.invalid", fmt.Sprintf("the claim came from %s, which caller_addresses does not cover (the owner token would not work from there)", ip))
		return
	}
	tok, prefix := newToken()
	rec.ClaimedAt, rec.UpdatedAt, rec.ClaimedFrom = now.UTC(), now.UTC(), ip
	rec.Account, rec.TokenPrefix, rec.TokenHash = AccountName, prefix, hashToken(tok)
	if err := s.saveOwner(rec); err != nil {
		s.fail(w, err)
		return
	}
	of.MarkUsed(now)
	_ = s.saveOffer(of)
	rep, err := acc.Reply(tok, prefix, AccountName, s.nodeInfo(of))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.audit.Write(AuditEntry{Actor: "EasyManager " + rec.ManagerName, Action: "owner.claim", Target: rec.InstanceID, Result: "ok", Remote: ip,
		Detail: map[string]any{"token_prefix": prefix, "nodes": len(rec.Nodes)}})
	s.json(w, 200, rep)
}

// callerAllowed refuses a claim from an address a preseed does not allow (an ordinary code has no such limit).
func (s *Server) callerAllowed(w http.ResponseWriter, r *http.Request, of *ownerclaim.Offer) bool {
	if of.CallerAllowed(clientIP(r)) {
		return true
	}
	s.audit.Write(AuditEntry{Actor: "anonymous", Action: "owner.claim", Target: of.ID, Result: "denied", Remote: clientIP(r), Detail: map[string]any{"why": "caller not in the preseed's caller addresses"}})
	s.problem(w, 403, "owner.caller", "the owner preseed does not allow a claim from this address")
	return false
}

func (s *Server) nodeInfo(of *ownerclaim.Offer) ownerclaim.NodeInfo {
	h, _ := os.Hostname()
	return ownerclaim.NodeInfo{InstanceID: s.instanceID(), Hostname: h, Version: Version, Address: of.Address, Fingerprint: of.Fingerprint}
}

// instanceID is this node's stable ID (made once, kept in the state dir).
func (s *Server) instanceID() string {
	p := s.cfg.State + "/instance_id"
	if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
		return strings.TrimSpace(string(b))
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	id := "epdg-" + hex.EncodeToString(b)
	_ = writeFile(p, []byte(id+"\n"), 0o644)
	return id
}

func (s *Server) auditRefused(r *http.Request, step string, of *ownerclaim.Offer, err error) {
	var pe *ownerclaim.Error
	if errors.As(err, &pe) && pe.Code == ownerclaim.ErrBadProof.Code {
		s.audit.Write(AuditEntry{Actor: "anonymous", Action: "owner.claim", Target: of.ID, Result: "denied", Remote: clientIP(r),
			Detail: map[string]any{"step": step, "failures": of.Failures, "burnt": of.Burnt}})
	}
}

// authOwner checks the owner token (and the caller address) and returns the owner.
func (s *Server) authOwner(w http.ResponseWriter, r *http.Request) *Owner {
	o, err := s.loadOwner()
	if err != nil {
		s.fail(w, err)
		return nil
	}
	if o == nil {
		s.problem(w, 401, "owner.none", "this node has no owner: claim it with an owner code first")
		return nil
	}
	if !s.allowAuth(r) {
		s.problem(w, 429, "owner.rate", "too many wrong tokens from this address: wait a minute")
		return nil
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" || subtle.ConstantTimeCompare([]byte(hashToken(tok)), []byte(o.TokenHash)) != 1 {
		s.noteAuthFail(r)
		s.problem(w, 401, "owner.token", "the owner token is missing or wrong")
		return nil
	}
	if a, e := netip.ParseAddr(clientIP(r)); e == nil && len(o.CallerAddresses) > 0 && !covers(o.CallerAddresses, a.Unmap()) {
		s.problem(w, 403, "owner.caller", "the owner token does not work from this address")
		return nil
	}
	return o
}

// ownerView is what GET /owner shows.
type ownerView struct {
	Owned       bool        `json:"owned"`
	ManagerName string      `json:"manager_name,omitempty"`
	ManagerURL  string      `json:"manager_url,omitempty"`
	Version     string      `json:"version,omitempty"`
	ClaimedAt   *time.Time  `json:"claimed_at,omitempty"`
	UpdatedAt   *time.Time  `json:"updated_at,omitempty"`
	TokenPrefix string      `json:"token_prefix,omitempty"`
	Account     string      `json:"account,omitempty"`
	Nodes       []OwnerNode `json:"nodes,omitempty"`
	Callers     []string    `json:"caller_addresses,omitempty"`
	Code        *codeView   `json:"code,omitempty"`
}

type codeView struct {
	State     string     `json:"state"`
	ExpiresIn int        `json:"expires_in_s"`
	Expires   *time.Time `json:"expires,omitempty"`
}

func (s *Server) getOwner(w http.ResponseWriter, r *http.Request) {
	o, err := s.loadOwner()
	if err != nil {
		s.fail(w, err)
		return
	}
	v := ownerView{Owned: o != nil}
	if o == nil {
		if of, _ := s.loadOffer(); of != nil {
			now := s.cfg.Now()
			e := of.Expires
			v.Code = &codeView{State: of.State(now), ExpiresIn: int(of.ExpiresIn(now).Seconds()), Expires: &e}
		}
		s.json(w, 200, v)
		return
	}
	// The name and URL are shown to anyone (the kit's scripts print them too); the rest only to the owner.
	v.ManagerName, v.ManagerURL = o.ManagerName, o.ManagerURL
	if tok := r.Header.Get("Authorization"); tok != "" {
		if s.authOwner(w, r) == nil {
			return
		}
		ca, ua := o.ClaimedAt, o.UpdatedAt
		v.Version, v.ClaimedAt, v.UpdatedAt, v.TokenPrefix, v.Account, v.Nodes, v.Callers = o.Version, &ca, &ua, o.TokenPrefix, o.Account, o.Nodes, o.CallerAddresses
	}
	s.json(w, 200, v)
}

func (s *Server) postCode(w http.ResponseWriter, r *http.Request) {
	if !isLocal(r) {
		s.problem(w, 403, "owner.local", "an owner code is made on the node itself: run `easycore-epdg-api owner-code` as root")
		return
	}
	s.mintCode(w)
}

// mintCode answers a code request that came from the node itself (loopback, or the root socket).
func (s *Server) mintCode(w http.ResponseWriter) {
	ci, err := s.MakeCodeInfo()
	if errors.Is(err, ErrOwnedAlready) {
		s.problem(w, 409, "owner.owned", err.Error())
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.json(w, 200, ci)
}

// putOwner takes EasyManager's record (name, version, URL, nodes, callers).
func (s *Server) putOwner(w http.ResponseWriter, r *http.Request) {
	o := s.authOwner(w, r)
	if o == nil {
		return
	}
	var in struct {
		Name            string      `json:"name"`
		Version         string      `json:"version"`
		URL             string      `json:"url"`
		Nodes           []OwnerNode `json:"nodes"`
		CallerAddresses []string    `json:"caller_addresses"`
		Management      string      `json:"management"`
		Transit         string      `json:"transit"`
		Address         string      `json:"address"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	n, err := checkOwnerIn(ownerclaim.Owner{InstanceID: o.InstanceID, Name: in.Name, Product: o.Product, Version: in.Version, Nodes: in.Nodes, CallerAddresses: in.CallerAddresses})
	if err != nil {
		s.problem(w, 422, "owner.invalid", err.Error())
		return
	}
	o.ManagerName, o.Version, o.Nodes, o.CallerAddresses = n.ManagerName, n.Version, n.Nodes, n.CallerAddresses
	if in.URL != "" {
		o.ManagerURL = in.URL
	}
	o.Fingerprint = n.Fingerprint
	o.Management, o.Transit, o.Address = in.Management, in.Transit, in.Address
	o.UpdatedAt = s.cfg.Now().UTC()
	if err := s.saveOwner(o); err != nil {
		s.fail(w, err)
		return
	}
	s.audit.Write(AuditEntry{Action: "owner.record", Result: "ok", Remote: clientIP(r)})
	s.json(w, 200, map[string]any{"ok": true})
}

func (s *Server) rotate(w http.ResponseWriter, r *http.Request) {
	o := s.authOwner(w, r)
	if o == nil {
		return
	}
	tok, prefix := newToken()
	o.TokenHash, o.TokenPrefix, o.UpdatedAt = hashToken(tok), prefix, s.cfg.Now().UTC()
	if err := s.saveOwner(o); err != nil {
		s.fail(w, err)
		return
	}
	s.audit.Write(AuditEntry{Action: "owner.rotate", Result: "ok", Remote: clientIP(r), Detail: map[string]any{"token_prefix": prefix}})
	s.json(w, 200, map[string]any{"token": tok, "token_prefix": prefix, "account": o.Account})
}

func (s *Server) release(w http.ResponseWriter, r *http.Request) {
	o := s.authOwner(w, r)
	if o == nil {
		return
	}
	if err := s.ReleaseOwner("owner " + o.ManagerName); err != nil {
		s.fail(w, err)
		return
	}
	s.json(w, 200, map[string]any{"released": true})
}

// ReleaseOwner removes the owner; the node is standalone again. Audited.
func (s *Server) ReleaseOwner(by string) error {
	if err := os.Remove(s.cfg.ownerFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(s.cfg.offerFile())
	s.audit.Write(AuditEntry{Actor: by, Action: "owner.release", Result: "ok"})
	return nil
}

// ownerNodes lists both nodes of the pair: letter, name, URL and the API certificate pin.
func (s *Server) ownerNodes(w http.ResponseWriter, r *http.Request) {
	if s.authOwner(w, r) == nil {
		return
	}
	site, _ := s.readSite()
	fp, _ := s.certFingerprint()
	var ownSPKI, nextSPKI, nextFP string
	if v, err := s.tlsView(); err == nil {
		ownSPKI, nextSPKI, nextFP = v.Certificate.SPKI, v.Certificate.NextSPKI, v.Certificate.NextFingerprint
	}
	type node struct {
		Letter      string `json:"letter"`
		Name        string `json:"name"`
		URL         string `json:"url"`
		Fingerprint string `json:"fingerprint,omitempty"`
		// SPKI is the SHA-256 of the node's API public key: pin it, it survives certificate renewals. NextSPKI is a staged key
		// (POST /tls/stage), not served yet.
		SPKI            string `json:"spki,omitempty"`
		NextSPKI        string `json:"next_spki,omitempty"`
		NextFingerprint string `json:"next_fingerprint,omitempty"`
		// FingerprintSource says how a node's fingerprint is known: "own" (this node's certificate) or "probe"
		// (the peer's, read by a TLS handshake with its management address; EasyManager compares it with its pin).
		FingerprintSource string `json:"fingerprint_source,omitempty"`
		FingerprintError  string `json:"fingerprint_error,omitempty"`
		Self              bool   `json:"self"`
	}
	port := "8443"
	if _, p, err := net.SplitHostPort(s.cfg.Listen); err == nil {
		port = p
	}
	self := site["NODE_ID"]
	nodes := []node{}
	if self != "" {
		me := node{Letter: self, Name: site["NODE_NAME"], URL: "https://" + net.JoinHostPort(site["MGMT_IP"], port), Fingerprint: fp, SPKI: ownSPKI, NextSPKI: nextSPKI, NextFingerprint: nextFP, FingerprintSource: "own", Self: true}
		peer := node{Letter: map[string]string{"a": "b", "b": "a"}[self], Name: site["PEER_NODE_NAME"], URL: "https://" + net.JoinHostPort(site["PEER_MGMT_IP"], port)}
		if site["PEER_MGMT_IP"] != "" {
			pfp, psp, perr := s.peerPins(r.Context(), net.JoinHostPort(site["PEER_MGMT_IP"], port))
			if perr != nil {
				peer.FingerprintError = perr.Error()
			} else {
				peer.Fingerprint, peer.SPKI, peer.FingerprintSource = pfp, psp, "probe"
			}
		}
		nodes = append(nodes, me, peer)
		if me.Letter > peer.Letter {
			nodes[0], nodes[1] = peer, me
		}
	} else {
		nodes = append(nodes, node{Letter: "a", Name: site["NODE_NAME"], URL: "https://" + s.cfg.Listen, Fingerprint: fp, SPKI: ownSPKI, NextSPKI: nextSPKI, NextFingerprint: nextFP, FingerprintSource: "own", Self: true})
	}
	s.json(w, 200, map[string]any{"nodes": nodes})
}

// peerPins is the leaf fingerprint and the key (SPKI) of the certificate the peer's API presents at addr (a TLS
// handshake only: nothing is sent). They are not authenticated by themselves: EasyManager compares them with its pin.
func (s *Server) peerPins(ctx context.Context, addr string) (fp, spki string, err error) {
	if s.probe != nil {
		fp, err = s.probe(ctx, addr)
		return fp, "", err
	}
	return peerHandshake(ctx, addr)
}

func peerHandshake(ctx context.Context, addr string) (string, string, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} //nolint:gosec // only the leaf's fingerprint is read
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	c, err := d.DialContext(cctx, "tcp", addr)
	if err != nil {
		return "", "", fmt.Errorf("the peer's API does not answer: %w", err)
	}
	defer c.Close()
	cs := c.(*tls.Conn).ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return "", "", errors.New("the peer presented no certificate")
	}
	return ownerclaim.Fingerprint(cs.PeerCertificates[0].Raw), spkiOf(cs.PeerCertificates[0]), nil
}

// ---- rate limits (in memory)

func (s *Server) allowClaim(w http.ResponseWriter, r *http.Request) bool {
	if !s.limit("claim:"+clientIP(r), 20) {
		s.problem(w, 429, "owner.rate", "too many claim attempts from this address: wait a minute")
		return false
	}
	return true
}

func (s *Server) allowAuth(r *http.Request) bool { return s.peek("auth:"+clientIP(r), 10) }
func (s *Server) noteAuthFail(r *http.Request)   { s.limit("auth:"+clientIP(r), 1<<30) }

func (s *Server) limit(key string, max int) bool {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	now := s.cfg.Now()
	b := s.rl[key]
	if now.Sub(b.start) > time.Minute {
		b = bucket{start: now}
	}
	b.n++
	s.rl[key] = b
	return b.n <= max
}

func (s *Server) peek(key string, max int) bool {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	b := s.rl[key]
	return s.cfg.Now().Sub(b.start) > time.Minute || b.n < max
}

type bucket struct {
	start time.Time
	n     int
}

// OwnerSummary is one line for the CLI.
func (s *Server) OwnerSummary() string {
	o, err := s.loadOwner()
	if err != nil {
		return "error: " + err.Error()
	}
	if o == nil {
		return "not owned"
	}
	return fmt.Sprintf("owned by EasyManager %s (%s) since %s", o.ManagerName, o.ManagerURL, o.ClaimedAt.Format(time.RFC3339))
}

// Fingerprint is the API certificate's SHA-256 fingerprint.
func (s *Server) Fingerprint() (string, error) { return s.certFingerprint() }
