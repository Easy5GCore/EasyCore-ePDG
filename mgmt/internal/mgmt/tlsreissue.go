package mgmt

// The API certificate follows a management re-address.
//
// deploy/api.sh puts the management address into the certificate's subjectAltName when it makes it. When the address
// changes (System > Network > Management, confirmed) the certificate would keep listing the old one, and a client that
// checks names would refuse the new address. The commit therefore signs the certificate again, the way the products
// renew theirs: the KEY STAYS, so the SPKI pin an owner holds is still valid and nothing has to be re-pinned, and only
// the names change (the new address is added; the old one leaves when the change removed it). Only a certificate this
// kit made (self-signed) is touched: an uploaded one is the operator's, and the commit says so in the job log. A
// certificate staged for a later key change is signed again with ITS key, so its acknowledged SPKI stays valid too.

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
	"github.com/Easy5GCore/EasyCore-HA/ownerclaim"
)

// errNotOurs: the certificate is not self-signed (an uploaded one), so its names are not the kit's to change.
var errNotOurs = errors.New("the certificate is not self-signed (it was uploaded): its names are left as they are")

// resign signs the self-signed certificate crtPEM again with its own key: the addresses in add join its subject
// alternative names, those in drop leave. changed is false (and out nil) when the names would stay the same.
func resign(crtPEM, keyPEM []byte, add, drop []netip.Addr, now time.Time) (out []byte, changed bool, err error) {
	blk, _ := pem.Decode(crtPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, false, errors.New("the certificate is not PEM")
	}
	cur, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, false, err
	}
	// Self-signed: issuer and subject are the same name and its own key signed it (openssl's carry CA:TRUE, Go's
	// do not, so the CA bit is not asked for).
	if !bytes.Equal(cur.RawSubject, cur.RawIssuer) || cur.CheckSignature(cur.SignatureAlgorithm, cur.RawTBSCertificate, cur.Signature) != nil {
		return nil, false, errNotOurs
	}
	key, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, false, err
	}
	if spkiOf(cur) != spkiOfKey(key) {
		return nil, false, errors.New("the key does not belong to the certificate")
	}
	have := map[netip.Addr]bool{}
	for _, ip := range cur.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			have[a.Unmap()] = true
		}
	}
	want := map[netip.Addr]bool{}
	for a := range have {
		want[a] = true
	}
	for _, a := range drop {
		delete(want, a.Unmap())
	}
	for _, a := range add {
		want[a.Unmap()] = true
	}
	if len(want) == len(have) {
		same := true
		for a := range want {
			same = same && have[a]
		}
		if same {
			return nil, false, nil
		}
	}
	if len(want) == 0 && len(cur.DNSNames) == 0 {
		return nil, false, errors.New("the certificate would name nothing")
	}
	var ips []net.IP
	for a := range want {
		ips = append(ips, net.IP(a.AsSlice()))
	}
	sort.Slice(ips, func(i, j int) bool { return string(ips[i]) < string(ips[j]) })
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, false, err
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: cur.Subject, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: cur.KeyUsage, ExtKeyUsage: cur.ExtKeyUsage, BasicConstraintsValid: true, DNSNames: cur.DNSNames, IPAddresses: ips}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, false, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), true, nil
}

func parsePrivateKey(b []byte) (crypto.Signer, error) {
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, errors.New("the key is not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(p.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	if k, err := x509.ParseECPrivateKey(p.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(p.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("unsupported private key")
}

// spkiOfKey is spkiOf for a private key: the pin of the key's public half.
func spkiOfKey(k crypto.Signer) string {
	der, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		return ""
	}
	return spkiOf(&x509.Certificate{RawSubjectPublicKeyInfo: der})
}

// followCertificate signs the served certificate (and a staged one) again for the new management address. A failure
// is logged and does not fail the re-address: the old names still work for a client that does not check them, and
// `api.sh install --new-cert` does the same by hand.
func (e *kindEnv) followCertificate(c *hostjob.Call, a mgmtArgs) {
	add, drop := listenChange(a)
	if len(add) == 0 && len(drop) == 0 {
		return
	}
	crt, key, meta := e.cfg.certFile(), e.cfg.keyFile(), e.cfg.certFile()+".next.json"
	for _, p := range [][2]string{{crt, key}, {crt + ".next", key + ".next"}} {
		e.resignPair(c, p[0], p[1], p[0] == crt+".next", meta, add, drop)
	}
}

func (e *kindEnv) resignPair(c *hostjob.Call, crtPath, keyPath string, staged bool, metaPath string, add, drop []netip.Addr) {
	what := "the API certificate"
	if staged {
		what = "the staged API certificate"
	}
	crtPEM, err := e.h.ReadFile(crtPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			c.Logf("%s was not renewed: %v", what, err)
		}
		return
	}
	keyPEM, err := e.h.ReadFile(keyPath)
	if err != nil {
		c.Logf("%s was not renewed: %v", what, err)
		return
	}
	out, changed, err := resign(crtPEM, keyPEM, add, drop, e.now())
	switch {
	case errors.Is(err, errNotOurs):
		c.Logf("%s: %v", what, err)
		return
	case err != nil:
		c.Logf("%s was not renewed: %v", what, err)
		return
	case !changed:
		return
	}
	mode := os.FileMode(0o600)
	if m, err := e.h.Stat(crtPath); err == nil {
		mode = m
	}
	if err := e.h.WriteFile(crtPath, out, mode); err != nil {
		c.Logf("%s was not renewed: %v", what, err)
		return
	}
	c.Logf("%s now names %s; its key is unchanged, so the SPKI pin holds", what, certIPs(out))
	if staged {
		e.updateStageRecord(c, metaPath, out)
	}
}

// updateStageRecord gives the stage record (POST /tls/stage) the fingerprint of the certificate signed again; the
// SPKI, and with it the owner's acknowledgement, does not change.
func (e *kindEnv) updateStageRecord(c *hostjob.Call, path string, crtPEM []byte) {
	b, err := e.h.ReadFile(path)
	if err != nil {
		return
	}
	var st tlsStage
	if err := json.Unmarshal(b, &st); err != nil {
		return
	}
	blk, _ := pem.Decode(crtPEM)
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return
	}
	st.Fingerprint, st.NotAfter = ownerclaim.Fingerprint(leaf.Raw), leaf.NotAfter
	nb, _ := json.Marshal(st)
	if err := e.h.WriteFile(path, nb, 0o600); err != nil {
		c.Logf("the stage record was not updated: %v", err)
	}
}

// listenChange are the addresses the certificate gains and loses: the new listen address joins; the old one leaves
// unless it is still an address of the management NIC.
func listenChange(a mgmtArgs) (add, drop []netip.Addr) {
	o, n := hostOf(a.ListenOld), hostOf(a.ListenNew)
	if n.IsValid() && n != o {
		add = append(add, n)
	}
	if o.IsValid() && o != n {
		still := false
		for _, x := range a.New.IPs() {
			still = still || x.Unmap() == o
		}
		if !still {
			drop = append(drop, o)
		}
	}
	return add, drop
}

func hostOf(listen string) netip.Addr {
	ap, err := netip.ParseAddrPort(listen)
	if err != nil || ap.Addr().IsUnspecified() {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// certIPs lists the addresses a PEM certificate names, for the job log.
func certIPs(crtPEM []byte) string {
	blk, _ := pem.Decode(crtPEM)
	if blk == nil {
		return "?"
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "?"
	}
	var l []string
	for _, ip := range cert.IPAddresses {
		l = append(l, ip.String())
	}
	return strings.Join(l, ", ")
}
