package mgmt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var certNow = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

// kitCert makes the certificate deploy/api.sh makes: self-signed, CN easycore-epdg-api, the management address and the
// host name in the SAN.
func kitCert(t *testing.T, ip, host string) (crt, key []byte, k *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "easycore-epdg-api"}, NotBefore: certNow.Add(-24 * time.Hour),
		NotAfter: certNow.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, DNSNames: []string{host}, IPAddresses: []net.IP{net.ParseIP(ip)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), k
}

func parseCert(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(pemBytes)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ipsOf(c *x509.Certificate) string {
	var l []string
	for _, ip := range c.IPAddresses {
		l = append(l, ip.String())
	}
	return strings.Join(l, ",")
}

func TestResignKeepsTheKeyAndChangesTheNames(t *testing.T) {
	crt, key, _ := kitCert(t, "192.0.2.10", "epdg-a.example.test")
	old := parseCert(t, crt)
	out, changed, err := resign(crt, key, []netip.Addr{netip.MustParseAddr("192.0.2.50")}, []netip.Addr{netip.MustParseAddr("192.0.2.10")}, certNow)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	c := parseCert(t, out)
	if spkiOf(c) != spkiOf(old) {
		t.Fatalf("the key changed: %s -> %s", spkiOf(old), spkiOf(c))
	}
	if ipsOf(c) != "192.0.2.50" || len(c.DNSNames) != 1 || c.DNSNames[0] != "epdg-a.example.test" || c.Subject.CommonName != "easycore-epdg-api" {
		t.Errorf("names: ips=%s dns=%v cn=%s", ipsOf(c), c.DNSNames, c.Subject.CommonName)
	}
	if c.SerialNumber.Cmp(old.SerialNumber) == 0 || string(c.Raw) == string(old.Raw) {
		t.Error("not a new certificate")
	}
	if err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		t.Errorf("not self-signed: %v", err)
	}
	if err := c.VerifyHostname("192.0.2.50"); err != nil {
		t.Errorf("the new address is not covered: %v", err)
	}
	if !c.NotAfter.After(certNow.AddDate(9, 0, 0)) || c.NotBefore.After(certNow) {
		t.Errorf("validity %s - %s", c.NotBefore, c.NotAfter)
	}
	// Adding keeps the old address (the new one joins the SAN).
	out, _, err = resign(crt, key, []netip.Addr{netip.MustParseAddr("192.0.2.50")}, nil, certNow)
	if err != nil {
		t.Fatal(err)
	}
	if got := ipsOf(parseCert(t, out)); got != "192.0.2.10,192.0.2.50" {
		t.Errorf("added: %s", got)
	}
}

func TestResignLeavesWhatItDoesNotOwn(t *testing.T) {
	crt, key, _ := kitCert(t, "192.0.2.10", "epdg-a.example.test")
	add := []netip.Addr{netip.MustParseAddr("192.0.2.50")}
	// The names already match: nothing to do.
	if out, changed, err := resign(crt, key, []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil, certNow); err != nil || changed || out != nil {
		t.Errorf("same names: changed=%v err=%v", changed, err)
	}
	// An uploaded certificate (signed by a CA) is the operator's.
	ca, caKey, _ := kitCert(t, "192.0.2.1", "ca.example.test")
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caCert := parseCert(t, ca)
	cb, _ := pem.Decode(caKey)
	ck, _ := x509.ParsePKCS8PrivateKey(cb.Bytes)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "epdg-a.example.test"}, NotBefore: certNow.Add(-time.Hour), NotAfter: certNow.AddDate(1, 0, 0),
		IPAddresses: []net.IP{net.ParseIP("192.0.2.10")}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, ck)
	lb, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	if _, _, err := resign(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: lb}), add, nil, certNow); err != errNotOurs {
		t.Errorf("uploaded: %v", err)
	}
	// A key that is not the certificate's.
	_, otherKey, _ := kitCert(t, "192.0.2.77", "x.example.test")
	if _, _, err := resign(crt, otherKey, add, nil, certNow); err == nil {
		t.Error("another key was accepted")
	}
	if _, _, err := resign([]byte("junk"), key, add, nil, certNow); err == nil {
		t.Error("junk accepted")
	}
}

func TestListenChange(t *testing.T) {
	m := func(addrs ...string) mgmtArgs {
		a := mgmtArgs{ListenOld: "192.0.2.10:8443", ListenNew: "192.0.2.50:8443"}
		a.New.Addresses = addrs
		return a
	}
	add, drop := listenChange(m("192.0.2.50/24"))
	if len(add) != 1 || add[0].String() != "192.0.2.50" || len(drop) != 1 || drop[0].String() != "192.0.2.10" {
		t.Errorf("add %v drop %v", add, drop)
	}
	// The old address stays on the NIC: it stays in the certificate.
	add, drop = listenChange(m("192.0.2.50/24", "192.0.2.10/24"))
	if len(add) != 1 || len(drop) != 0 {
		t.Errorf("add %v drop %v", add, drop)
	}
	// The listen address did not change (a gateway or DNS change): nothing.
	same := mgmtArgs{ListenOld: "192.0.2.10:8443", ListenNew: "192.0.2.10:8443"}
	if add, drop := listenChange(same); len(add)+len(drop) != 0 {
		t.Errorf("add %v drop %v", add, drop)
	}
	if add, drop := listenChange(mgmtArgs{ListenOld: "192.0.2.10:8443", ListenNew: "0.0.0.0:8443"}); len(add) != 0 || len(drop) != 1 {
		t.Errorf("wildcard: add %v drop %v", add, drop)
	}
}

func TestManagementConfirmSignsTheCertificateAgainWithTheSameKey(t *testing.T) {
	o := newOSTest(t)
	cfg := o.env.s.cfg
	crt, key, _ := kitCert(t, "192.0.2.10", "epdg-a.example.test")
	scrt, skey, _ := kitCert(t, "192.0.2.10", "epdg-a.example.test")
	o.h.put(cfg.certFile(), string(crt))
	o.h.put(cfg.keyFile(), string(key))
	o.h.put(cfg.certFile()+".next", string(scrt))
	o.h.put(cfg.keyFile()+".next", string(skey))
	st := tlsStage{Source: "issue", Fingerprint: "AA:BB", SPKI: spkiOf(parseCert(t, scrt)), KeyChanged: true, Acks: map[string]time.Time{"owner": certNow}}
	sb, _ := json.Marshal(st)
	o.h.put(cfg.certFile()+".next.json", string(sb))
	before, beforeStaged := spkiOf(parseCert(t, crt)), spkiOf(parseCert(t, scrt))

	code, m, raw := o.call(t, "PUT", "/api/v1/system/network/management", newPut())
	if code != 202 {
		t.Fatalf("put: %d %s", code, raw)
	}
	id := m["job_id"].(string)
	// Nothing is signed again before the confirm: the old address is still the node's.
	if got := ipsOf(parseCert(t, o.h.files[cfg.certFile()])); got != "192.0.2.10" {
		t.Fatalf("certificate changed before the confirm: %s", got)
	}
	if code, _, raw = o.on(t, "192.0.2.50", "POST", "/api/v1/system/network/management/confirm", nil); code != 200 {
		t.Fatalf("confirm: %d %s", code, raw)
	}
	if jobState(t, o, id) != "done" {
		t.Fatalf("state %s", jobState(t, o, id))
	}
	c := parseCert(t, o.h.files[cfg.certFile()])
	if ipsOf(c) != "192.0.2.50" || spkiOf(c) != before {
		t.Errorf("served certificate: ips=%s key unchanged=%v", ipsOf(c), spkiOf(c) == before)
	}
	if string(o.h.files[cfg.keyFile()]) != string(key) {
		t.Error("the key file was rewritten")
	}
	if mode := o.h.modes[cfg.certFile()]; mode != 0o644 { // the mode it had (the test host put it at 0644)
		t.Errorf("mode %v", mode)
	}
	sc := parseCert(t, o.h.files[cfg.certFile()+".next"])
	if ipsOf(sc) != "192.0.2.50" || spkiOf(sc) != beforeStaged {
		t.Errorf("staged certificate: ips=%s key unchanged=%v", ipsOf(sc), spkiOf(sc) == beforeStaged)
	}
	var rec tlsStage
	if err := json.Unmarshal(o.h.files[cfg.certFile()+".next.json"], &rec); err != nil || rec.SPKI != beforeStaged || rec.Fingerprint == "AA:BB" || rec.Acks["owner"].IsZero() {
		t.Errorf("stage record %+v %v", rec, err)
	}
}

func TestManagementConfirmWithoutCertificateFiles(t *testing.T) {
	o := newOSTest(t)
	cfg := o.env.s.cfg
	// No certificate files at all (the test host has none): the confirm still succeeds.
	_, m, _ := o.call(t, "PUT", "/api/v1/system/network/management", newPut())
	if code, _, raw := o.on(t, "192.0.2.50", "POST", "/api/v1/system/network/management/confirm", nil); code != 200 {
		t.Fatalf("confirm: %d %s", code, raw)
	}
	if jobState(t, o, m["job_id"].(string)) != "done" {
		t.Fatal("the job did not finish")
	}
	if _, ok := o.h.files[cfg.certFile()]; ok {
		t.Error("a certificate appeared")
	}
}
