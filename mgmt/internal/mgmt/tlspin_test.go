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
	"os"
	"path/filepath"
	"testing"
	"time"
)

func jsonField(t *testing.T, b []byte, path ...string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err, string(b))
	}
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[p]
	}
	s, _ := cur.(string)
	return s
}

func TestStageAckActivate(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "GET", "/api/v1/tls", tok, nil)
	if c != 200 {
		t.Fatal(c, string(b))
	}
	cur := jsonField(t, b, "certificate", "spki")
	if cur == "" {
		t.Fatal("no spki")
	}
	// Nothing staged: activation is refused.
	if c, _ := e.do(t, "POST", "/api/v1/tls/activate", tok, map[string]any{"spki": cur}); c != 409 {
		t.Fatalf("activate without a stage: %d", c)
	}
	c, b = e.do(t, "POST", "/api/v1/tls/stage", tok, map[string]any{"source": "issue"})
	if c != 201 {
		t.Fatal(c, string(b))
	}
	next := jsonField(t, b, "staged", "spki")
	if next == "" || next == cur || jsonField(t, b, "certificate", "next_spki") != next || jsonField(t, b, "certificate", "spki") != cur {
		t.Fatalf("stage: %s", b)
	}
	// The node row announces it.
	_, b = e.do(t, "GET", "/api/v1/owner/nodes", tok, nil)
	var nodes struct {
		Nodes []struct {
			SPKI     string `json:"spki"`
			NextSPKI string `json:"next_spki"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(b, &nodes); err != nil || len(nodes.Nodes) == 0 {
		t.Fatal(err, string(b))
	}
	if nodes.Nodes[0].SPKI != cur || nodes.Nodes[0].NextSPKI != next {
		t.Fatalf("owner/nodes: %s", b)
	}
	// Without the acknowledgement the node refuses.
	if c, b := e.do(t, "POST", "/api/v1/tls/activate", tok, map[string]any{"spki": next}); c != 409 || jsonField(t, b, "code") != "tls.not_acknowledged" {
		t.Fatalf("activate without the ack: %d %s", c, b)
	}
	if got, _ := e.s.servedLeaf(); spkiOf(got) != cur {
		t.Fatal("served without the acknowledgement")
	}
	// A wrong key is not acknowledged; the right one is.
	if c, _ := e.do(t, "POST", "/api/v1/owner/pins/ack", tok, map[string]any{"spki": cur}); c != 422 {
		t.Fatalf("ack of the wrong key: %d", c)
	}
	if c, b := e.do(t, "POST", "/api/v1/owner/pins/ack", tok, map[string]any{"spki": next}); c != 200 {
		t.Fatal(c, string(b))
	}
	c, b = e.do(t, "POST", "/api/v1/tls/activate", tok, map[string]any{"spki": next})
	if c != 200 {
		t.Fatal(c, string(b))
	}
	if got, _ := e.s.servedLeaf(); spkiOf(got) != next {
		t.Fatal("the new key is not served")
	}
	if x, _ := e.s.loadStage(); x != nil {
		t.Fatal("still staged")
	}
	// The running server picks the new pair up without a restart.
	h := &certHolder{crt: e.s.cfg.certFile(), key: e.s.cfg.keyFile()}
	got, err := h.get(nil)
	if err != nil {
		t.Fatal(err)
	}
	if l, _ := x509.ParseCertificate(got.Certificate[0]); spkiOf(l) != next {
		t.Fatal("the holder serves the old key")
	}
}

func TestActivateForceWarnsAndDiscard(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	c, b := e.do(t, "POST", "/api/v1/tls/stage", tok, map[string]any{})
	if c != 201 {
		t.Fatal(c, string(b))
	}
	next := jsonField(t, b, "staged", "spki")
	c, b = e.do(t, "POST", "/api/v1/tls/activate", tok, map[string]any{"spki": next, "force": true})
	if c != 200 {
		t.Fatal(c, string(b))
	}
	var out struct {
		Warnings []string `json:"warnings"`
	}
	_ = json.Unmarshal(b, &out)
	if len(out.Warnings) != 1 {
		t.Fatalf("a forced switch must warn: %s", b)
	}
	// Discard drops a stage.
	e.do(t, "POST", "/api/v1/tls/stage", tok, map[string]any{})
	if c, _ := e.do(t, "DELETE", "/api/v1/tls/stage", tok, nil); c != 200 {
		t.Fatal(c)
	}
	if x, _ := e.s.loadStage(); x != nil {
		t.Fatal("still staged")
	}
}

// The API's key is not changed behind the owner's back: staging the very same certificate and key changes nothing to pin.
func TestStageSameKeyNeedsNoAck(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	crt, key := mustRead(e.s.cfg.certFile()), mustRead(e.s.cfg.keyFile())
	c, b := e.do(t, "POST", "/api/v1/tls/stage", tok, map[string]any{"source": "upload", "certificate": string(crt), "key": string(key)})
	if c != 201 {
		t.Fatal(c, string(b))
	}
	var st struct{ Staged struct{ KeyChanged bool } }
	_ = json.Unmarshal(b, &st)
	next := jsonField(t, b, "staged", "spki")
	if c, b := e.do(t, "POST", "/api/v1/tls/activate", tok, map[string]any{"spki": next}); c != 200 {
		t.Fatalf("an unchanged key waited for an ack: %d %s", c, b)
	}
}

func pki(t *testing.T, fqdn string, usage x509.KeyUsage) (caPEM, crtPEM, keyPEM []byte) {
	t.Helper()
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ct := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Own CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cd, _ := x509.CreateCertificate(rand.Reader, ct, ct, &ck.PublicKey, ck)
	cc, _ := x509.ParseCertificate(cd)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: fqdn}, DNSNames: []string{fqdn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour * 30), KeyUsage: usage}
	ld, _ := x509.CreateCertificate(rand.Reader, lt, cc, &lk.PublicKey, ck)
	kb, _ := x509.MarshalECPrivateKey(lk)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cd}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ld}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func TestPutOwnIKECertificates(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	if err := os.MkdirAll(filepath.Join(e.s.cfg.Prefix, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(e.s.cfg.Prefix, "certs", "epdg.crt"), []byte("old"), 0o644)
	ca, crt, key := pki(t, "epdg.epc.mnc001.mcc001.pub.3gppnetwork.org", x509.KeyUsageDigitalSignature)
	body := map[string]any{"ca": string(ca), "certificate": string(crt), "key": string(key)}
	if c, _ := e.do(t, "PUT", "/api/v1/certs", tok, body); c != 422 {
		t.Fatalf("without confirm: %d", c)
	}
	// A certificate without the digital-signature key usage is refused.
	ca2, crt2, key2 := pki(t, "epdg.example", x509.KeyUsageKeyEncipherment)
	if c, b := e.do(t, "PUT", "/api/v1/certs", tok, map[string]any{"ca": string(ca2), "certificate": string(crt2), "key": string(key2), "confirm": true}); c != 422 {
		t.Fatalf("key usage: %d %s", c, b)
	}
	// Another CA than the one it chains to is refused.
	if c, _ := e.do(t, "PUT", "/api/v1/certs", tok, map[string]any{"ca": string(ca2), "certificate": string(crt), "key": string(key), "confirm": true}); c != 422 {
		t.Fatalf("wrong CA: %d", c)
	}
	body["confirm"] = true
	c, b := e.do(t, "PUT", "/api/v1/certs", tok, body)
	if c != 202 {
		t.Fatal(c, string(b))
	}
	j := waitJob(t, e, tok, jsonField(t, b, "job_id"))
	if j.State != JobDone {
		t.Fatalf("job %+v", j)
	}
	dir := filepath.Join(e.s.cfg.Prefix, "certs")
	if got := mustRead(filepath.Join(dir, "epdg.crt")); string(got) != string(crt) {
		t.Fatal("the certificate was not installed")
	}
	if st, err := os.Stat(filepath.Join(dir, "epdg.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal("the key's mode", err)
	}
	if m, _ := filepath.Glob(dir + ".bak-*"); len(m) != 1 {
		t.Fatalf("the old certificates were not kept: %v", m)
	}
}
