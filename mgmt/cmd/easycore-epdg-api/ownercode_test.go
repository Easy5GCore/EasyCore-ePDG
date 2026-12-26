package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-ePDG/mgmt/internal/mgmt"
)

// With the API not running (no root socket), owner-code makes the code itself, with the node's address and pin
// (what `owner-code --json` prints).
func TestOwnerCodeFallsBackToMakingItDirectly(t *testing.T) {
	dir := t.TempDir()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kb, _ := x509.MarshalECPrivateKey(k)
	_ = os.MkdirAll(filepath.Join(dir, "etc", "tls"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "etc", "tls", "api.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "etc", "tls", "api.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	cfg := mgmt.Config{Listen: "192.0.2.101:8443", Etc: filepath.Join(dir, "etc"), State: filepath.Join(dir, "state"), AuditLog: filepath.Join(dir, "audit.jsonl"),
		LocalSock: filepath.Join(dir, "run", "none.sock")}
	s := mgmt.New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ci, err := ownerCode(s, cfg)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := s.Fingerprint()
	if !strings.HasPrefix(ci.Code, mgmt.Spec.CodePrefix) || ci.Address != "192.0.2.101:8443" || ci.Fingerprint != fp {
		t.Fatalf("%+v", ci)
	}
}
