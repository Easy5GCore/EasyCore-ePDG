package mgmt

// The release bundle's manifest, written by tools/make-bundle.sh through `easycore-epdg-api bundle-manifest` and
// signed by `bundle-sign`. Both work on the unpacked tree, so the manifest lists exactly what the tarball will hold.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/release"
)

// WriteBundleManifest writes dir/release.json: product easycore-epdg, the version, the full commit and every file
// under dir with its sha256 and size. The bundle needs no internet (offline).
func WriteBundleManifest(dir, version, commit, minUpgradeFrom string) error {
	return writeBundleManifest(dir, version, commit, minUpgradeFrom, true)
}

// writeBundleManifest is WriteBundleManifest; check false skips the kit-bundle checks (tests build broken bundles).
func writeBundleManifest(dir, version, commit, minUpgradeFrom string, check bool) error {
	if !reCommit.MatchString(commit) {
		return errors.New("the commit is the full 40-character commit the kit bundle holds")
	}
	m := release.Manifest{Product: ReleaseProduct, Version: version, Commit: commit, BuiltAt: time.Now().UTC().Truncate(time.Second), MinUpgradeFrom: minUpgradeFrom, Offline: true}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == release.ManifestName || rel == release.SignatureName {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file: a bundle holds no links", rel)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		m.Files = append(m.Files, release.File{Path: rel, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))})
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	if err := m.Validate(); err != nil {
		return err
	}
	if check {
		if err := checkBundle(&m); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, release.ManifestName), append(b, '\n'), 0o644)
}

// SignBundleManifest writes dir/release.sig: the ed25519 signature of dir/release.json (the key file is a PEM PKCS#8
// key, or a 32-byte seed or 64-byte key as hex or base64).
func SignBundleManifest(dir, keyFile string) error {
	kb, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	priv, err := parseEd25519(kb)
	if err != nil {
		return err
	}
	mb, err := os.ReadFile(filepath.Join(dir, release.ManifestName))
	if err != nil {
		return err
	}
	if _, err := release.ParseManifest(mb); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, release.SignatureName), []byte(hex.EncodeToString(ed25519.Sign(priv, mb))+"\n"), 0o644)
}

func parseEd25519(b []byte) (ed25519.PrivateKey, error) {
	if blk, _ := pem.Decode(b); blk != nil {
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		pk, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("not an ed25519 key")
		}
		return pk, nil
	}
	s := strings.TrimSpace(string(b))
	for _, dec := range []func(string) ([]byte, error){hex.DecodeString, base64.StdEncoding.DecodeString} {
		if raw, err := dec(s); err == nil {
			switch len(raw) {
			case ed25519.SeedSize:
				return ed25519.NewKeyFromSeed(raw), nil
			case ed25519.PrivateKeySize:
				return ed25519.PrivateKey(raw), nil
			}
		}
	}
	return nil, errors.New("the key is not PEM, nor 32 or 64 bytes as hex or base64")
}
