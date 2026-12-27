package mgmt

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// masker hides secret values in what mock-restore shows. A secret becomes «secret 1a2b3c4d»: the first 8 hex of
// HMAC-SHA256(value) under a random key made for the stage and kept in memory only, so equal values show equal, a
// changed value shows changed, and nothing about either leaves the host (a plain hash of a short password could be
// brute-forced).
type masker struct {
	key []byte
	hit bool // something was masked
}

func (m *masker) tag(v string) string {
	m.hit = true
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(v))
	return "«secret " + hex.EncodeToString(h.Sum(nil))[:8] + "»"
}

var (
	// a name that holds a secret
	secretName = regexp.MustCompile(`(?i)(key|secret|passw|psk|token|private|hash|digest|credential)`)
	// names that look secret but hold a place, a size or a kind
	plainName = regexp.MustCompile(`(?i)(_(file|path|dir|ttl|age|len|bits|size|id|name|type|alg|algorithm|port|enabled|interval|timeout)|^keepalive.*|^key_?type)$`)
	kvLine    = regexp.MustCompile(`^(\s*(?:-\s+)?(?:export\s+)?)(["']?)([A-Za-z0-9_.\-]+)(["']?)(\s*[:=]\s*)(.*)$`)
	blockOpen = regexp.MustCompile(`^[|>][+-]?[0-9]*$`)
	// FRR and the like: the secret follows a keyword
	wordSecrets = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(message-digest-key\s+[0-9]+\s+\S+\s+)([^\s«]\S*)`),
		regexp.MustCompile(`(?i)(authentication-key\s+)(\S+)`),
		regexp.MustCompile(`(?i)(\b(?:key-string|password|secret)\s+(?:[0-9]\s+)?)([^\s=:]\S*)`),
		regexp.MustCompile(`(?i)(\bPSK\s+)(\S+)`),
		regexp.MustCompile(`(://[^/:@\s]+:)([^@\s]+)(@)`),
	}
)

func secretKeyName(n string) bool { return secretName.MatchString(n) && !plainName.MatchString(n) }

func indentOf(s string) int { return len(s) - len(strings.TrimLeft(s, " \t")) }

// maskValue masks one value, keeping a trailing ; or , and dropping the quotes (so a quoted and a bare copy compare equal).
func (m *masker) maskValue(v string) string {
	v = strings.TrimSpace(v)
	tail := ""
	for strings.HasSuffix(v, ";") || strings.HasSuffix(v, ",") {
		tail = v[len(v)-1:] + tail
		v = strings.TrimSpace(v[:len(v)-1])
	}
	v = strings.Trim(v, `"'`)
	if v == "" {
		return tail
	}
	return m.tag(v) + tail
}

// maskLines masks env, YAML, conf and FRR text line by line.
func (m *masker) maskLines(text string) string {
	lines := strings.Split(text, "\n")
	block := -1 // indent of the secret key whose nested lines are being masked
	for i, ln := range lines {
		if block >= 0 {
			if strings.TrimSpace(ln) == "" {
				continue
			}
			if indentOf(ln) > block {
				lines[i] = m.maskNested(ln)
				continue
			}
			block = -1
		}
		for _, re := range wordSecrets {
			ln = m.maskWords(re, ln)
		}
		if g := kvLine.FindStringSubmatch(ln); g != nil && secretKeyName(g[3]) && !strings.Contains(g[6], "«secret") {
			val := strings.TrimSpace(g[6])
			switch {
			case val == "" || blockOpen.MatchString(val):
				block = indentOf(g[1])
				ln = g[1] + g[2] + g[3] + g[4] + g[5] + val
			default:
				ln = g[1] + g[2] + g[3] + g[4] + g[5] + m.maskValue(val)
			}
		}
		lines[i] = ln
	}
	return strings.Join(lines, "\n")
}

// maskWords masks what follows a keyword; text already masked, and the word inside a tag, are left alone.
func (m *masker) maskWords(re *regexp.Regexp, ln string) string {
	var out strings.Builder
	last := 0
	for _, ix := range re.FindAllStringSubmatchIndex(ln, -1) {
		if strings.HasSuffix(ln[:ix[0]], "«") || strings.HasPrefix(ln[ix[4]:], "«secret") {
			continue
		}
		out.WriteString(ln[last:ix[4]])
		out.WriteString(m.tag(strings.Trim(ln[ix[4]:ix[5]], `"'`)))
		last = ix[5]
	}
	out.WriteString(ln[last:])
	return out.String()
}

// maskNested masks a line under a secret key: whatever it holds.
func (m *masker) maskNested(ln string) string {
	if g := kvLine.FindStringSubmatch(ln); g != nil && strings.TrimSpace(g[6]) != "" {
		return g[1] + g[2] + g[3] + g[4] + g[5] + m.maskValue(g[6])
	}
	ind := ln[:indentOf(ln)]
	rest := strings.TrimSpace(ln)
	dash := ""
	if strings.HasPrefix(rest, "- ") {
		dash, rest = "- ", strings.TrimSpace(rest[2:])
	}
	return ind + dash + m.maskValue(rest)
}

// maskJSON masks the values of secret keys and re-renders the document in a stable form.
func (m *masker) maskJSON(data []byte) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", false
	}
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case map[string]any:
			for k, e := range t {
				if secretKeyName(k) && e != nil {
					b, _ := json.Marshal(e)
					t[k] = m.tag(string(b))
				} else {
					t[k] = walk(e)
				}
			}
			return t
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
		}
		return x
	}
	b, err := json.MarshalIndent(walk(v), "", "  ")
	if err != nil {
		return "", false
	}
	return string(b) + "\n", true
}

// maskPEM shows certificates as subject, SANs, expiry and SPKI pin, and private keys as type and fingerprint only.
func (m *masker) maskPEM(data []byte) string {
	m.hit = true
	var out strings.Builder
	rest := data
	for {
		blk, r := pem.Decode(rest)
		if blk == nil {
			break
		}
		rest = r
		switch {
		case blk.Type == "CERTIFICATE":
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				fmt.Fprintf(&out, "certificate (unreadable): %s\n", m.tag(string(blk.Bytes)))
				continue
			}
			sans := append(append([]string{}, c.DNSNames...), c.EmailAddresses...)
			for _, ip := range c.IPAddresses {
				sans = append(sans, ip.String())
			}
			spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
			fmt.Fprintf(&out, "certificate:\n  subject: %s\n  issuer: %s\n  sans: %s\n  not_after: %s\n  spki_sha256: %s\n",
				c.Subject, c.Issuer, strings.Join(sans, ", "), c.NotAfter.UTC().Format("2006-01-02T15:04:05Z"), hex.EncodeToString(spki[:]))
		case strings.Contains(blk.Type, "PRIVATE KEY"):
			fmt.Fprintf(&out, "private key: %s\n  fingerprint: %s\n", blk.Type, m.keyPrint(blk))
		default:
			fmt.Fprintf(&out, "PEM block %s: %s\n", blk.Type, m.tag(string(blk.Bytes)))
		}
	}
	if t := strings.TrimSpace(string(rest)); t != "" {
		out.WriteString(m.maskLines(string(rest)))
	}
	return out.String()
}

// keyPrint is the SPKI sha256 of the key's public half when the key can be read, else an HMAC tag (the key is never shown).
func (m *masker) keyPrint(blk *pem.Block) string {
	var k any
	var err error
	switch blk.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(blk.Bytes)
	default:
		err = fmt.Errorf("unsupported")
	}
	if err == nil {
		if sg, ok := k.(crypto.Signer); ok {
			if der, e := x509.MarshalPKIXPublicKey(sg.Public()); e == nil {
				h := sha256.Sum256(der)
				return "spki-sha256:" + hex.EncodeToString(h[:])
			}
		}
	}
	return m.tag(string(blk.Bytes))
}

// wholeSecret is a file that is nothing but a key: the HA pair key, the WireGuard key.
func wholeSecret(p string) bool {
	b := path.Base(p)
	return strings.HasSuffix(b, ".key") || strings.HasSuffix(b, ".pending") || strings.HasSuffix(b, ".secret")
}

// render is the text shown for a file: masked as its kind needs.
func (m *masker) render(p string, data []byte) string {
	trim := bytes.TrimSpace(data)
	if bytes.Contains(trim, []byte("-----BEGIN ")) {
		return m.maskPEM(data)
	}
	if wholeSecret(p) {
		if len(trim) == 0 {
			return ""
		}
		return m.tag(string(trim)) + "\n"
	}
	if strings.HasSuffix(p, ".json") {
		if s, ok := m.maskJSON(data); ok {
			return s
		}
	}
	return m.maskLines(string(data))
}

// diffCount is how many lines differ between two texts (a changed line counts once).
func diffCount(a, b string) int {
	count := map[string]int{}
	for _, l := range strings.Split(a, "\n") {
		count[l]++
	}
	for _, l := range strings.Split(b, "\n") {
		count[l]--
	}
	var pos, neg int
	for _, c := range count {
		if c > 0 {
			pos += c
		} else {
			neg -= c
		}
	}
	if neg > pos {
		return neg
	}
	return pos
}
