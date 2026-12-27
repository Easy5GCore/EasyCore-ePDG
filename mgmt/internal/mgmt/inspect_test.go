package mgmt

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

const (
	bkPass      = "correct-horse-battery"
	secOSPF     = "ospfS3cretKey-77"
	secPSK      = "psk-VALUE-do-not-leak-1"
	secPair     = "PAIRKEY-do-not-leak-2"
	secWG       = "WGPRIVKEY-do-not-leak-3="
	secOwner    = "ownerhash-do-not-leak-4"
	secOldPSK   = "psk-OLD-value-do-not-leak-5"
	secPassword = "pw-do-not-leak-6"
)

func testCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "epdg.example.test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"epdg.example.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

// makeBackup builds a backup archive the way deploy/backup.sh does (manifest.json + files/), encrypted with a passphrase.
func makeBackup(t *testing.T, files map[string][]byte, pass string) []byte {
	t.Helper()
	type mf struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Mode   string `json:"mode"`
		Owner  string `json:"owner"`
		Size   int    `json:"size"`
	}
	m := struct {
		Format   int    `json:"format"`
		SiteFile string `json:"site_file"`
		Prefix   string `json:"prefix"`
		Files    []mf   `json:"files"`
	}{Format: 1, SiteFile: "/etc/epdg/site.env", Prefix: "/opt/epdg"}
	for p, c := range files {
		h := sha256.Sum256(c)
		m.Files = append(m.Files, mf{p, hex.EncodeToString(h[:]), "644", "root:root", len(c)})
	}
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	put := func(name string, c []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(c)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(c)
	}
	mb, _ := json.Marshal(m)
	put("manifest.json", mb)
	for p, c := range files {
		put("files"+p, c)
	}
	_ = tw.Close()
	return encryptAge(t, tb.Bytes(), pass)
}

func encryptAge(t *testing.T, plain []byte, pass string) []byte {
	t.Helper()
	rcp, err := age.NewScryptRecipient(pass)
	if err != nil {
		t.Fatal(err)
	}
	rcp.SetWorkFactor(10)
	var out bytes.Buffer
	w, err := age.Encrypt(&out, rcp)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(plain)
	_ = w.Close()
	return out.Bytes()
}

// host writes the live side of the test: files under HostRoot.
func writeLive(t *testing.T, e *env, p, c string) {
	t.Helper()
	full := filepath.Join(e.s.cfg.HostRoot, p)
	_ = os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
		t.Fatal(err)
	}
}

func inspectEnv(t *testing.T) (*env, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "host")
	e := newEnvWith(t, nil, func(c *Config) {
		c.HostRoot = root
		c.InspectDir = filepath.Join(t.TempDir(), "stages")
		c.Prefix = "/opt/epdg"
	})
	return e, e.claim(t)
}

func (e *env) inspectUp(t *testing.T, tok string, backup []byte, pass string) (int, []byte) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	fw, _ := mw.CreateFormFile("file", "backup.age")
	_, _ = fw.Write(backup)
	_ = mw.WriteField("passphrase", pass)
	_ = mw.Close()
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/backups/inspect", &b)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := e.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func stageOf(t *testing.T, b []byte) string {
	t.Helper()
	var r struct{ Stage, Expires string }
	if err := json.Unmarshal(b, &r); err != nil || r.Stage == "" || r.Expires == "" {
		t.Fatalf("stage reply %s", b)
	}
	return r.Stage
}

func mainFixture(t *testing.T, e *env) (map[string][]byte, map[string]string) {
	cert, key := testCert(t)
	back := map[string][]byte{
		"/etc/epdg/site.env":                      []byte("EPDG_IP=192.0.2.10\nNODE_NAME=epdg-a\nADMIN_PASSWORD=" + secPassword + "\n"),
		"/opt/epdg/epdg/epdg.yaml":                []byte("epdg:\n  name: a\n  psk: " + secPSK + "\n  mtu: 1400\n"),
		"/opt/epdg/aaa/aaa.config":                []byte("Identity = \"aaa.example.test\";\nRealm = \"example.test\";\n"),
		"/opt/epdg/certs/epdg.crt":                cert,
		"/opt/epdg/certs/epdg.key":                key,
		"/etc/epdg/ha/pair.key":                   []byte(secPair + "\n"),
		"/etc/epdg/ha/ha.yaml":                    []byte("node: a\npair_key: " + secPair + "\n"),
		"/etc/systemd/network/epdg-ha0.key":       []byte(secWG + "\n"),
		e.s.cfg.Etc + "/owner.json":               []byte(`{"owner":"em","token_hash":"` + secOwner + `"}`),
		"/etc/frr/frr.conf.not-in-allowed-list":   nil,
		"/opt/epdg/.base/opt/epdg/epdg/epdg.yaml": []byte("epdg:\n  name: a\n"),
		"/opt/epdg/epdg/unchanged.yaml":           []byte("x: 1\n"),
		"/opt/epdg/frr.conf":                      []byte("router ospf\ninterface ens19\n ip ospf message-digest-key 1 md5 " + secOSPF + "\n ip ospf authentication-key " + secOSPF + "\n"),
		"/opt/epdg/blob.bin":                      {0, 1, 2, 3, 0xff, 0},
		"/opt/epdg/big.txt":                       bytes.Repeat([]byte("line of text\n"), 120000),
	}
	delete(back, "/etc/frr/frr.conf.not-in-allowed-list")
	live := map[string]string{
		e.s.cfg.Site:                              "EPDG_IP=192.0.2.10\nNODE_NAME=epdg-a\nADMIN_PASSWORD=different-" + secPassword + "\n",
		"/opt/epdg/.base" + e.s.cfg.Site:          "EPDG_IP=192.0.2.10\nNODE_NAME=epdg-a\nADMIN_PASSWORD=different-" + secPassword + "\n",
		"/opt/epdg/.base/opt/epdg/blob.bin":       "\x00\x01\x02",
		"/opt/epdg/.base/opt/epdg/frr.conf":       "router ospf\ninterface ens19\n ip ospf message-digest-key 1 md5 old-" + secOSPF + "\n",
		"/opt/epdg/epdg/epdg.yaml":                "epdg:\n  name: a\n  psk: " + secOldPSK + "\n  mtu: 1500\n",
		"/opt/epdg/.base/opt/epdg/epdg/epdg.yaml": "epdg:\n  name: a\n  psk: " + secOldPSK + "\n  mtu: 1500\n",
		"/opt/epdg/epdg/unchanged.yaml":           "x: 1\n",
		"/opt/epdg/aaa/aaa.config":                "Identity = \"aaa.example.test\";\nRealm = \"edited-by-hand\";\n",
		"/opt/epdg/.base/opt/epdg/aaa/aaa.config": "Identity = \"aaa.example.test\";\nRealm = \"example.test\";\n",
		"/etc/epdg/ha/pair.key":                   "another-pair-key\n",
		"/opt/epdg/blob.bin":                      "\x00\x01\x02",
		"/opt/epdg/frr.conf":                      "router ospf\ninterface ens19\n ip ospf message-digest-key 1 md5 old-" + secOSPF + "\n",
	}
	return back, live
}

func TestInspectStatusesAndItems(t *testing.T) {
	e, tok := inspectEnv(t)
	back, live := mainFixture(t, e)
	for p, c := range live {
		writeLive(t, e, p, c)
	}
	if c, _ := e.inspectUp(t, "", makeBackup(t, back, bkPass), bkPass); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	c, b := e.inspectUp(t, tok, makeBackup(t, back, bkPass), bkPass)
	if c != 200 {
		t.Fatalf("inspect: %d %s", c, b)
	}
	stage := stageOf(t, b)
	// the stage dir is private
	var sd string
	for _, r := range e.s.inspectRoots() {
		if st, err := os.Stat(filepath.Join(r, stage)); err == nil {
			sd = filepath.Join(r, stage)
			if st.Mode().Perm() != 0o700 {
				t.Fatalf("stage mode %v", st.Mode())
			}
		}
	}
	if sd == "" {
		t.Fatal("no stage dir")
	}
	c, b = e.do(t, "GET", "/api/v1/backups/inspect/"+stage+"/items", tok, nil)
	if c != 200 {
		t.Fatalf("items: %d %s", c, b)
	}
	var list struct {
		Stage string
		Items []inspectItem
	}
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	st := map[string]inspectItem{}
	for _, it := range list.Items {
		st[it.Name] = it
	}
	want := map[string]string{
		e.s.cfg.Site:                    "changed",
		"/opt/epdg/epdg/epdg.yaml":      "changed",
		"/opt/epdg/aaa/aaa.config":      "kept",
		"/opt/epdg/epdg/unchanged.yaml": "unchanged",
		"/opt/epdg/certs/epdg.crt":      "added",
		"/opt/epdg/certs/epdg.key":      "added",
		"/etc/epdg/ha/pair.key":         "kept",
		"/opt/epdg/blob.bin":            "changed",
		"/opt/epdg/frr.conf":            "changed",
	}
	for n, s := range want {
		if st[n].Status != s {
			t.Errorf("%s: %q, want %s (%+v)", n, st[n].Status, s, st[n])
		}
	}
	if _, ok := st["/opt/epdg/.base/opt/epdg/epdg/epdg.yaml"]; ok {
		t.Error(".base copies are not items")
	}
	if st["/opt/epdg/blob.bin"].Diffable || !st["/opt/epdg/frr.conf"].Diffable {
		t.Errorf("diffable: %+v %+v", st["/opt/epdg/blob.bin"], st["/opt/epdg/frr.conf"])
	}
	if st["/opt/epdg/certs/epdg.key"].Group != "secrets" || st["/opt/epdg/epdg/epdg.yaml"].Group != "files" {
		t.Errorf("groups: %+v", st)
	}
	// sorted: changed/added/removed, then kept, then unchanged
	rank := map[string]int{"changed": 0, "added": 0, "kept": 1, "unchanged": 2}
	for i := 1; i < len(list.Items); i++ {
		if rank[list.Items[i-1].Status] > rank[list.Items[i].Status] {
			t.Fatalf("order: %+v", list.Items)
		}
	}

	// the details
	get := func(id string) map[string]any {
		c, b := e.do(t, "GET", "/api/v1/backups/inspect/"+stage+"/items/"+url.PathEscape(id), tok, nil)
		if c != 200 {
			t.Fatalf("item %s: %d %s", id, c, b)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}
	d := get("f:/opt/epdg/epdg/epdg.yaml")
	if d["language"] != "yaml" || d["masked"] != true || !strings.Contains(d["backup"].(string), "«secret ") || !strings.Contains(d["current"].(string), "mtu: 1500") || !strings.Contains(d["backup"].(string), "mtu: 1400") {
		t.Fatalf("yaml item: %v", d)
	}
	// a changed secret shows as a different tag, an equal one as the same tag
	tagOf := func(s string) string {
		i := strings.Index(s, "«secret ")
		return s[i : i+len("«secret 1a2b3c4d»")+1]
	}
	if tagOf(d["backup"].(string)) == tagOf(d["current"].(string)) {
		t.Error("a changed secret shows as equal")
	}
	if !strings.Contains(get("f:/opt/epdg/aaa/aaa.config")["note"].(string), "edited by hand") {
		t.Error("kept note missing")
	}
	crt := get("f:/opt/epdg/certs/epdg.crt")["backup"].(string)
	for _, w := range []string{"subject: CN=epdg.example.test", "sans: epdg.example.test", "not_after:", "spki_sha256:"} {
		if !strings.Contains(crt, w) {
			t.Errorf("certificate text lacks %q: %s", w, crt)
		}
	}
	if k := get("f:/opt/epdg/certs/epdg.key")["backup"].(string); !strings.Contains(k, "private key: EC PRIVATE KEY") || !strings.Contains(k, "fingerprint: spki-sha256:") {
		t.Errorf("key text: %s", k)
	}
	bin := get("f:/opt/epdg/blob.bin")
	if !strings.Contains(bin["backup"].(string), "binary file: 6 bytes, sha256 ") {
		t.Errorf("binary: %v", bin)
	}
	big := get("f:/opt/epdg/big.txt")
	if big["truncated"] != true || len(big["backup"].(string)) > inspectTextCap {
		t.Errorf("big: truncated=%v len=%d", big["truncated"], len(big["backup"].(string)))
	}

	// nothing from the fixtures' secrets reaches any answer
	var all strings.Builder
	all.Write(b)
	for _, it := range list.Items {
		c, bb := e.do(t, "GET", "/api/v1/backups/inspect/"+stage+"/items/"+url.PathEscape(it.ID), tok, nil)
		if c != 200 {
			t.Fatalf("%s: %d", it.ID, c)
		}
		all.Write(bb)
	}
	_, lb := e.do(t, "GET", "/api/v1/backups/inspect/"+stage+"/items", tok, nil)
	all.Write(lb)
	for _, sec := range []string{secOSPF, secPSK, secPair, secWG, secOwner, secOldPSK, secPassword, "another-pair-key", "BEGIN EC PRIVATE KEY"} {
		if strings.Contains(all.String(), sec) {
			t.Errorf("secret %q reached an answer", sec)
		}
	}
	// the audit log carries no passphrase
	if al, _ := os.ReadFile(e.s.cfg.AuditLog); strings.Contains(string(al), bkPass) {
		t.Error("passphrase in the audit log")
	}

	// nothing was written to the live state
	if c, _ := os.ReadFile(filepath.Join(e.s.cfg.HostRoot, "/opt/epdg/epdg/epdg.yaml")); string(c) != live["/opt/epdg/epdg/epdg.yaml"] {
		t.Error("the live file changed")
	}
	if _, err := os.Stat(filepath.Join(e.s.cfg.HostRoot, "/opt/epdg/certs/epdg.crt")); err == nil {
		t.Error("an added file was written to the host")
	}

	// delete removes the stage and its directory
	if c, _ := e.do(t, "DELETE", "/api/v1/backups/inspect/"+stage, tok, nil); c != 204 {
		t.Fatalf("delete: %d", c)
	}
	if _, err := os.Stat(sd); err == nil {
		t.Error("stage dir kept after delete")
	}
	if c, _ := e.do(t, "GET", "/api/v1/backups/inspect/"+stage+"/items", tok, nil); c != 404 {
		t.Fatalf("deleted stage: %d", c)
	}
}

func TestInspectWrongPassphraseAndCorrupt(t *testing.T) {
	e, tok := inspectEnv(t)
	back, _ := mainFixture(t, e)
	bk := makeBackup(t, back, bkPass)
	if c, b := e.inspectUp(t, tok, bk, "not-the-passphrase"); c != 422 {
		t.Fatalf("wrong passphrase: %d %s", c, b)
	}
	if c, _ := e.inspectUp(t, tok, bk, ""); c != 422 {
		t.Fatalf("no passphrase: %d", c)
	}
	if c, _ := e.inspectUp(t, tok, []byte("this is not an age file at all"), bkPass); c != 400 {
		t.Fatalf("not age: %d", c)
	}
	if c, _ := e.inspectUp(t, tok, bk[:len(bk)/2], bkPass); c != 400 {
		t.Fatalf("truncated: %d", c)
	}
	// age file that is not a backup
	if c, _ := e.inspectUp(t, tok, encryptAge(t, []byte("plain text, not a tar"), bkPass), bkPass); c != 400 {
		t.Fatalf("not a tar: %d", c)
	}
	// a changed byte in a file: the checksum stops it
	bad := map[string][]byte{"/opt/epdg/x.yaml": []byte("a: 1\n")}
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	mb := []byte(`{"format":1,"files":[{"path":"/opt/epdg/x.yaml","sha256":"` + strings.Repeat("0", 64) + `"}]}`)
	_ = tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o600, Size: int64(len(mb)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(mb)
	_ = tw.WriteHeader(&tar.Header{Name: "files/opt/epdg/x.yaml", Mode: 0o600, Size: 5, Typeflag: tar.TypeReg})
	_, _ = tw.Write(bad["/opt/epdg/x.yaml"])
	_ = tw.Close()
	if c, b := e.inspectUp(t, tok, encryptAge(t, tb.Bytes(), bkPass), bkPass); c != 400 || !strings.Contains(string(b), "checksum") {
		t.Fatalf("checksum: %d %s", c, b)
	}
	// a path outside what the kit saves, and a traversal entry
	for _, p := range []string{"/etc/passwd", "/opt/epdg/../../etc/passwd"} {
		if c, _ := e.inspectUp(t, tok, makeBackup(t, map[string][]byte{p: []byte("x")}, bkPass), bkPass); c != 400 {
			t.Fatalf("path %s: %d", p, c)
		}
	}
	// nothing is left in the stage roots
	for _, r := range e.s.inspectRoots() {
		if ents, _ := os.ReadDir(r); len(ents) != 0 {
			t.Fatalf("failed uploads left %d entries in %s", len(ents), r)
		}
	}
}

func TestInspectRawBodyWithHeader(t *testing.T) {
	e, tok := inspectEnv(t)
	back, _ := mainFixture(t, e)
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/backups/inspect", bytes.NewReader(makeBackup(t, back, bkPass)))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Backup-Passphrase", bkPass)
	resp, err := e.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("raw: %d %s", resp.StatusCode, b)
	}
}

func TestInspectLimitAndExpiry(t *testing.T) {
	e, tok := inspectEnv(t)
	back, _ := mainFixture(t, e)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	e.s.cfg.Now = func() time.Time { return now }
	bk := makeBackup(t, back, bkPass)
	var stages []string
	for i := 0; i < 2; i++ {
		c, b := e.inspectUp(t, tok, bk, bkPass)
		if c != 200 {
			t.Fatalf("stage %d: %d %s", i, c, b)
		}
		stages = append(stages, stageOf(t, b))
	}
	if c, _ := e.inspectUp(t, tok, bk, bkPass); c != 409 {
		t.Fatalf("third stage: %d", c)
	}
	now = now.Add(29 * time.Minute)
	if c, _ := e.do(t, "GET", "/api/v1/backups/inspect/"+stages[0]+"/items", tok, nil); c != 200 {
		t.Fatalf("before expiry: %d", c)
	}
	now = now.Add(2 * time.Minute)
	if c, _ := e.do(t, "GET", "/api/v1/backups/inspect/"+stages[0]+"/items", tok, nil); c != 404 {
		t.Fatalf("after expiry: %d", c)
	}
	for _, r := range e.s.inspectRoots() {
		if ents, _ := os.ReadDir(r); len(ents) != 0 {
			t.Fatalf("expired stages left in %s: %d", r, len(ents))
		}
	}
	// room again
	if c, _ := e.inspectUp(t, tok, bk, bkPass); c != 200 {
		t.Fatalf("after expiry upload: %d", c)
	}
	// a restart removes leftovers
	left := filepath.Join(e.s.cfg.InspectDir, "leftover")
	_ = os.MkdirAll(left, 0o700)
	e.s.inspectCleanup()
	if _, err := os.Stat(left); err == nil {
		t.Fatal("leftover kept at start")
	}
}

func TestInspectIDsCannotEscape(t *testing.T) {
	e, tok := inspectEnv(t)
	back, _ := mainFixture(t, e)
	writeLive(t, e, "/etc/passwd-probe", "secret-live")
	c, b := e.inspectUp(t, tok, makeBackup(t, back, bkPass), bkPass)
	if c != 200 {
		t.Fatal(c, string(b))
	}
	stage := stageOf(t, b)
	for _, id := range []string{"f:/etc/passwd", "f:/opt/epdg/../../etc/passwd-probe", "..%2F..%2Fmanifest.json", "f:/opt/epdg/.base/opt/epdg/epdg/epdg.yaml", "f:manifest.json", ""} {
		c, body := e.do(t, "GET", "/api/v1/backups/inspect/"+stage+"/items/"+id, tok, nil)
		if c != 404 && c != 400 && c != 301 {
			t.Errorf("id %q: %d %s", id, c, body)
		}
		if strings.Contains(string(body), "secret-live") {
			t.Errorf("id %q leaked a live file", id)
		}
	}
	for _, st := range []string{"..", "../..", "0123456789abcdef0123456789abcdef", "%2e%2e"} {
		if c, _ := e.do(t, "GET", "/api/v1/backups/inspect/"+st+"/items", tok, nil); c != 404 && c != 400 && c != 301 {
			t.Errorf("stage %q: %d", st, c)
		}
		if c, _ := e.do(t, "DELETE", "/api/v1/backups/inspect/"+st, tok, nil); c == 204 {
			t.Errorf("delete stage %q", st)
		}
	}
	if _, err := os.Stat(e.s.cfg.InspectDir); err != nil {
		t.Fatal("stage root gone")
	}
}

// TestMaskers is the fixture proof that no secret value survives, in every format the kit writes.
func TestMaskers(t *testing.T) {
	m := &masker{key: bytes.Repeat([]byte{1}, 32)}
	in := strings.Join([]string{
		"API_TOKEN=tok-AAA111",
		"export DB_PASSWORD='pw-BBB222'",
		"psk: psk-CCC333",
		"  private_key: pk-DDD444",
		`"secret": "sec-EEE555",`,
		"Password = \"pw-FFF666\";",
		" ip ospf message-digest-key 1 md5 md5-GGG777",
		" ip ospf authentication-key auth-HHH888",
		"key-string kc-III999",
		"url: https://user:urlpw-JJJ000@host.example.test/x",
		"ipsec_psks:",
		"  - list-KKK111",
		"  - list-LLL222",
		"after: visible",
		"secret_blob: |",
		"  line1-MMM333",
		"keepalive: 30",
		"token_file: /etc/x/token",
	}, "\n")
	out := m.maskLines(in)
	for _, sec := range []string{"AAA111", "BBB222", "CCC333", "DDD444", "EEE555", "FFF666", "GGG777", "HHH888", "III999", "JJJ000", "KKK111", "LLL222", "MMM333"} {
		if strings.Contains(out, sec) {
			t.Errorf("%s survived:\n%s", sec, out)
		}
	}
	for _, keep := range []string{"after: visible", "keepalive: 30", "token_file: /etc/x/token", "router"} {
		if keep != "router" && !strings.Contains(out, keep) {
			t.Errorf("%q was masked:\n%s", keep, out)
		}
	}
	// equal values give equal tags, unequal differ, and a quoted copy equals a bare one
	a, b, c := m.maskLines("psk: abc"), m.maskLines("psk: 'abc'"), m.maskLines("psk: abd")
	if a != b || a == c {
		t.Errorf("tags: %q %q %q", a, b, c)
	}
	// another stage's key gives other tags
	if m2 := (&masker{key: bytes.Repeat([]byte{2}, 32)}); m2.maskLines("psk: abc") == a {
		t.Error("tag does not depend on the stage key")
	}
	j, _ := m.maskJSON([]byte(`{"a":1,"token_hash":"hh-NNN444","nested":{"password":"pp-OOO555","ok":"v"}}`))
	if strings.Contains(j, "NNN444") || strings.Contains(j, "OOO555") || !strings.Contains(j, `"ok": "v"`) {
		t.Errorf("json: %s", j)
	}
}
