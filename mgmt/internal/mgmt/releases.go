package mgmt

// Release bundles: the offline way to upgrade the kit (EasyManager's release-push upgrade, Batch 3).
//
// A bundle is a gzip tarball that `make bundle` builds from a clean checkout: release.json (EasyCore-HA's release
// format: product easycore-epdg, version, the full commit, every file with its sha256), usually release.sig, and
//
//	kit.bundle                the kit as a git bundle of HEAD (fetched through the same path as the uploaded git bundle)
//	images/*.tar              the two images, `docker save`d under the tags install.sh looks for
//	bin/easycore-epdg-api     this API
//	ha/easycore-ha + units    the controller (what pair.sh controller builds), when the kit pins one
//
// POST /api/v1/releases verifies it with release.Stage (the keyring in <Etc>/release-keys.d, or the sha256 the caller
// pins) and keeps the unpacked tree under <State>/releases/<version>. POST /api/v1/upgrade {release} then runs the kit's
// own order from it with nothing fetched from the internet.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/release"
)

// ReleaseProduct is the product a kit bundle's manifest names.
const ReleaseProduct = "easycore-epdg"

// maxRelease caps a bundle upload (two images and a git bundle).
const maxRelease = 4 << 30

var reVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$`)

// stagedRelease is a verified bundle on disk.
type stagedRelease struct {
	Version    string            `json:"version"`
	SHA256     string            `json:"sha256"`
	Size       int64             `json:"size"`
	SignedBy   string            `json:"signed_by,omitempty"`
	Pinned     bool              `json:"pinned"`
	UploadedAt time.Time         `json:"uploaded_at"`
	Manifest   *release.Manifest `json:"manifest"`
}

func (s *Server) releaseDir(version string) string { return filepath.Join(s.cfg.Releases, version) }

func (s *Server) readStaged(version string) (*stagedRelease, error) {
	if !reVersion.MatchString(version) || strings.Contains(version, "..") {
		return nil, os.ErrNotExist
	}
	b, err := os.ReadFile(s.releaseDir(version) + ".meta.json")
	if err != nil {
		return nil, err
	}
	var r stagedRelease
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Server) listReleases(w http.ResponseWriter, r *http.Request, _ *Owner) {
	out := []*stagedRelease{}
	es, _ := os.ReadDir(s.cfg.Releases)
	for _, e := range es {
		if v, ok := strings.CutSuffix(e.Name(), ".meta.json"); ok {
			if sr, err := s.readStaged(v); err == nil {
				out = append(out, sr)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UploadedAt.After(out[j].UploadedAt) })
	s.json(w, 200, map[string]any{"releases": out})
}

func (s *Server) uploadRelease(w http.ResponseWriter, r *http.Request, _ *Owner) {
	keys, err := release.LoadDir(s.cfg.ReleaseKeys)
	if err != nil {
		s.fail(w, err)
		return
	}
	var sig []byte
	if h := r.Header.Get("X-Release-Signature"); h != "" {
		if sig, err = release.ParseSignature([]byte(h)); err != nil {
			s.problem(w, 422, "release.refused", err.Error())
			return
		}
	}
	if err := os.MkdirAll(s.cfg.Releases, 0o700); err != nil {
		s.fail(w, err)
		return
	}
	rcv, err := release.Receive(r.Body, filepath.Join(s.cfg.Releases, ".incoming"), maxRelease, r.ContentLength)
	if err != nil {
		s.releaseProblem(w, err)
		return
	}
	defer os.Remove(rcv.Path)
	st, err := release.Stage(rcv, s.cfg.Releases, release.Policy{Keys: keys, PinnedSHA256: strings.ToLower(r.Header.Get("X-Release-SHA256")), Signature: sig}, release.Limits{})
	if err != nil {
		s.releaseProblem(w, err)
		return
	}
	// a staged tree that is not a kit bundle is removed again: it would sit there for nothing
	if err := checkBundle(st.Manifest); err != nil {
		_ = removeTree(st.Dir)
		s.problem(w, 422, "release.refused", err.Error())
		return
	}
	meta := &stagedRelease{Version: st.Manifest.Version, SHA256: st.SHA256, Size: rcv.Size, SignedBy: st.SignedBy, Pinned: st.Pinned, UploadedAt: s.cfg.Now().UTC(), Manifest: st.Manifest}
	b, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(st.Dir+".meta.json", append(b, '\n'), 0o600); err != nil {
		_ = removeTree(st.Dir)
		s.fail(w, err)
		return
	}
	s.audit.Write(AuditEntry{Action: "release.upload", Target: meta.Version, Result: "ok", Remote: clientIP(r), Detail: map[string]any{"sha256": meta.SHA256, "signed_by": meta.SignedBy, "pinned": meta.Pinned}})
	s.json(w, 201, map[string]any{"version": meta.Version, "sha256": meta.SHA256, "signed_by": meta.SignedBy, "manifest": meta.Manifest})
}

func (s *Server) releaseProblem(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, release.ErrExists):
		s.problem(w, 409, "release.exists", "this version is staged already: delete it first to upload it again")
	case errors.Is(err, release.ErrTooLarge):
		s.problem(w, 413, "release.too_large", err.Error())
	case errors.Is(err, release.ErrUnsigned), errors.Is(err, release.ErrBadSignature), errors.Is(err, release.ErrSHAMismatch), errors.Is(err, release.ErrBadArchive):
		s.problem(w, 422, "release.refused", err.Error())
	default:
		s.fail(w, err)
	}
}

// checkBundle: the manifest names the kit, a full commit, and the files a bundle upgrade needs.
func checkBundle(m *release.Manifest) error {
	if !strings.EqualFold(m.Product, ReleaseProduct) {
		return fmt.Errorf("this release is for %s, not the ePDG kit (%s)", m.Product, ReleaseProduct)
	}
	if !reCommit.MatchString(m.Commit) {
		return errors.New("the manifest names no full 40-character commit")
	}
	has := map[string]bool{}
	for _, f := range m.Files {
		has[f.Path] = true
	}
	for _, need := range []string{"kit.bundle", "bin/easycore-epdg-api"} {
		if !has[need] {
			return fmt.Errorf("the bundle has no %s", need)
		}
	}
	return nil
}

func (s *Server) deleteRelease(w http.ResponseWriter, r *http.Request, _ *Owner) {
	v := r.PathValue("version")
	if _, err := s.readStaged(v); err != nil {
		s.problem(w, 404, "release.none", "no such staged release")
		return
	}
	if err := removeTree(s.releaseDir(v)); err != nil {
		s.fail(w, err)
		return
	}
	_ = os.Remove(s.releaseDir(v) + ".meta.json")
	s.audit.Write(AuditEntry{Action: "release.delete", Target: v, Result: "ok", Remote: clientIP(r)})
	w.WriteHeader(204)
}

// verifyStaged hashes every file of the staged tree again against its manifest: the tree sits on disk between the
// upload and the upgrade, and the upgrade runs from it as root.
func verifyStaged(dir string, m *release.Manifest) error {
	for _, f := range m.Files {
		p, err := release.CleanPath(f.Path)
		if err != nil {
			return err
		}
		h := sha256.New()
		fh, err := os.Open(filepath.Join(dir, p))
		if err != nil {
			return fmt.Errorf("the staged release lost %s: %w", p, err)
		}
		_, err = io.Copy(h, fh)
		fh.Close()
		if err != nil {
			return err
		}
		if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
			return fmt.Errorf("%s no longer matches the manifest: delete the release and upload it again", p)
		}
	}
	return nil
}

// doUpgradeRelease is doUpgrade from a staged bundle: the images are loaded, the kit is fetched from the bundle's
// git bundle and the API and the controller come from the bundle. Nothing leaves the host.
func (s *Server) doUpgradeRelease(ctx context.Context, jc *JobCtx, in upgradeIn, ha bool) error {
	sr, err := s.readStaged(in.Release)
	if err != nil {
		return fmt.Errorf("release %s is not staged: %w", in.Release, err)
	}
	dir := s.releaseDir(sr.Version)
	jc.Logf("== checking the staged release %s against its manifest", sr.Version)
	if err := verifyStaged(dir, sr.Manifest); err != nil {
		return err
	}
	if st, _ := s.git(ctx, jc, "status", "--porcelain", "--untracked-files=no"); st != "" {
		return errors.New("the kit checkout has local changes: refusing to move it (commit, stash or restore them)")
	}
	prev, _ := s.git(ctx, jc, "rev-parse", "HEAD")
	jc.SetResult("previous_commit", prev)
	jc.SetResult("release", sr.Version)
	if _, err := s.git(ctx, jc, "fetch", "--quiet", filepath.Join(dir, "kit.bundle"), "HEAD"); err != nil {
		return err
	}
	sum, err := s.git(ctx, jc, "rev-parse", "FETCH_HEAD^{commit}")
	if err != nil {
		return err
	}
	if sum != sr.Manifest.Commit {
		return fmt.Errorf("the bundle's kit is %s, not the manifest's %s: refusing", sum, sr.Manifest.Commit)
	}
	jc.SetResult("target_commit", sum)
	if in.DryRun {
		jc.Logf("dry run: the checkout stays at %s", prev)
		return nil
	}
	var imgs []string
	for _, f := range sr.Manifest.Files {
		if strings.HasPrefix(f.Path, "images/") && strings.HasSuffix(f.Path, ".tar") {
			imgs = append(imgs, f.Path)
		}
	}
	for _, img := range imgs {
		if err := s.step(ctx, jc, "docker load "+img, Cmd{Name: "docker", Args: []string{"load", "-i", filepath.Join(dir, img)}}); err != nil {
			return err
		}
	}
	if _, err := s.git(ctx, jc, "checkout", "--quiet", "--detach", sum); err != nil {
		return err
	}
	jc.Logf("== the checkout is at %s", sum)
	// install.sh finds the images loaded above under the tags it wants and builds nothing
	if err := s.step(ctx, jc, "install.sh: write (the images are the bundle's)", s.kitCmd("install.sh", ha)); err != nil {
		jc.Logf("the checkout stays at the new commit; to go back POST /upgrade with ref %s", prev)
		return err
	}
	controller := false
	if ha {
		if _, err := os.Stat(filepath.Join(dir, "ha", "easycore-ha")); err == nil {
			controller = true
			if err := s.step(ctx, jc, "pair.sh controller: the bundle's easycore-ha", s.kitCmd("pair.sh", false, "controller", "--from", filepath.Join(dir, "ha"))); err != nil {
				return err
			}
		}
		if err := s.step(ctx, jc, "pair.sh render", s.kitCmd("pair.sh", false, "render")); err != nil {
			return err
		}
	}
	jc.SetResult("controller_new", controller)
	if !in.DryRun && ha {
		if err := s.restartStaleServing(ctx, jc, in.Force); err != nil {
			return err
		}
	}
	kept := s.keptAfterUpgrade(jc, sum)
	if _, err := os.Stat(s.cfg.deploy("api.sh")); err == nil {
		jc.Logf("== api.sh install --binary (detached: this API restarts)")
		_, _ = s.run.Run(ctx, Cmd{Name: "systemd-run", Args: []string{"--on-active=3", "--unit=easycore-epdg-api-upgrade", s.cfg.deploy("api.sh"), "install", "--binary", filepath.Join(dir, "bin", "easycore-epdg-api")}, Managed: true})
	}
	if in.RestartController && controller {
		jc.Logf("== the controller is restarted by the caller on the standby (POST /api/v1/ha/restart-controller); the running one keeps its old binary until then (the API restarts a stale controller by itself once the node is a standby)")
	}
	return kept
}

// haRestartController restarts easycore-ha so it runs the binary an upgrade installed. It refuses on the active node:
// a restart there would drop the service. EasyManager calls it on the old active node (the standby by then) after the
// switchover, so the pair ends with both controllers on the new binary.
func (s *Server) haRestartController(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st, ok := s.haStatus(r.Context())
	if !ok {
		s.problem(w, 409, "ha.none", "the HA controller does not answer on this node")
		return
	}
	if st["role"] == "active" {
		s.problem(w, 409, "ha.active", "this node is the active node: restarting its controller would drop the service; Make Active on the other node first")
		return
	}
	if site, _ := s.readSite(); site["EPDG_MODE"] == "dual-active" {
		if b, err := s.bucketsView(r.Context()); err == nil {
			if held, _ := heldBy(b, site["NODE_ID"]); held > 0 {
				s.problem(w, 409, "buckets.held", fmt.Sprintf("this node holds %d bucket(s): drain it first (POST /api/v1/buckets/drain)", held))
				return
			}
		}
	}
	j, err := s.restartControllerJob("restart_controller")
	if err != nil {
		s.problem(w, 429, "busy", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "restart_controller", Target: j.ID, Result: "queued", Remote: clientIP(r)})
	s.json(w, 202, map[string]any{"job_id": j.ID})
}

// removeTree removes a staged release tree. Staging makes the tree read-only, which only root can remove without
// help, so the directories are opened again first (a non-root API user or test run works the same as root).
func removeTree(dir string) error {
	_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.IsDir() {
			_ = os.Chmod(p, 0o755)
		}
		return nil
	})
	return os.RemoveAll(dir)
}
