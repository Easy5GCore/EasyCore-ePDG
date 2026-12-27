package mgmt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/diag"
	"github.com/Easy5GCore/EasyCore-HA/hostjob"
	"github.com/Easy5GCore/EasyCore-HA/oscfg"
)

// Job kinds of the OS settings. The registry is closed: the API and the revert timer's process (easycore-epdg-api
// hostjob revert ID) build the same one from the same Config.
const (
	KindHost       = "os.host"
	KindTime       = "os.time"
	KindTimeSet    = "os.time-set"
	KindTimeSync   = "os.time-sync"
	KindUpdPolicy  = "os.updates-policy"
	KindUpdApply   = "os.updates-apply"
	KindUpdRestart = "os.updates-restart"
	KindMgmt       = "os.management"
	KindFirewall   = "os.firewall"
	KindAccess     = "os.access"
	KindSwap       = "os.swap"
	KindSysctl     = "os.sysctl"
	KindGrow       = "os.storage-grow"
	KindLogShip    = "os.logship"
	KindPower      = "os.power"
)

// Paths and units of the kinds.
const (
	pathFstab         = "/etc/fstab"
	pathSwapSysctl    = "/etc/sysctl.d/60-easycore-swap.conf"
	pathSSHSocket     = "/etc/systemd/system/ssh.socket.d/50-easycore.conf"
	pathUbuntuPools   = "/etc/chrony/sources.d/ubuntu-ntp-pools.sources"
	pathUbuntuPoolOff = pathUbuntuPools + ".disabled-by-easycore"
	pathReboot        = "/var/run/reboot-required"
)

// heldPackages are never upgraded by the API: the pinned container runtime and routing daemon (patterns of dpkg).
var heldPackages = []string{"docker-ce*", "containerd.io", "frr*"}

// kindEnv is what every kind runs against.
type kindEnv struct {
	cfg  Config
	h    osHost
	now  func() time.Time
	diag *diag.Config
}

func (e *kindEnv) run(ctx context.Context, argv ...string) (string, error) {
	return e.h.Run(ctx, argv, "")
}

// best runs a command whose failure is logged and otherwise ignored.
func (e *kindEnv) best(ctx context.Context, c *hostjob.Call, argv ...string) {
	if out, err := e.h.Run(ctx, argv, ""); err != nil {
		c.Logf("%s failed (ignored): %s", argv[0], tail(out, 2))
	}
}

func (e *kindEnv) stateFile(name string) string {
	return filepath.Join(e.cfg.State, "os", name+".json")
}

func (e *kindEnv) saveState(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return e.h.WriteFile(e.stateFile(name), b, 0o600)
}

func (e *kindEnv) loadState(name string, v any) bool {
	b, err := e.h.ReadFile(e.stateFile(name))
	return err == nil && json.Unmarshal(b, v) == nil
}

func (e *kindEnv) writeFiles(files ...oscfg.File) error {
	for _, f := range files {
		if err := e.h.WriteFile(f.Path, []byte(f.Content), os.FileMode(f.Mode)); err != nil {
			return err
		}
	}
	return nil
}

// transact snapshots the paths, runs apply, and puts the files back when it fails. The snapshot is dropped when
// keep is false (the kind does not wait for a confirm).
func (e *kindEnv) transact(ctx context.Context, c *hostjob.Call, keep bool, extra map[string]string, paths []string, apply func() error) error {
	if err := takeSnapshot(e.h, e.cfg, c.ID, extra, paths...); err != nil {
		return fmt.Errorf("could not save the files before the change: %w", err)
	}
	if err := apply(); err != nil {
		if _, rerr := restoreSnapshot(e.h, e.cfg, c.ID); rerr != nil {
			err = fmt.Errorf("%w; putting the files back also failed: %v", err, rerr)
		}
		dropSnapshot(e.h, e.cfg, c.ID)
		return err
	}
	if !keep {
		dropSnapshot(e.h, e.cfg, c.ID)
	}
	return nil
}

func jsonOf(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// ---- argument types (each validates strictly; the API checks again before it queues)

type hostArgs struct {
	Hostname string            `json:"hostname"`
	Domain   string            `json:"domain,omitempty"`
	Timezone string            `json:"timezone,omitempty"`
	Hosts    []oscfg.HostEntry `json:"hosts,omitempty"`
}

func (a *hostArgs) Validate() error {
	if a.Timezone != "" {
		if err := oscfg.ValidZone(a.Timezone); err != nil {
			return err
		}
	}
	return oscfg.Host{Hostname: a.Hostname, Domain: a.Domain, Hosts: a.Hosts}.Validate()
}

type timeArgs struct{ oscfg.Time }

type timeSetArgs struct {
	Unix int64 `json:"unix"`
}

func (a *timeSetArgs) Validate() error {
	if a.Unix < 946684800 || a.Unix > 4102444800 {
		return errors.New("the time must be between the years 2000 and 2100")
	}
	return nil
}

type none struct{}

func (none) Validate() error { return nil }

type updPolicyArgs struct {
	SecurityAuto bool `json:"security_auto"`
}

func (updPolicyArgs) Validate() error { return nil }

type updRestartArgs struct {
	Units []string `json:"units,omitempty"`
}

var svcRe = regexp.MustCompile(`^[a-zA-Z0-9@:._-]{1,100}\.service$`)

func (a *updRestartArgs) Validate() error {
	for _, u := range a.Units {
		if !svcRe.MatchString(u) {
			return fmt.Errorf("%q is not a service unit", u)
		}
	}
	return nil
}

type mgmtArgs struct {
	Old       oscfg.Management `json:"old"`
	New       oscfg.Management `json:"new"`
	Resolvers *oscfg.Resolvers `json:"resolvers,omitempty"`
	// ListenOld and ListenNew are the API's listen addresses (host:port) before and after.
	ListenOld string `json:"listen_old"`
	ListenNew string `json:"listen_new"`
	Window    int    `json:"window_seconds"`
	// Adopt is true while the NIC is still configured by the netplan file.
	Adopt bool `json:"adopt"`
}

func (a *mgmtArgs) Validate() error {
	if _, err := oscfg.PlanChange(a.Old, a.New); err != nil {
		return err
	}
	if a.Resolvers != nil {
		if err := a.Resolvers.Validate(); err != nil {
			return err
		}
	}
	for _, l := range []string{a.ListenOld, a.ListenNew} {
		if _, err := netip.ParseAddrPort(l); err != nil {
			return fmt.Errorf("%q is not an address:port", l)
		}
	}
	return nil
}

type firewallArgs struct {
	oscfg.Firewall
	Base []oscfg.BaseRule `json:"base"`
}

func (a *firewallArgs) Validate() error { _, err := a.Firewall.Render(a.Base); return err }

type accessArgs struct{ oscfg.Access }

type swapArgs struct{ oscfg.Swap }

type sysctlArgs struct{ oscfg.Sysctl }

type growArgs struct{ oscfg.Grow }

type logshipArgs struct{ oscfg.LogShip }

type powerArgs struct {
	Action string `json:"action"`
	// SwitchOver: hand the pair's active role to the peer and wait for it before acting.
	SwitchOver bool `json:"switch_over"`
}

func (a *powerArgs) Validate() error {
	if a.Action != oscfg.Reboot && a.Action != oscfg.Shutdown {
		return fmt.Errorf("unknown power action %q", a.Action)
	}
	return nil
}

// newRegistry builds the closed set of kinds.
func newRegistry(e *kindEnv) *hostjob.Registry {
	r := hostjob.NewRegistry()
	win := e.cfg.OSConfirmWindow
	reg := func(k hostjob.Kind) { r.MustRegister(k) }
	reg(hostjob.Kind{Name: KindHost, Validate: hostjob.Typed[hostArgs](), Run: e.runHost, Timeout: time.Minute})
	reg(hostjob.Kind{Name: KindTime, Validate: hostjob.Typed[timeArgs](), Run: e.runTime, Timeout: 2 * time.Minute})
	reg(hostjob.Kind{Name: KindTimeSet, Validate: hostjob.Typed[timeSetArgs](), Run: e.runTimeSet, Timeout: time.Minute, Lock: "os.time"})
	reg(hostjob.Kind{Name: KindTimeSync, Validate: hostjob.Typed[none](), Run: e.runTimeSync, Timeout: time.Minute, Lock: "os.time"})
	reg(hostjob.Kind{Name: KindUpdPolicy, Validate: hostjob.Typed[updPolicyArgs](), Run: e.runUpdPolicy, Timeout: time.Minute})
	reg(hostjob.Kind{Name: KindUpdApply, Validate: hostjob.Typed[none](), Run: e.runUpdApply, Timeout: 90 * time.Minute, Detach: true, Lock: "os.apt"})
	reg(hostjob.Kind{Name: KindUpdRestart, Validate: hostjob.Typed[updRestartArgs](), Run: e.runUpdRestart, Timeout: 20 * time.Minute, Lock: "os.apt"})
	reg(hostjob.Kind{Name: KindMgmt, Validate: hostjob.Typed[mgmtArgs](), Run: e.runMgmt, Timeout: time.Minute, Lock: "os.net",
		Confirm: &hostjob.ConfirmSpec{Window: win}, Revert: e.revertMgmt, Commit: e.commitMgmt})
	reg(hostjob.Kind{Name: KindFirewall, Validate: hostjob.Typed[firewallArgs](), Run: e.runFirewall, Timeout: time.Minute, Lock: "os.net",
		Confirm: &hostjob.ConfirmSpec{Window: win}, Revert: e.revertFirewall, Commit: e.commitFirewall})
	reg(hostjob.Kind{Name: KindAccess, Validate: hostjob.Typed[accessArgs](), Run: e.runAccess, Timeout: 2 * time.Minute, Lock: "os.access",
		Confirm: &hostjob.ConfirmSpec{Window: win}, Revert: e.revertAccess, Commit: e.commitAccess})
	reg(hostjob.Kind{Name: KindSwap, Validate: hostjob.Typed[swapArgs](), Run: e.runSwap, Timeout: 10 * time.Minute})
	reg(hostjob.Kind{Name: KindSysctl, Validate: hostjob.Typed[sysctlArgs](), Run: e.runSysctl, Timeout: time.Minute})
	reg(hostjob.Kind{Name: KindGrow, Validate: hostjob.Typed[growArgs](), Run: e.runGrow, Timeout: 5 * time.Minute})
	reg(hostjob.Kind{Name: KindLogShip, Validate: hostjob.Typed[logshipArgs](), Run: e.runLogShip, Timeout: time.Minute})
	if e.diag != nil {
		if err := diag.Register(r, e.diag); err != nil {
			panic(err) // the kinds are static
		}
	}
	reg(hostjob.Kind{Name: KindPower, Validate: hostjob.Typed[powerArgs](), Run: e.runPower, Timeout: 30 * time.Minute, Detach: true, Lock: hostjob.LockAll, Settle: e.settlePower})
	return r
}

func decode[T any, P interface {
	*T
	hostjob.Validator
}](c *hostjob.Call) (T, error) {
	return hostjob.DecodeArgs[T, P](c.Args)
}

// ---- host name and time zone

func (e *kindEnv) runHost(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[hostArgs](c)
	if err != nil {
		return nil, err
	}
	files := oscfg.Host{Hostname: a.Hostname, Domain: a.Domain, Hosts: a.Hosts}.Render()
	err = e.transact(ctx, c, false, nil, []string{oscfg.PathHostname, oscfg.PathHosts}, func() error {
		if err := e.writeFiles(files...); err != nil {
			return err
		}
		if _, err := e.run(ctx, "hostnamectl", "set-hostname", a.Hostname); err != nil {
			return err
		}
		if a.Timezone != "" {
			if _, err := e.run(ctx, "timedatectl", "set-timezone", a.Timezone); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	_ = e.saveState("host", a)
	return jsonOf(map[string]any{"hostname": a.Hostname, "domain": a.Domain, "timezone": a.Timezone}), nil
}

// ---- time

func (e *kindEnv) runTime(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[timeArgs](c)
	if err != nil {
		return nil, err
	}
	files := a.Time.Render()
	paths := []string{pathUbuntuPools, pathUbuntuPoolOff}
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	err = e.transact(ctx, c, false, nil, paths, func() error {
		if err := e.writeFiles(files...); err != nil {
			return err
		}
		// Ubuntu's own pools: moved aside, not deleted, so they can come back
		switch {
		case !a.UbuntuPools:
			if _, err := e.h.ReadFile(pathUbuntuPools); err == nil {
				if err := e.h.Rename(pathUbuntuPools, pathUbuntuPoolOff); err != nil {
					return err
				}
			}
		default:
			if _, err := e.h.ReadFile(pathUbuntuPoolOff); err == nil {
				if err := e.h.Rename(pathUbuntuPoolOff, pathUbuntuPools); err != nil {
					return err
				}
			}
		}
		if _, err := e.run(ctx, "systemctl", "restart", "chrony.service"); err != nil {
			return fmt.Errorf("chrony does not start with these settings: %w", err)
		}
		if cmd := a.Time.ZoneCommand(); cmd != nil {
			if _, err := e.run(ctx, cmd...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		e.best(ctx, c, "systemctl", "restart", "chrony.service") // back on the old files
		return nil, err
	}
	_ = e.saveState("time", a.Time)
	return nil, nil
}

func (e *kindEnv) runTimeSet(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[timeSetArgs](c)
	if err != nil {
		return nil, err
	}
	if out, err := e.run(ctx, "chronyc", "-c", "tracking"); err == nil {
		// "-c" tracking: reference id, ..., leap status last: "Normal" means synchronised
		f := strings.Split(strings.TrimSpace(out), ",")
		if len(f) > 0 && f[0] != "" && f[0] != "00000000" && !strings.Contains(out, "Not synchronised") {
			return nil, errors.New("the clock is synchronised to a time server: set the time sources instead, or sync now")
		}
	}
	zone := "UTC"
	if out, err := e.run(ctx, "timedatectl", "show", "-p", "Timezone", "--value"); err == nil && strings.TrimSpace(out) != "" {
		zone = strings.TrimSpace(out)
	}
	loc, lerr := time.LoadLocation(zone)
	if lerr != nil {
		loc = time.UTC
	}
	if _, err := e.run(ctx, "timedatectl", "set-time", time.Unix(a.Unix, 0).In(loc).Format("2006-01-02 15:04:05")); err != nil {
		return nil, err
	}
	return jsonOf(map[string]any{"set_to": time.Unix(a.Unix, 0).UTC().Format(time.RFC3339)}), nil
}

func (e *kindEnv) runTimeSync(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	if _, err := e.run(ctx, "chronyc", "-a", "burst", "4/4"); err != nil {
		c.Logf("burst: %v", err)
	}
	if _, err := e.run(ctx, "chronyc", "-a", "makestep"); err != nil {
		return nil, err
	}
	return nil, nil
}

// ---- OS updates

func (e *kindEnv) runUpdPolicy(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[updPolicyArgs](c)
	if err != nil {
		return nil, err
	}
	files := oscfg.Updates{SecurityAuto: a.SecurityAuto}.Render()
	err = e.transact(ctx, c, false, nil, []string{files[0].Path, files[1].Path}, func() error { return e.writeFiles(files...) })
	if err != nil {
		return nil, err
	}
	_ = e.saveState("updates", a)
	return nil, nil
}

// installedHeld lists the installed packages that match heldPackages.
func (e *kindEnv) installedHeld(ctx context.Context) []string {
	out, _ := e.run(ctx, append([]string{"dpkg-query", "-W", "-f", "${Package}\n"}, heldPackages...)...)
	var l []string
	for _, p := range strings.Fields(out) {
		if regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`).MatchString(p) {
			l = append(l, p)
		}
	}
	sort.Strings(l)
	return l
}

func (e *kindEnv) runUpdApply(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	c.Report("holding the pinned packages", 5)
	if held := e.installedHeld(ctx); len(held) > 0 {
		if _, err := e.run(ctx, append([]string{"apt-mark", "hold"}, held...)...); err != nil {
			return nil, err
		}
		c.Logf("held: %s", strings.Join(held, " "))
	}
	apt := func(args ...string) []string {
		return append([]string{"env", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "apt-get", "-y", "-q",
			"-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Options::=--force-confdef"}, args...)
	}
	c.Report("apt-get update", 15)
	if out, err := e.run(ctx, apt("update")...); err != nil {
		return nil, fmt.Errorf("apt-get update: %s", tail(out, 3))
	}
	c.Report("apt-get upgrade", 40)
	out, err := e.run(ctx, apt("upgrade")...)
	c.Logf("%s", tail(out, 6))
	if err != nil {
		return nil, fmt.Errorf("apt-get upgrade: %w", err)
	}
	_, rerr := e.h.ReadFile(pathReboot)
	return jsonOf(map[string]any{"reboot_required": rerr == nil}), nil
}

// neverRestart are units the restart action leaves alone: the kit's own services (restarting them drops the
// tunnels; switch over and restart the node instead), the API itself, the runtime and the init system.
var neverRestart = regexp.MustCompile(`^(epdg-|easycore-|frr\.|docker\.|containerd\.|systemd-|dbus\.|ssh\.|sshd\.|getty|serial-getty|user@|networkd-dispatcher)`)

func (e *kindEnv) outdatedUnits(ctx context.Context) []string {
	out, _ := e.run(ctx, "needrestart", "-b", "-r", "l")
	var l []string
	for _, ln := range strings.Split(out, "\n") {
		if u, ok := strings.CutPrefix(strings.TrimSpace(ln), "NEEDRESTART-SVC: "); ok && svcRe.MatchString(u) {
			l = append(l, u)
		}
	}
	return l
}

func (e *kindEnv) runUpdRestart(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[updRestartArgs](c)
	if err != nil {
		return nil, err
	}
	outdated := e.outdatedUnits(ctx)
	want := a.Units
	if len(want) == 0 {
		for _, u := range outdated {
			if !neverRestart.MatchString(u) {
				want = append(want, u)
			}
		}
	}
	var done []string
	for _, u := range want {
		if !contains(outdated, u) {
			return nil, fmt.Errorf("%s does not run on outdated libraries", u)
		}
		if neverRestart.MatchString(u) {
			return nil, fmt.Errorf("%s is left alone by this action (switch the pair over and reboot the node instead)", u)
		}
		if _, err := e.run(ctx, "systemctl", "restart", u); err != nil {
			return nil, err
		}
		done = append(done, u)
	}
	return jsonOf(map[string]any{"restarted": done}), nil
}

// ---- management NIC

func (e *kindEnv) mgmtFiles(a mgmtArgs) []oscfg.File {
	files := []oscfg.File{a.New.Render()}
	if a.Resolvers != nil {
		files = append(files, a.Resolvers.Render())
	}
	return files
}

func (e *kindEnv) reloadNet(ctx context.Context, c *hostjob.Call, m oscfg.Management) {
	e.best(ctx, c, "netplan", "generate")
	e.best(ctx, c, "networkctl", "reload")
	if n := ifaceName(e.h, m, func(a ...string) (string, error) { return e.run(ctx, a...) }); n != "" {
		e.best(ctx, c, "networkctl", "reconfigure", n)
	}
	e.best(ctx, c, "systemctl", "restart", "systemd-resolved.service")
}

func (e *kindEnv) runMgmt(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[mgmtArgs](c)
	if err != nil {
		return nil, err
	}
	files := e.mgmtFiles(a)
	paths := []string{oscfg.PathManagement, oscfg.PathResolved, PathNetplan, PathNetplan + netplanSuffix, PathCloudNetOff}
	c.Logf("the API listens on %s and %s until the change is confirmed", a.ListenOld, a.ListenNew)
	err = e.transact(ctx, c, true, nil, paths, func() error {
		if err := e.writeFiles(files...); err != nil {
			return err
		}
		if a.Adopt {
			// the file is kept: moved aside, byte for byte
			if err := e.h.Rename(PathNetplan, PathNetplan+netplanSuffix); err != nil {
				return err
			}
			_ = e.h.WriteFile(PathCloudNetOff, []byte("# Written by the EasyCore ePDG API: the network is managed through its API now.\nnetwork: {config: disabled}\n"), 0o644)
		}
		e.reloadNet(ctx, c, a.New)
		return nil
	})
	if err != nil {
		e.reloadNet(ctx, c, a.Old)
		return nil, err
	}
	return jsonOf(map[string]any{"addresses": a.New.Addresses, "listen": a.ListenNew}), nil
}

// revertMgmt puts the old configuration back. It must work when the API is dead and at boot, before networkd runs:
// the files first, the reloads best effort.
func (e *kindEnv) revertMgmt(ctx context.Context, c *hostjob.Call) error {
	a, err := hostjob.DecodeArgs[mgmtArgs](c.Args)
	if err != nil {
		return err
	}
	sn, err := restoreSnapshot(e.h, e.cfg, c.ID)
	if err != nil {
		return err
	}
	if sn == nil { // no snapshot: the run died before it was taken, or the revert ran before; undo by the known names
		if _, err := e.h.ReadFile(PathNetplan + netplanSuffix); err == nil {
			if err := e.h.Rename(PathNetplan+netplanSuffix, PathNetplan); err != nil {
				return err
			}
		}
		if a.Adopt {
			_ = e.h.Remove(oscfg.PathManagement)
			_ = e.h.Remove(PathCloudNetOff)
		}
	}
	// the adopted netplan file was moved, not copied: the snapshot restored a copy, so the moved one goes
	if a.Adopt {
		_ = e.h.Remove(PathNetplan + netplanSuffix)
	}
	e.reloadNet(ctx, c, a.Old)
	dropSnapshot(e.h, e.cfg, c.ID)
	return nil
}

// commitMgmt makes the new address the API's own: api.env, the site file's MGMT_IP when it named a removed address, and
// the API certificate's names (the key stays: tlsreissue.go).
func (e *kindEnv) commitMgmt(ctx context.Context, c *hostjob.Call) error {
	a, err := hostjob.DecodeArgs[mgmtArgs](c.Args)
	if err != nil {
		return err
	}
	envPath := filepath.Join(e.cfg.Etc, "api.env")
	if b, err := e.h.ReadFile(envPath); err == nil {
		lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		done := false
		for i, l := range lines {
			if strings.HasPrefix(l, "EPDG_API_LISTEN=") {
				lines[i], done = "EPDG_API_LISTEN="+a.ListenNew, true
			}
		}
		if !done {
			lines = append(lines, "EPDG_API_LISTEN="+a.ListenNew)
		}
		if err := e.h.WriteFile(envPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			return fmt.Errorf("api.env was not updated: %w", err)
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := e.h.WriteFile(envPath, []byte("EPDG_API_LISTEN="+a.ListenNew+"\n"), 0o600); err != nil {
			return err
		}
	}
	e.followSite(c, a)
	e.followCertificate(c, a)
	_ = e.saveState("management", map[string]any{"management": a.New, "resolvers": a.Resolvers})
	dropSnapshot(e.h, e.cfg, c.ID)
	return nil
}

// followSite moves the site file's MGMT_IP to the new address when it named an address that is gone. The pair's
// files are re-rendered by the next settings apply.
func (e *kindEnv) followSite(c *hostjob.Call, a mgmtArgs) {
	b, err := e.h.ReadFile(e.cfg.Site)
	if err != nil {
		return
	}
	cur, err := parseSite(string(b))
	if err != nil || cur["MGMT_IP"] == "" {
		return
	}
	old, err := netip.ParseAddr(cur["MGMT_IP"])
	if err != nil {
		return
	}
	gone := false
	for _, r := range oscfg.Management(a.Old).IPs() {
		gone = gone || (r == old && !contains(addrStrings(a.New.IPs()), old.String()))
	}
	if !gone || len(a.New.IPs()) == 0 {
		return
	}
	next := map[string]string{"MGMT_IP": a.New.IPs()[0].String()}
	out := renderSite(string(b), next, []string{"MGMT_IP"})
	if e.h.WriteFile(e.cfg.Site, []byte(out), 0o644) == nil {
		_ = e.h.WriteFile(filepath.Join(e.cfg.State, "site.env.base"), []byte(out), 0o600)
		c.Logf("MGMT_IP in the site file is now %s; apply the settings so the pair files follow", next["MGMT_IP"])
	}
}

func addrStrings(l []netip.Addr) []string {
	var o []string
	for _, a := range l {
		o = append(o, a.String())
	}
	return o
}

// ---- firewall

func (e *kindEnv) runFirewall(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[firewallArgs](c)
	if err != nil {
		return nil, err
	}
	files, err := a.Firewall.Render(a.Base)
	if err != nil {
		return nil, err
	}
	err = e.transact(ctx, c, true, nil, []string{oscfg.PathFirewall, oscfg.PathFirewallUnit}, func() error {
		for _, f := range files {
			if err := e.h.WriteFile(f.Path, []byte(f.Content), os.FileMode(f.Mode)); err != nil {
				return err
			}
		}
		if out, err := e.run(ctx, "nft", "-c", "-f", oscfg.PathFirewall); err != nil {
			return fmt.Errorf("nftables rejects the rules: %s", tail(out, 3))
		}
		return e.loadFirewall(ctx)
	})
	if err != nil {
		e.best(ctx, c, "systemctl", "restart", "easycore-firewall.service")
		return nil, err
	}
	return jsonOf(map[string]any{"mode": a.Mode}), nil
}

// loadFirewall has systemd load the file (the unit is enabled, so it is loaded at boot too).
func (e *kindEnv) loadFirewall(ctx context.Context) error {
	for _, c := range [][]string{{"systemctl", "daemon-reload"}, {"systemctl", "enable", "easycore-firewall.service"}, {"systemctl", "restart", "easycore-firewall.service"}} {
		if out, err := e.run(ctx, c...); err != nil {
			return fmt.Errorf("%s: %s", strings.Join(c, " "), tail(out, 2))
		}
	}
	return nil
}

func (e *kindEnv) revertFirewall(ctx context.Context, c *hostjob.Call) error {
	sn, err := restoreSnapshot(e.h, e.cfg, c.ID)
	if err != nil {
		return err
	}
	if _, rerr := e.h.ReadFile(oscfg.PathFirewall); rerr != nil {
		// there was no firewall before: take the table away
		_ = e.h.Remove(oscfg.PathFirewallUnit)
		e.best(ctx, c, "systemctl", "disable", "--now", "easycore-firewall.service")
		e.best(ctx, c, "nft", "delete", "table", "inet", oscfg.FirewallTable)
		e.best(ctx, c, "systemctl", "daemon-reload")
	} else if sn != nil {
		e.best(ctx, c, "systemctl", "daemon-reload")
		e.best(ctx, c, "systemctl", "restart", "easycore-firewall.service")
	}
	dropSnapshot(e.h, e.cfg, c.ID)
	return nil
}

func (e *kindEnv) commitFirewall(ctx context.Context, c *hostjob.Call) error {
	a, err := hostjob.DecodeArgs[firewallArgs](c.Args)
	if err != nil {
		return err
	}
	_ = e.saveState("firewall", a.Firewall)
	dropSnapshot(e.h, e.cfg, c.ID)
	return nil
}

// ---- SSH access

func (e *kindEnv) home(ctx context.Context, name string) (home string, exists bool) {
	if name == "root" {
		return "/root", true
	}
	out, err := e.run(ctx, "getent", "passwd", name)
	if err != nil {
		return "/home/" + name, false
	}
	if f := strings.Split(strings.TrimSpace(out), ":"); len(f) >= 6 && f[5] != "" {
		return f[5], true
	}
	return "/home/" + name, true
}

func (e *kindEnv) isSudo(ctx context.Context, name string) bool {
	out, err := e.run(ctx, "id", "-nG", name)
	return err == nil && contains(strings.Fields(out), "sudo")
}

func (e *kindEnv) runAccess(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[accessArgs](c)
	if err != nil {
		return nil, err
	}
	sshd, keys, err := a.Access.Render()
	if err != nil {
		return nil, err
	}
	type acct struct {
		u      oscfg.User
		home   string
		exists bool
	}
	var accts []acct
	extra := map[string]string{}
	paths := []string{oscfg.PathSSHD, pathSSHSocket}
	for _, u := range a.Users {
		h, ex := e.home(ctx, u.Name)
		accts = append(accts, acct{u, h, ex})
		paths = append(paths, h+"/.ssh/authorized_keys")
		extra["home:"+u.Name] = h
		if !ex {
			extra["created:"+u.Name] = "1"
		} else if u.Name != "root" && e.isSudo(ctx, u.Name) {
			extra["sudo:"+u.Name] = "1"
		}
	}
	err = e.transact(ctx, c, true, extra, paths, func() error {
		for _, ac := range accts {
			for _, cmd := range oscfg.UserCmds(ac.u, ac.exists) {
				if out, err := e.run(ctx, cmd.Argv...); err != nil && !strings.Contains(cmd.Argv[0], "gpasswd") {
					return fmt.Errorf("%s: %s", strings.Join(cmd.Argv, " "), tail(out, 2))
				}
			}
			dir := ac.home + "/.ssh"
			if err := e.h.WriteFile(dir+"/authorized_keys", []byte(keys[ac.u.Name]), 0o600); err != nil {
				return err
			}
			if ac.u.Name != "root" {
				e.best(ctx, c, "chown", "-R", ac.u.Name+":", dir)
			}
			e.best(ctx, c, "chmod", "700", dir)
		}
		if err := e.h.WriteFile(sshd.Path, []byte(sshd.Content), os.FileMode(sshd.Mode)); err != nil {
			return err
		}
		if out, err := e.run(ctx, "sshd", "-t"); err != nil {
			return fmt.Errorf("sshd rejects the settings: %s", tail(out, 3))
		}
		return e.reloadSSH(ctx, c, a.SSH.Port)
	})
	if err != nil {
		e.best(ctx, c, "systemctl", "reload", "ssh.service")
		return nil, err
	}
	return nil, nil
}

// reloadSSH applies the sshd settings. Ubuntu starts sshd from ssh.socket, which owns the port.
func (e *kindEnv) reloadSSH(ctx context.Context, c *hostjob.Call, port int) error {
	socket := false
	if out, err := e.run(ctx, "systemctl", "is-active", "ssh.socket"); err == nil && strings.TrimSpace(out) == "active" {
		socket = true
	}
	if socket {
		if port != 0 {
			conf := oscfg.Header + "[Socket]\nListenStream=\nListenStream=" + strconv.Itoa(port) + "\n"
			if err := e.h.WriteFile(pathSSHSocket, []byte(conf), 0o644); err != nil {
				return err
			}
		} else {
			_ = e.h.Remove(pathSSHSocket)
		}
		e.best(ctx, c, "systemctl", "daemon-reload")
		if out, err := e.run(ctx, "systemctl", "restart", "ssh.socket"); err != nil {
			return fmt.Errorf("ssh.socket: %s", tail(out, 2))
		}
	}
	if out, err := e.run(ctx, "systemctl", "reload", "ssh.service"); err != nil && !socket {
		return fmt.Errorf("ssh: %s", tail(out, 2))
	}
	return nil
}

func (e *kindEnv) revertAccess(ctx context.Context, c *hostjob.Call) error {
	sn, err := restoreSnapshot(e.h, e.cfg, c.ID)
	if err != nil {
		return err
	}
	if sn != nil {
		// sudo membership: a user who was not in the group before leaves it again (accounts are never deleted)
		a, derr := hostjob.DecodeArgs[accessArgs](c.Args)
		if derr == nil {
			for _, u := range a.Users {
				if u.Name == "root" {
					continue
				}
				if u.Sudo && sn.Extra["sudo:"+u.Name] != "1" {
					e.best(ctx, c, "gpasswd", "-d", u.Name, "sudo")
				}
				if !u.Sudo && sn.Extra["sudo:"+u.Name] == "1" {
					e.best(ctx, c, "usermod", "-aG", "sudo", u.Name)
				}
			}
		}
	}
	e.best(ctx, c, "systemctl", "daemon-reload")
	e.best(ctx, c, "systemctl", "restart", "ssh.socket")
	e.best(ctx, c, "systemctl", "reload", "ssh.service")
	dropSnapshot(e.h, e.cfg, c.ID)
	return nil
}

func (e *kindEnv) commitAccess(ctx context.Context, c *hostjob.Call) error {
	a, err := hostjob.DecodeArgs[accessArgs](c.Args)
	if err != nil {
		return err
	}
	_ = e.saveState("access", a.Access)
	dropSnapshot(e.h, e.cfg, c.ID)
	return nil
}

// ---- swap, sysctl, storage, log shipping

func (e *kindEnv) swapSizeMB(ctx context.Context) int {
	out, err := e.run(ctx, "stat", "-c", "%s", oscfg.SwapPath)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	return int(n >> 20)
}

func (e *kindEnv) runSwap(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[swapArgs](c)
	if err != nil {
		return nil, err
	}
	cmds, err := a.Swap.Plan(e.swapSizeMB(ctx))
	if err != nil {
		return nil, err
	}
	for i, cmd := range cmds {
		c.Report(strings.Join(cmd.Argv, " "), 10+80*i/len(cmds))
		if out, err := e.run(ctx, cmd.Argv...); err != nil {
			return nil, fmt.Errorf("%s: %s", strings.Join(cmd.Argv, " "), tail(out, 2))
		}
	}
	if b, err := e.h.ReadFile(pathFstab); err == nil {
		if next := oscfg.EditFstab(string(b), a.Enabled); next != string(b) {
			if err := e.h.WriteFile(pathFstab, []byte(next), 0o644); err != nil {
				return nil, err
			}
		}
	}
	if a.Swappiness != nil {
		conf := fmt.Sprintf("%svm.swappiness = %d\n", oscfg.Header, *a.Swappiness)
		if err := e.h.WriteFile(pathSwapSysctl, []byte(conf), 0o644); err != nil {
			return nil, err
		}
		e.best(ctx, c, "sysctl", "-w", fmt.Sprintf("vm.swappiness=%d", *a.Swappiness))
	} else {
		_ = e.h.Remove(pathSwapSysctl)
	}
	_ = e.saveState("swap", a.Swap)
	return nil, nil
}

func (e *kindEnv) runSysctl(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[sysctlArgs](c)
	if err != nil {
		return nil, err
	}
	f, err := a.Sysctl.Render()
	if err != nil {
		return nil, err
	}
	err = e.transact(ctx, c, false, nil, []string{f.Path}, func() error {
		if len(a.Values) == 0 {
			return e.h.Remove(f.Path)
		}
		if err := e.h.WriteFile(f.Path, []byte(f.Content), os.FileMode(f.Mode)); err != nil {
			return err
		}
		if out, err := e.run(ctx, "sysctl", "-p", f.Path); err != nil {
			return fmt.Errorf("the kernel refuses a value: %s", tail(out, 3))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	_ = e.saveState("sysctl", a.Sysctl)
	return nil, nil
}

func (e *kindEnv) runGrow(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[growArgs](c)
	if err != nil {
		return nil, err
	}
	cmds, err := a.Grow.Plan()
	if err != nil {
		return nil, err
	}
	for _, cmd := range cmds {
		c.Report(strings.Join(cmd.Argv, " "), 30)
		if out, err := e.run(ctx, cmd.Argv...); err != nil && !strings.Contains(out, "NOCHANGE") {
			return nil, fmt.Errorf("%s: %s", strings.Join(cmd.Argv, " "), tail(out, 3))
		}
	}
	return nil, nil
}

func (e *kindEnv) runLogShip(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[logshipArgs](c)
	if err != nil {
		return nil, err
	}
	f, err := a.LogShip.Render()
	if err != nil {
		return nil, err
	}
	err = e.transact(ctx, c, false, nil, []string{f.Path}, func() error {
		if err := e.h.WriteFile(f.Path, []byte(f.Content), os.FileMode(f.Mode)); err != nil {
			return err
		}
		if out, err := e.run(ctx, "rsyslogd", "-N1"); err != nil {
			return fmt.Errorf("rsyslog rejects the configuration: %s", tail(out, 3))
		}
		_, err := e.run(ctx, "systemctl", "restart", "rsyslog.service")
		return err
	})
	if err != nil {
		e.best(ctx, c, "systemctl", "restart", "rsyslog.service")
		return nil, err
	}
	_ = e.saveState("logship", a.LogShip)
	return nil, nil
}

// ---- power

// peerActive reports whether the HA controller says the peer is active now.
func (e *kindEnv) haView(ctx context.Context) (role, peer string, ok bool) {
	out, err := e.run(ctx, "easycore-ha", "status", "-json")
	if err != nil {
		return "", "", false
	}
	var st struct {
		Role string `json:"role"`
		Peer struct {
			Role string `json:"role"`
		} `json:"peer"`
	}
	if json.Unmarshal([]byte(out), &st) != nil {
		return "", "", false
	}
	return st.Role, st.Peer.Role, true
}

func (e *kindEnv) runPower(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := decode[powerArgs](c)
	if err != nil {
		return nil, err
	}
	if a.SwitchOver {
		c.Report("handing the active role to the peer", 10)
		if out, err := e.run(ctx, "easycore-ha", "switchover"); err != nil {
			return nil, fmt.Errorf("the switchover was refused, so nothing was powered off: %s", tail(out, 3))
		}
		deadline := e.now().Add(3 * time.Minute)
		for {
			role, peer, ok := e.haView(ctx)
			if ok && role != "active" && peer == "active" {
				break
			}
			if !e.now().Before(deadline) {
				return nil, errors.New("the peer did not become active in 3 minutes, so nothing was powered off")
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
	}
	c.Report(a.Action, 60)
	verb := map[string]string{oscfg.Reboot: "reboot", oscfg.Shutdown: "poweroff"}[a.Action]
	if out, err := e.run(ctx, "systemctl", verb); err != nil {
		return nil, fmt.Errorf("systemctl %s: %s", verb, tail(out, 2))
	}
	// the host goes down now; the job is settled by the boot guard
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Minute):
	}
	return nil, errors.New("the host did not go down")
}

// settlePower runs at boot (or when the unit is gone): a reboot worked when the node is up again; a shutdown leaves
// the node off, so only the hypervisor starts it again.
func (e *kindEnv) settlePower(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
	a, err := hostjob.DecodeArgs[powerArgs](c.Args)
	if err != nil {
		return nil, err
	}
	return jsonOf(map[string]any{"action": a.Action, "power_off": a.Action == oscfg.Shutdown, "settled_at": e.now().UTC()}), nil
}
