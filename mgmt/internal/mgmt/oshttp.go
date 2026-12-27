package mgmt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
	"github.com/Easy5GCore/EasyCore-HA/oscfg"

	"github.com/Easy5GCore/EasyCore-ePDG/mgmt/internal/oscfgx"
)

// The routes of the OS settings, all under /api/v1 and all owner-token. A change is a hostjob job run in this process
// (it is root); the answer is 200 with the result when the job finished, 202 when it waits for its confirm or runs on
// in its own unit. GET /api/v1/jobs/{id} follows any of them.

func (s *Server) osRoutes(m *http.ServeMux, own func(func(http.ResponseWriter, *http.Request, *Owner)) http.HandlerFunc) {
	for _, r := range []struct {
		pat string
		f   func(http.ResponseWriter, *http.Request, *Owner)
	}{
		{"GET /api/v1/system/host", s.hostGet},
		{"PUT /api/v1/system/host", s.hostPut},
		{"GET /api/v1/system/time", s.timeGet},
		{"PUT /api/v1/system/time", s.timePut},
		{"POST /api/v1/system/time/set", s.timeSet},
		{"POST /api/v1/system/time/sync", s.timeSync},
		{"GET /api/v1/system/versions", s.versions},
		{"GET /api/v1/system/network/management", s.mgmtGet},
		{"PUT /api/v1/system/network/management", s.mgmtPut},
		{"POST /api/v1/system/network/management/confirm", s.mgmtConfirm},
		{"POST /api/v1/system/network/management/revert", s.mgmtRevert},
		{"GET /api/v1/system/os-updates", s.updGet},
		{"POST /api/v1/system/os-updates/apply", s.updApply},
		{"POST /api/v1/system/os-updates/restart", s.updRestart},
		{"GET /api/v1/system/os-updates/policy", s.updPolicyGet},
		{"PUT /api/v1/system/os-updates/policy", s.updPolicyPut},
		{"POST /api/v1/system/reboot", s.power(oscfg.Reboot)},
		{"POST /api/v1/system/shutdown", s.power(oscfg.Shutdown)},
		{"GET /api/v1/system/storage", s.storageGet},
		{"POST /api/v1/system/storage/grow", s.storageGrow},
		{"GET /api/v1/system/swap", s.swapGet},
		{"PUT /api/v1/system/swap", s.swapPut},
		{"GET /api/v1/system/sysctl", s.sysctlGet},
		{"PUT /api/v1/system/sysctl", s.sysctlPut},
		{"GET /api/v1/system/access", s.accessGet},
		{"PUT /api/v1/system/access", s.accessPut},
		{"POST /api/v1/system/access/confirm", s.confirmer(KindAccess, "access")},
		{"POST /api/v1/system/access/revert", s.reverter(KindAccess, "access")},
		{"GET /api/v1/system/firewall", s.firewallGet},
		{"PUT /api/v1/system/firewall", s.firewallPut},
		{"POST /api/v1/system/firewall/confirm", s.confirmer(KindFirewall, "firewall")},
		{"POST /api/v1/system/firewall/revert", s.reverter(KindFirewall, "firewall")},
		{"GET /api/v1/services/{name}", s.serviceGet},
		{"GET /api/v1/logs/files/{which}", s.logFile},
		{"GET /api/v1/logs/destinations", s.logDestGet},
		{"PUT /api/v1/logs/destinations", s.logDestPut},
	} {
		m.HandleFunc(r.pat, own(r.f))
	}
	s.diagRoutes(m, own)
}

// wait times: how long a request waits for its job.
const (
	waitShort = 90 * time.Second
	waitApply = 20 * time.Second
)

// apply submits a job and answers.
func (s *Server) apply(w http.ResponseWriter, r *http.Request, kind, audit string, args any, wait time.Duration, extra map[string]any) {
	j, err := s.os.run(kind, args, "owner", wait)
	if err != nil {
		switch {
		case errors.Is(err, hostjob.ErrInvalid):
			s.problem(w, 422, "os.invalid", strings.TrimPrefix(err.Error(), "hostjob: invalid request: "))
		case errors.Is(err, hostjob.ErrConflict):
			s.problem(w, 409, "os.busy", strings.TrimPrefix(err.Error(), "hostjob: another job holds the lock class: "))
		default:
			s.fail(w, err)
		}
		return
	}
	res := string(j.State.Status)
	s.audit.Write(AuditEntry{Action: audit, Target: j.Request.ID, Result: res, Remote: clientIP(r)})
	out := map[string]any{"job_id": j.Request.ID, "state": res}
	for k, v := range extra {
		out[k] = v
	}
	code := 200
	switch j.State.Status {
	case hostjob.Succeeded:
		if len(j.State.Result) > 0 {
			out["result"] = j.State.Result
		}
	case hostjob.Failed, hostjob.Reverted, hostjob.Canceled:
		s.problem(w, 500, "os.failed", j.State.Error)
		return
	case hostjob.AwaitingConfirm:
		code = 202
		out["confirm_deadline"] = j.State.ConfirmDeadline
		out["window_seconds"] = int(s.os.confirmWindow().Seconds())
	default:
		code = 202
	}
	s.json(w, code, out)
}

func (o *osJobs) confirmWindow() time.Duration {
	return o.env.cfg.OSConfirmWindow
}

func (s *Server) hrun(ctx context.Context, argv ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return s.host.Run(c, argv, "")
}

func (s *Server) readText(path string) string {
	b, _ := s.host.ReadFile(path)
	return strings.TrimSpace(string(b))
}

// ---- host name and time zone

type hostView struct {
	Hostname string            `json:"hostname"`
	Domain   string            `json:"domain"`
	FQDN     string            `json:"fqdn"`
	Timezone string            `json:"timezone"`
	Hosts    []oscfg.HostEntry `json:"hosts"`
}

var hostsBoiler = regexp.MustCompile(`^(127\.0\.0\.1|127\.0\.1\.1|::1|ff02::)`)

func (s *Server) hostState(ctx context.Context) hostView {
	v := hostView{Hostname: s.readText(oscfg.PathHostname), Hosts: []oscfg.HostEntry{}}
	for _, l := range strings.Split(s.readText(oscfg.PathHosts), "\n") {
		l = strings.TrimSpace(l)
		f := strings.Fields(l)
		if len(f) < 2 || strings.HasPrefix(l, "#") {
			continue
		}
		if f[0] == "127.0.1.1" {
			if strings.Contains(f[1], ".") && v.Hostname != "" {
				v.Domain = strings.TrimPrefix(f[1], v.Hostname+".")
			}
			continue
		}
		if hostsBoiler.MatchString(l) {
			continue
		}
		v.Hosts = append(v.Hosts, oscfg.HostEntry{Address: f[0], Names: f[1:]})
	}
	v.FQDN = v.Hostname
	if v.Domain != "" {
		v.FQDN += "." + v.Domain
	}
	if out, err := s.hrun(ctx, "timedatectl", "show", "-p", "Timezone", "--value"); err == nil {
		v.Timezone = strings.TrimSpace(out)
	}
	return v
}

func (s *Server) hostGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.json(w, 200, s.hostState(r.Context()))
}

func (s *Server) zoneKnown(z string) bool {
	if oscfg.ValidZone(z) != nil {
		return false
	}
	_, err := s.host.ReadFile(filepath.Join("/usr/share/zoneinfo", z))
	return err == nil
}

func (s *Server) hostPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in hostArgs
	if !s.decode(w, r, &in) {
		return
	}
	cur := s.hostState(r.Context())
	if in.Hosts == nil {
		in.Hosts = cur.Hosts // the lines of /etc/hosts the API keeps are not part of this request
	}
	if in.Timezone != "" && !s.zoneKnown(in.Timezone) {
		s.problem(w, 422, "os.invalid", fmt.Sprintf("%q is not a time zone this host knows", in.Timezone))
		return
	}
	s.apply(w, r, KindHost, "system.host", in, waitShort, nil)
}

// ---- time

type timeView struct {
	Settings oscfg.Time     `json:"settings"`
	State    map[string]any `json:"state"`
}

func (s *Server) timeState(ctx context.Context) timeView {
	src, conf := s.readText(oscfg.PathChronySource), s.readText(oscfg.PathChronyConf)
	_, poolsErr := s.host.ReadFile(pathUbuntuPools)
	t := oscfg.ParseTime(src, conf, poolsErr == nil)
	st := map[string]any{"time": s.cfg.Now().UTC(), "synchronised": false}
	if out, err := s.hrun(ctx, "timedatectl", "show", "-p", "Timezone", "--value"); err == nil {
		t.Zone = strings.TrimSpace(out)
		st["timezone"] = t.Zone
	}
	if out, err := s.hrun(ctx, "chronyc", "-c", "tracking"); err == nil {
		// ref id, ref name, stratum, ref time, system time offset, last offset, rms offset, frequency, ..., leap status
		f := strings.Split(strings.TrimSpace(out), ",")
		if len(f) >= 14 {
			st["reference"], st["stratum"], st["offset_seconds"], st["leap"] = f[1], f[2], f[4], f[13]
			st["synchronised"] = f[0] != "00000000" && f[13] != "Not synchronised"
		}
	}
	return timeView{Settings: t, State: st}
}

func (s *Server) timeGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.json(w, 200, s.timeState(r.Context()))
}

func (s *Server) timePut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in timeArgs
	if !s.decode(w, r, &in) {
		return
	}
	if in.Servers == nil {
		in.Servers = []oscfg.TimeServer{}
	}
	if in.Zone != "" && !s.zoneKnown(in.Zone) {
		s.problem(w, 422, "os.invalid", fmt.Sprintf("%q is not a time zone this host knows", in.Zone))
		return
	}
	s.apply(w, r, KindTime, "system.time", in, waitShort, nil)
}

func (s *Server) timeSet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in struct {
		Time time.Time `json:"time"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	s.apply(w, r, KindTimeSet, "system.time.set", timeSetArgs{Unix: in.Time.Unix()}, waitShort, nil)
}

func (s *Server) timeSync(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.apply(w, r, KindTimeSync, "system.time.sync", struct{}{}, waitShort, nil)
}

// ---- versions

func (s *Server) versions(w http.ResponseWriter, r *http.Request, _ *Owner) {
	ctx := r.Context()
	pin, _ := s.host.ReadFile(s.cfg.deploy("pair.pin"))
	haTag := ""
	for _, l := range strings.Split(string(pin), "\n") {
		if v, ok := strings.CutPrefix(l, "EASYCORE_HA_TAG="); ok {
			haTag = v
		}
	}
	hv, _ := s.hrun(ctx, "easycore-ha", "version")
	pkgs := map[string]string{}
	for _, p := range []string{"docker-ce", "containerd.io", "frr", "chrony", "nftables", "openssh-server"} {
		if out, err := s.hrun(ctx, "dpkg-query", "-W", "-f", "${Version}", p); err == nil {
			pkgs[p] = strings.TrimSpace(out)
		}
	}
	osName := ""
	for _, l := range strings.Split(s.readText("/etc/os-release"), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			osName = strings.Trim(v, `"`)
		}
	}
	kernel, _ := s.hrun(ctx, "uname", "-r")
	s.json(w, 200, map[string]any{"api": Version, "kit": s.kitRevision(ctx), "easycore_ha_pinned": haTag, "easycore_ha_installed": strings.TrimSpace(hv),
		"os": osName, "kernel": strings.TrimSpace(kernel), "packages": pkgs})
}

// ---- OS updates

func (s *Server) updGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	ctx := r.Context()
	out := map[string]any{}
	if sim, err := s.hrun(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"); err == nil {
		var all, sec []string
		for _, l := range strings.Split(sim, "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[0] == "Inst" {
				all = append(all, f[1])
				if strings.Contains(l, "-security") {
					sec = append(sec, f[1])
				}
			}
		}
		out["upgradable"], out["security"] = all, sec
	}
	_, rerr := s.host.ReadFile(pathReboot)
	out["reboot_required"] = rerr == nil
	held, _ := s.hrun(ctx, "apt-mark", "showhold")
	out["held"] = strings.Fields(held)
	out["outdated_services"] = s.os.env.outdatedUnits(ctx)
	if b, err := s.host.ReadFile("/var/lib/apt/periodic/update-success-stamp"); err == nil {
		_ = b
		out["package_lists_checked"] = true
	}
	out["policy"] = s.updPolicy()
	s.json(w, 200, out)
}

func (s *Server) updPolicy() updPolicyArgs {
	var p updPolicyArgs
	if b, err := s.host.ReadFile(oscfg.PathUnattended); err == nil {
		p.SecurityAuto = strings.Contains(string(b), `Unattended-Upgrade "1"`)
	}
	return p
}

func (s *Server) updPolicyGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.json(w, 200, s.updPolicy())
}

func (s *Server) updPolicyPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in updPolicyArgs
	if !s.decode(w, r, &in) {
		return
	}
	s.apply(w, r, KindUpdPolicy, "system.os-updates.policy", in, waitShort, nil)
}

func (s *Server) updApply(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.apply(w, r, KindUpdApply, "system.os-updates.apply", struct{}{}, waitApply, nil)
}

func (s *Server) updRestart(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in updRestartArgs
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	s.apply(w, r, KindUpdRestart, "system.os-updates.restart", in, waitShort, nil)
}

// ---- reboot and shutdown

// haRole is this node's place in its pair: single when there is no controller.
func (s *Server) haRole(ctx context.Context) oscfg.Role {
	site, _ := s.readSite()
	if site["NODE_ID"] == "" {
		return oscfg.RoleSingle
	}
	role, _, ok := s.os.env.haView(ctx)
	if !ok {
		return oscfg.RoleSingle
	}
	if role == "active" {
		return oscfg.RoleActive
	}
	return oscfg.RoleStandby
}

func (s *Server) power(action string) func(http.ResponseWriter, *http.Request, *Owner) {
	return func(w http.ResponseWriter, r *http.Request, _ *Owner) {
		req := oscfg.PowerRequest{Action: action}
		if r.ContentLength != 0 && !s.decode(w, r, &req) {
			return
		}
		req.Action = action
		d, err := oscfg.CheckPower(s.haRole(r.Context()), req)
		if err != nil {
			code := "os.invalid"
			status := 422
			if errors.Is(err, oscfg.ErrActiveNeedsSwitch) {
				code, status = "os.active", 409
			}
			s.problem(w, status, code, err.Error())
			return
		}
		s.apply(w, r, KindPower, "system."+action, powerArgs{Action: action, SwitchOver: d.SwitchOverFirst}, waitApply,
			map[string]any{"switch_first": d.SwitchOverFirst, "power_off": d.RecordPowerOff})
	}
}

// ---- storage, swap, sysctl

func (s *Server) storageGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	ctx := r.Context()
	out := map[string]any{}
	if df, err := s.hrun(ctx, "df", "-B1", "--output=source,fstype,size,used,avail,target", "/"); err == nil {
		if ls := strings.Split(strings.TrimSpace(df), "\n"); len(ls) >= 2 {
			f := strings.Fields(ls[1])
			if len(f) == 6 {
				n := func(x string) int64 { v, _ := strconv.ParseInt(x, 10, 64); return v }
				out["root"] = map[string]any{"device": f[0], "fstype": f[1], "size_bytes": n(f[2]), "used_bytes": n(f[3]), "avail_bytes": n(f[4]), "mount": f[5]}
			}
		}
	}
	if lb, err := s.hrun(ctx, "lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,PKNAME"); err == nil && json.Valid([]byte(lb)) {
		out["block_devices"] = json.RawMessage(lb)
	}
	if _, plan, err := s.growPlan(ctx); err == nil {
		out["grow_plan"] = plan
	} else {
		out["grow_plan"] = nil
		out["grow_note"] = err.Error()
	}
	out["swap"] = s.swapView(ctx)
	s.json(w, 200, out)
}

// growPlan works out which partition holds / and the commands that grow it.
func (s *Server) growPlan(ctx context.Context) (oscfgx.Grow, []string, error) {
	var g oscfgx.Grow
	out, err := s.hrun(ctx, "findmnt", "-n", "-o", "SOURCE,FSTYPE", "/")
	f := strings.Fields(out)
	if err != nil || len(f) < 2 {
		return g, nil, errors.New("the root file system's device is not known")
	}
	g.Device, g.FSType, g.Mount = f[0], f[1], "/"
	if strings.HasPrefix(g.Device, "/dev/mapper/") || strings.HasPrefix(g.Device, "/dev/dm-") {
		return g, nil, errors.New("the root file system is on LVM: grow it by hand (pvresize, lvextend)")
	}
	name := strings.TrimPrefix(g.Device, "/dev/")
	pk, err := s.hrun(ctx, "lsblk", "-no", "pkname", g.Device)
	if err != nil || strings.TrimSpace(pk) == "" {
		return g, nil, errors.New("the root file system is not on a partition of a disk")
	}
	g.Disk = "/dev/" + strings.TrimSpace(pk)
	n, err := strconv.Atoi(s.readText("/sys/class/block/" + name + "/partition"))
	if err != nil {
		return g, nil, errors.New("the partition number of the root file system is not known")
	}
	g.Part = n
	cmds, err := g.Plan()
	if err != nil {
		return g, nil, err
	}
	var plan []string
	for _, c := range cmds {
		plan = append(plan, strings.Join(c.Argv, " "))
	}
	return g, plan, nil
}

func (s *Server) storageGrow(w http.ResponseWriter, r *http.Request, _ *Owner) {
	g, _, err := s.growPlan(r.Context())
	if err != nil {
		s.problem(w, 409, "storage.cannot_grow", err.Error())
		return
	}
	s.apply(w, r, KindGrow, "system.storage.grow", growArgs{Grow: g}, waitShort, nil)
}

func (s *Server) swapView(ctx context.Context) map[string]any {
	v := map[string]any{"enabled": false, "size_mb": 0}
	if mb := s.os.env.swapSizeMB(ctx); mb > 0 {
		v["enabled"], v["size_mb"] = true, mb
	}
	var sw oscfgx.Swap
	if s.os.env.loadState("swap", &sw) && sw.Swappiness != nil {
		v["swappiness"] = *sw.Swappiness
	}
	if out, err := s.hrun(ctx, "sysctl", "-n", "vm.swappiness"); err == nil {
		v["current_swappiness"], _ = strconv.Atoi(strings.TrimSpace(out))
	}
	return v
}

func (s *Server) swapGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.json(w, 200, s.swapView(r.Context()))
}

func (s *Server) swapPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in oscfgx.Swap
	if !s.decode(w, r, &in) {
		return
	}
	if in.Enabled {
		// the swap file lives on /: leave room
		if out, err := s.hrun(r.Context(), "df", "-B1M", "--output=avail", "/"); err == nil {
			if ls := strings.Fields(out); len(ls) >= 2 {
				if avail, _ := strconv.Atoi(ls[1]); avail > 0 && in.SizeMB > avail-512 {
					s.problem(w, 422, "os.invalid", fmt.Sprintf("the swap file would leave under 512 MB free on / (%d MB free)", avail))
					return
				}
			}
		}
	}
	s.apply(w, r, KindSwap, "system.swap", swapArgs{Swap: in}, waitShort, nil)
}

func (s *Server) sysctlGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	sc := oscfgx.Sysctl{Values: map[string]string{}}
	if b, err := s.host.ReadFile(oscfgx.PathSysctl); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(strings.TrimSpace(l), "#") {
				sc.Values[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	s.json(w, 200, map[string]any{"values": sc.Values, "path": oscfgx.PathSysctl, "fixed_file": "/etc/sysctl.d/90-easycore-epdg.conf"})
}

func (s *Server) sysctlPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in oscfgx.Sysctl
	if !s.decode(w, r, &in) {
		return
	}
	if in.Values == nil {
		in.Values = map[string]string{}
	}
	// the kit's own file stays in charge of its keys
	if b, err := s.host.ReadFile("/etc/sysctl.d/90-easycore-epdg.conf"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, _, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(strings.TrimSpace(l), "#") {
				if _, clash := in.Values[strings.TrimSpace(k)]; clash {
					s.problem(w, 422, "os.invalid", strings.TrimSpace(k)+" is set by the kit's own sysctl file (90-easycore-epdg.conf) and is not changed from the API")
					return
				}
			}
		}
	}
	s.apply(w, r, KindSysctl, "system.sysctl", sysctlArgs{Sysctl: in}, waitShort, nil)
}

// ---- services and logs

func (s *Server) serviceGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	name := r.PathValue("name")
	if !unitRe.MatchString(name) || !contains(kitUnits, name) {
		s.problem(w, 404, "service.none", "not one of the kit's units (GET /api/v1/services lists them)")
		return
	}
	out, _ := s.hrun(r.Context(), "systemctl", "show", name, "-p", "ActiveState,SubState,UnitFileState,ActiveEnterTimestamp,MainPID,MemoryCurrent,NRestarts,Result,Description")
	m := parseKV(out)
	st, _ := s.hrun(r.Context(), "systemctl", "status", name, "--no-pager", "-n", "10")
	s.json(w, 200, map[string]any{"name": name, "active": m["ActiveState"], "sub": m["SubState"], "enabled": m["UnitFileState"], "since": m["ActiveEnterTimestamp"],
		"main_pid": m["MainPID"], "memory_bytes": m["MemoryCurrent"], "restarts": m["NRestarts"], "result": m["Result"], "description": m["Description"], "status": st})
}

func (s *Server) logFile(w http.ResponseWriter, r *http.Request, _ *Owner) {
	q := r.URL.Query()
	lines := 200
	if v := q.Get("lines"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 2000 {
			s.problem(w, 422, "logs.lines", "lines is 1 to 2000")
			return
		}
		lines = n
	}
	var path string
	switch r.PathValue("which") {
	case "audit":
		path = s.cfg.AuditLog
	case "build":
		tag := q.Get("tag")
		if tag == "" {
			tag = "epdg"
		}
		if !regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,40}$`).MatchString(tag) {
			s.problem(w, 422, "logs.tag", "tag is the image name the build log carries (epdg, aaa)")
			return
		}
		path = "/var/log/easycore-epdg/build-" + tag + ".log"
	default:
		s.problem(w, 404, "logs.file", "the files are build and audit")
		return
	}
	b, err := s.host.ReadFile(path)
	if err != nil {
		s.problem(w, 404, "logs.none", "there is no such log yet")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(tail(string(b), lines) + "\n"))
}

func (s *Server) logDestGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var l oscfgx.LogShip
	s.os.env.loadState("logship", &l)
	if l.Destinations == nil {
		l.Destinations = []oscfgx.LogDestination{}
	}
	s.json(w, 200, l)
}

func (s *Server) logDestPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in oscfgx.LogShip
	if !s.decode(w, r, &in) {
		return
	}
	if in.Destinations == nil {
		in.Destinations = []oscfgx.LogDestination{}
	}
	s.apply(w, r, KindLogShip, "logs.destinations", logshipArgs{LogShip: in}, waitShort, nil)
}

// ---- confirm and revert of a pending change

func (s *Server) confirmer(kind, what string) func(http.ResponseWriter, *http.Request, *Owner) {
	return func(w http.ResponseWriter, r *http.Request, _ *Owner) {
		j := s.os.pending(kind)
		if j == nil {
			s.problem(w, 404, what+".nothing_pending", "no "+what+" change waits for a confirm")
			return
		}
		if err := s.os.ex.Confirm(context.Background(), j.Request.ID); err != nil {
			s.problem(w, 409, what+".confirm", err.Error())
			return
		}
		s.audit.Write(AuditEntry{Action: "system." + what + ".confirm", Target: j.Request.ID, Result: "ok", Remote: clientIP(r)})
		s.json(w, 200, map[string]any{"confirmed": true, "job_id": j.Request.ID})
	}
}

func (s *Server) reverter(kind, what string) func(http.ResponseWriter, *http.Request, *Owner) {
	return func(w http.ResponseWriter, r *http.Request, _ *Owner) {
		j := s.os.pending(kind)
		if j == nil {
			s.problem(w, 404, what+".nothing_pending", "no "+what+" change waits for a confirm")
			return
		}
		if err := s.os.ex.Revert(context.Background(), j.Request.ID); err != nil {
			s.problem(w, 500, what+".revert", err.Error())
			return
		}
		s.kickListeners()
		s.audit.Write(AuditEntry{Action: "system." + what + ".revert", Target: j.Request.ID, Result: "ok", Remote: clientIP(r)})
		s.json(w, 200, map[string]any{"reverted": true, "job_id": j.Request.ID})
	}
}
