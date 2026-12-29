package mgmt

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Easy5GCore/EasyCore-HA/oscfg"
)

// ---- management NIC

type mgmtPutIn struct {
	Interface     string           `json:"interface"`
	MAC           string           `json:"mac"`
	DHCP          bool             `json:"dhcp"`
	Addresses     []string         `json:"addresses"`
	Gateway       string           `json:"gateway"`
	GatewayOnLink bool             `json:"gateway_on_link"`
	MTU           int              `json:"mtu"`
	Resolvers     *oscfg.Resolvers `json:"resolvers"`
	// DNS is shorthand for resolvers.servers; Search for resolvers.search.
	DNS    []string `json:"dns"`
	Search []string `json:"search"`
}

func (s *Server) pendingView(kind string) any {
	j := s.os.pending(kind)
	if j == nil {
		return nil
	}
	v := map[string]any{"job_id": j.Request.ID}
	if dl := j.State.ConfirmDeadline; dl != nil {
		v["deadline"], v["seconds_left"] = dl, int(dl.Sub(s.cfg.Now()).Seconds())
	}
	return v
}

func (s *Server) mgmtGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	st, err := currentManagement(s.host)
	if err != nil {
		s.problem(w, 404, "management.none", err.Error())
		return
	}
	out := map[string]any{"management": st.Management, "resolvers": st.Resolvers, "source": st.Source, "listen": s.envListen(),
		"pending_confirm": s.pendingView(KindMgmt), "confirm_window_seconds": int(s.os.confirmWindow().Seconds())}
	if st.Resolvers == nil {
		out["resolvers"] = oscfg.Resolvers{Servers: []string{}}
	}
	s.json(w, 200, out)
}

func (s *Server) nicExists(ctx context.Context, m oscfg.Management) bool {
	out, err := s.hrun(ctx, "ip", "-o", "link", "show")
	if err != nil {
		return true // cannot tell: the networkd match decides
	}
	for _, l := range strings.Split(out, "\n") {
		low := strings.ToLower(l)
		if m.Interface != "" {
			if f := strings.Fields(l); len(f) > 1 && strings.SplitN(strings.TrimSuffix(f[1], ":"), "@", 2)[0] == m.Interface {
				return true
			}
		} else if strings.Contains(low, "link/ether "+m.MAC) {
			return true
		}
	}
	return false
}

func sameNIC(a, b oscfg.Management) bool {
	switch {
	case a.Interface != "" && b.Interface != "":
		return a.Interface == b.Interface
	case a.MAC != "" && b.MAC != "":
		return a.MAC == b.MAC
	}
	return true // by name against by MAC: the NIC is checked to exist
}

func (s *Server) mgmtPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in mgmtPutIn
	if !s.decode(w, r, &in) {
		return
	}
	cur, err := currentManagement(s.host)
	if err != nil {
		s.problem(w, 404, "management.none", err.Error())
		return
	}
	if s.os.pending(KindMgmt) != nil {
		s.problem(w, 409, "management.pending", "a management change waits for its confirm: confirm or revert it first")
		return
	}
	nw := oscfg.Management{Interface: in.Interface, MAC: strings.ToLower(in.MAC), DHCP: in.DHCP, Addresses: in.Addresses, Gateway: in.Gateway, GatewayOnLink: in.GatewayOnLink, MTU: in.MTU}
	if nw.Interface == "" && nw.MAC == "" {
		nw.Interface, nw.MAC = cur.Management.Interface, cur.Management.MAC
	}
	if err := nw.Validate(); err != nil {
		s.problem(w, 422, "os.invalid", err.Error())
		return
	}
	if !sameNIC(cur.Management, nw) {
		s.problem(w, 422, "os.invalid", "the management NIC is the one the API listens on and cannot be changed here")
		return
	}
	if !s.nicExists(r.Context(), nw) {
		s.problem(w, 422, "os.invalid", "this host has no such network interface")
		return
	}
	res := cur.Resolvers
	switch {
	case in.Resolvers != nil:
		res = in.Resolvers
	case len(in.DNS) > 0 || len(in.Search) > 0:
		res = &oscfg.Resolvers{Servers: in.DNS, Search: in.Search}
	}
	if res != nil {
		if res.Servers == nil {
			res.Servers = []string{}
		}
		if err := res.Validate(); err != nil {
			s.problem(w, 422, "os.invalid", "resolvers: "+err.Error())
			return
		}
	}
	ch, err := oscfg.PlanChange(cur.Management, nw)
	if err != nil {
		code := 422
		if errors.Is(err, oscfg.ErrDynamic) {
			code = 409
		}
		s.problem(w, code, "os.invalid", err.Error())
		return
	}
	// the new addresses must not be the node's service addresses
	if site, err := s.readSite(); err == nil {
		for _, a := range ch.Added {
			for _, k := range []string{"EPDG_IP", "AAA_IP", "TRANSIT_IP", "NODE_LOOPBACK", "LINK_IP"} {
				if site[k] == a.String() {
					s.problem(w, 422, "os.invalid", fmt.Sprintf("%s is the node's %s", a, k))
					return
				}
			}
		}
	}
	// listen-follow: where the API listens now and after
	oldL := s.envListen()
	host, port, wildcard, err := listenHostPort(oldL)
	if err != nil {
		s.problem(w, 500, "internal", "the API's listen address is not usable: "+oldL)
		return
	}
	newL := oldL
	if !wildcard {
		ha, _ := netip.ParseAddr(host)
		if len(cur.Management.IPs()) > 0 && !containsAddr(cur.Management.IPs(), ha) {
			s.problem(w, 409, "management.listen", fmt.Sprintf("the API listens on %s, which is not an address of the management NIC", host))
			return
		}
		if len(nw.IPs()) > 0 && !containsAddr(nw.IPs(), ha) {
			newL = netip.AddrPortFrom(nw.IPs()[0], mustPort(port)).String()
		}
	}
	changed := len(ch.Added) > 0 || len(ch.Removed) > 0 || cur.Management.Gateway != nw.Gateway || cur.Management.MTU != nw.MTU ||
		cur.Management.GatewayOnLink != nw.GatewayOnLink || cur.Management.DHCP != nw.DHCP || !sameResolvers(cur.Resolvers, res) || cur.Source == "netplan"
	if !changed {
		s.json(w, 200, map[string]any{"changed": false, "management": nw})
		return
	}
	a := mgmtArgs{Old: cur.Management, New: nw, Resolvers: res, ListenOld: oldL, ListenNew: newL, Window: int(s.os.confirmWindow().Seconds()), Adopt: cur.Source == "netplan"}
	extra := map[string]any{"listen": []string{oldL, newL}, "adopted": a.Adopt, "confirm_on": newL,
		"confirm": "POST /api/v1/system/network/management/confirm (from the new address)", "revert": "POST /api/v1/system/network/management/revert"}
	s.apply(w, r, KindMgmt, "system.network.management", a, waitShort, extra)
	s.kickListeners()
}

func mustPort(p string) uint16 { n, _ := strconv.Atoi(p); return uint16(n) }

func containsAddr(l []netip.Addr, a netip.Addr) bool {
	for _, x := range l {
		if x == a {
			return true
		}
	}
	return false
}

func sameResolvers(a, b *oscfg.Resolvers) bool {
	if a == nil || b == nil {
		return a == b
	}
	return strings.Join(a.Servers, " ") == strings.Join(b.Servers, " ") && strings.Join(a.Search, " ") == strings.Join(b.Search, " ") &&
		strings.Join(a.Fallback, " ") == strings.Join(b.Fallback, " ")
}

// mgmtConfirm accepts the change only when the request arrives on the NEW address: it proves the new path works.
func (s *Server) mgmtConfirm(w http.ResponseWriter, r *http.Request, _ *Owner) {
	j := s.os.pending(KindMgmt)
	if j == nil {
		s.problem(w, 404, "management.nothing_pending", "no management change waits for a confirm")
		return
	}
	win, _, err := s.mgmtWindow(j)
	if err != nil {
		s.fail(w, err)
		return
	}
	local, ok := localAddr(r)
	if !ok {
		s.problem(w, 409, "management.wrong_address", "the address this request arrived on is not known")
		return
	}
	now := s.cfg.Now()
	if err := win.Confirm(local, now); err != nil {
		code := "management.wrong_address"
		if errors.Is(err, oscfg.ErrExpired) {
			code = "management.expired"
		}
		s.problem(w, 409, code, err.Error())
		return
	}
	if err := s.os.ex.Confirm(context.Background(), j.Request.ID); err != nil {
		s.problem(w, 409, "management.confirm", err.Error())
		return
	}
	s.audit.Write(AuditEntry{Action: "system.network.management.confirm", Target: j.Request.ID, Result: "ok", Remote: clientIP(r)})
	s.kickListeners()
	s.json(w, 200, map[string]any{"confirmed": true, "job_id": j.Request.ID, "listen": s.envListen()})
}

func (s *Server) mgmtRevert(w http.ResponseWriter, r *http.Request, o *Owner) {
	s.reverter(KindMgmt, "management")(w, r, o)
}

// ---- firewall

// firewallBase are the ports the kit itself needs: management (scoped mode limits these), the pair, the tunnels.
func (s *Server) firewallBase() []oscfg.BaseRule {
	site, _ := s.readSite()
	_, mport, _, err := listenHostPort(s.envListen())
	if err != nil {
		mport = "8443"
	}
	tcp := func(name string, mgmt bool, ports ...string) oscfg.BaseRule {
		return oscfg.BaseRule{Rule: oscfg.Rule{Name: name, Proto: "tcp", Ports: ports}, Management: mgmt}
	}
	udp := func(name string, ports ...string) oscfg.BaseRule {
		return oscfg.BaseRule{Rule: oscfg.Rule{Name: name, Proto: "udp", Ports: ports}}
	}
	sshPorts := []string{"22"}
	var ac oscfg.Access
	if s.os.env.loadState("access", &ac) && ac.SSH.Port != 0 && ac.SSH.Port != 22 {
		sshPorts = append(sshPorts, strconv.Itoa(ac.SSH.Port))
	}
	diam := "3868"
	if st := Stacks["aaa"]; st != nil {
		if o := s.readOverrides(st); o["diameter.listen_port"] != "" {
			diam = o["diameter.listen_port"]
		}
	}
	base := []oscfg.BaseRule{
		tcp("management api", true, mport),
		tcp("ssh", true, sshPorts...),
		udp("dhcp client", "68"),
		udp("ike", "500", "4500"),
		{Rule: oscfg.Rule{Name: "esp", Proto: "esp"}},
		udp("gtp-c s2b", "2123"),
		udp("gtp-u", "2152"),
		tcp("diameter", false, diam),
		{Rule: oscfg.Rule{Name: "ospf", Proto: "ospf"}},
		udp("bfd", "3784", "4784"),
	}
	if site["NODE_ID"] != "" {
		wg := site["WG_PORT"]
		if wg == "" {
			wg = "51820"
		}
		base = append(base,
			oscfg.BaseRule{Rule: oscfg.Rule{Name: "pair link"}, Iface: "ha0"},
			udp("pair wireguard", wg),
			udp("ha heartbeat", "7843"),
			tcp("ha file sync", false, "7845"),
			tcp("ha role", false, "7846"),
			tcp("ha image sync", false, "7847"))
		if site["EPDG_MODE"] == "dual-active" {
			// the bucket manager's peer channel: UDP 7847 between the two pair-link addresses only (the link rule above
			// already accepts the pair link itself; this one names the two addresses)
			base = append(base, oscfg.BaseRule{Rule: oscfg.Rule{Name: "ha bucket channel", Proto: "udp", Ports: []string{"7847"},
				From: []string{site["LINK_IP"] + "/32", site["PEER_LINK_IP"] + "/32"}}})
		}
	}
	return base
}

func (s *Server) firewallState() oscfg.Firewall {
	var f oscfg.Firewall
	if !s.os.env.loadState("firewall", &f) {
		f.Mode = oscfg.FirewallOff
	}
	return f
}

func (s *Server) firewallGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	_, errFile := s.host.ReadFile(oscfg.PathFirewall)
	f := s.firewallState()
	if f.ManagementFrom == nil {
		f.ManagementFrom = []string{}
	}
	if f.Open == nil {
		f.Open = []oscfg.Rule{}
	}
	s.json(w, 200, map[string]any{"mode": f.Mode, "management_from": f.ManagementFrom, "open": f.Open, "base": s.firewallBase(), "managed": errFile == nil,
		"table": oscfg.FirewallTable, "pending_confirm": s.pendingView(KindFirewall), "confirm_window_seconds": int(s.os.confirmWindow().Seconds())})
}

func (s *Server) firewallPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in oscfg.Firewall
	if !s.decode(w, r, &in) {
		return
	}
	if s.os.pending(KindFirewall) != nil {
		s.problem(w, 409, "firewall.pending", "a firewall change waits for its confirm: confirm or revert it first")
		return
	}
	a := firewallArgs{Firewall: in, Base: s.firewallBase()}
	if err := a.Validate(); err != nil {
		s.problem(w, 422, "os.invalid", err.Error())
		return
	}
	// lock-out guard: a scoped firewall must still let the caller in
	if in.Mode == oscfg.FirewallScoped && !isLocal(r) {
		if ca, err := netip.ParseAddr(clientIP(r)); err == nil && !covers(in.ManagementFrom, ca.Unmap()) {
			s.problem(w, 422, "os.invalid", fmt.Sprintf("management_from must include the address you call from (%s), or the API would lock you out", ca.Unmap()))
			return
		}
	}
	s.apply(w, r, KindFirewall, "system.firewall", a, waitShort, map[string]any{"confirm": "POST /api/v1/system/firewall/confirm", "revert": "POST /api/v1/system/firewall/revert"})
}

// ---- SSH access

func (s *Server) accessGet(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var a oscfg.Access
	managed := s.os.env.loadState("access", &a)
	if !managed {
		a = oscfg.Access{SSH: oscfg.SSH{RootLogin: "prohibit-password"}}
		if out, err := s.hrun(r.Context(), "sshd", "-T"); err == nil {
			for _, l := range strings.Split(out, "\n") {
				f := strings.Fields(l)
				if len(f) == 2 {
					switch f[0] {
					case "passwordauthentication":
						a.SSH.PasswordAuth = f[1] == "yes"
					case "permitrootlogin":
						a.SSH.RootLogin = f[1]
					}
				}
			}
		}
	}
	if a.Users == nil {
		a.Users = []oscfg.User{}
	}
	s.json(w, 200, map[string]any{"ssh": a.SSH, "users": a.Users, "managed": managed, "pending_confirm": s.pendingView(KindAccess),
		"confirm_window_seconds": int(s.os.confirmWindow().Seconds())})
}

func (s *Server) accessPut(w http.ResponseWriter, r *http.Request, _ *Owner) {
	var in oscfg.Access
	if !s.decode(w, r, &in) {
		return
	}
	if in.Users == nil {
		in.Users = []oscfg.User{}
	}
	if s.os.pending(KindAccess) != nil {
		s.problem(w, 409, "access.pending", "an access change waits for its confirm: confirm or revert it first")
		return
	}
	if err := in.Validate(); err != nil {
		s.problem(w, 422, "os.invalid", err.Error())
		return
	}
	// a port change must not be cut off by the firewall
	if p := in.SSH.Port; p != 0 && p != 22 {
		if fw := s.firewallState(); fw.Mode != oscfg.FirewallOff && !openCovers(fw, p) {
			s.problem(w, 422, "os.invalid", fmt.Sprintf("the firewall is on and has no rule for tcp %d: add one to the firewall's open list first", p))
			return
		}
	}
	s.apply(w, r, KindAccess, "system.access", accessArgs{Access: in}, waitShort, map[string]any{"confirm": "POST /api/v1/system/access/confirm", "revert": "POST /api/v1/system/access/revert"})
}

func openCovers(fw oscfg.Firewall, port int) bool {
	for _, r := range fw.Open {
		if r.Proto != "tcp" {
			continue
		}
		for _, p := range r.Ports {
			lo, hi, _ := strings.Cut(p, "-")
			a, _ := strconv.Atoi(lo)
			b := a
			if hi != "" {
				b, _ = strconv.Atoi(hi)
			}
			if port >= a && port <= b {
				return true
			}
		}
	}
	return false
}
