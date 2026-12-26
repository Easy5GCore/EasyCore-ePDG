package mgmt

// The management NIC. On a fresh node it is configured by cloud-init's netplan file (/etc/netplan/50-cloud-init.yaml);
// the first change adopts it into systemd-networkd: the static settings are read from the netplan file, written as
// oscfg's 10-easycore-mgmt.network, and the netplan file is moved aside (<file>.pre-easycore).

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strings"

	"github.com/Easy5GCore/EasyCore-HA/oscfg"
	"gopkg.in/yaml.v3"
)

// PathNetplan is the file cloud-init writes.
const PathNetplan = "/etc/netplan/50-cloud-init.yaml"

// netplanSuffix is appended to the netplan file when it is moved aside.
const netplanSuffix = ".pre-easycore"

// PathCloudNetOff keeps cloud-init from writing the netplan file again at the next boot.
const PathCloudNetOff = "/etc/cloud/cloud.cfg.d/99-easycore-network.cfg"

type netplanEth struct {
	DHCP4     bool   `yaml:"dhcp4"`
	DHCP6     bool   `yaml:"dhcp6"`
	Addresses []any  `yaml:"addresses"`
	Gateway4  string `yaml:"gateway4"`
	MTU       int    `yaml:"mtu"`
	SetName   string `yaml:"set-name"`
	Routes    []struct {
		To     string `yaml:"to"`
		Via    string `yaml:"via"`
		OnLink bool   `yaml:"on-link"`
	} `yaml:"routes"`
	Match struct {
		MACAddress string `yaml:"macaddress"`
		Name       string `yaml:"name"`
	} `yaml:"match"`
	Nameservers struct {
		Addresses []string `yaml:"addresses"`
		Search    []string `yaml:"search"`
	} `yaml:"nameservers"`
}

type netplanDoc struct {
	Network struct {
		Version   int                   `yaml:"version"`
		Renderer  string                `yaml:"renderer"`
		Ethernets map[string]netplanEth `yaml:"ethernets"`
		Other     map[string]any        `yaml:",inline"`
	} `yaml:"network"`
}

// parseNetplan reads the management NIC out of a netplan file. The file must configure that one NIC and nothing
// else: adoption moves the whole file away, so anything else in it would lose its configuration.
func parseNetplan(data []byte) (oscfg.Management, *oscfg.Resolvers, error) {
	var d netplanDoc
	if err := yaml.Unmarshal(data, &d); err != nil {
		return oscfg.Management{}, nil, fmt.Errorf("the netplan file does not parse: %w", err)
	}
	for k := range d.Network.Other {
		return oscfg.Management{}, nil, fmt.Errorf("the netplan file also configures %q: adopt the management NIC by hand first (only one ethernet NIC is supported)", k)
	}
	if len(d.Network.Ethernets) != 1 {
		return oscfg.Management{}, nil, fmt.Errorf("the netplan file configures %d NICs: only a file with exactly one ethernet NIC can be adopted", len(d.Network.Ethernets))
	}
	for name, e := range d.Network.Ethernets {
		m := oscfg.Management{MTU: e.MTU}
		if mac := strings.ToLower(e.Match.MACAddress); mac != "" {
			m.MAC = mac
		} else {
			m.Interface = name
		}
		if e.DHCP4 {
			m.DHCP = true
		} else {
			for _, a := range e.Addresses {
				s, ok := a.(string)
				if !ok {
					return m, nil, errors.New("the netplan file has an address with options: adopt the management NIC by hand first")
				}
				m.Addresses = append(m.Addresses, s)
			}
			m.Gateway = e.Gateway4
			for _, r := range e.Routes {
				if r.To == "default" || r.To == "0.0.0.0/0" || r.To == "::/0" {
					m.Gateway, m.GatewayOnLink = r.Via, r.OnLink
				}
			}
			if m.Gateway != "" && !m.GatewayOnLink {
				// a gateway outside every subnet is routed on-link; Validate tells
				if err := m.Validate(); err != nil && strings.Contains(err.Error(), "outside") {
					m.GatewayOnLink = true
				}
			}
		}
		var r *oscfg.Resolvers
		if len(e.Nameservers.Addresses) > 0 {
			r = &oscfg.Resolvers{Servers: e.Nameservers.Addresses, Search: e.Nameservers.Search}
		}
		return m, r, nil
	}
	return oscfg.Management{}, nil, errors.New("the netplan file has no ethernet NIC")
}

// mgmtState is the management NIC as the node has it now.
type mgmtState struct {
	Management oscfg.Management
	Resolvers  *oscfg.Resolvers
	// Source is "networkd" (adopted) or "netplan" (the cloud-init file, not adopted yet).
	Source string
}

func currentManagement(h osHost) (mgmtState, error) {
	if b, err := h.ReadFile(oscfg.PathManagement); err == nil {
		st := mgmtState{Management: oscfg.ParseManagement(string(b)), Source: "networkd"}
		if rb, err := h.ReadFile(oscfg.PathResolved); err == nil {
			r := oscfg.ParseResolvers(string(rb))
			if len(r.Servers) > 0 {
				st.Resolvers = &r
			}
		}
		return st, nil
	}
	b, err := h.ReadFile(PathNetplan)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return mgmtState{}, errNoMgmt
		}
		return mgmtState{}, err
	}
	m, r, err := parseNetplan(b)
	if err != nil {
		return mgmtState{}, err
	}
	return mgmtState{Management: m, Resolvers: r, Source: "netplan"}, nil
}

var errNoMgmt = errors.New("no management NIC configuration was found (neither " + oscfg.PathManagement + " nor " + PathNetplan + ")")

// ifaceName resolves the NIC's name for networkctl: the name itself, or the one that carries the MAC address.
func ifaceName(h osHost, m oscfg.Management, run func(argv ...string) (string, error)) string {
	if m.Interface != "" {
		return m.Interface
	}
	out, err := run("ip", "-o", "link", "show")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(strings.ToLower(l), "link/ether "+m.MAC) {
			f := strings.Fields(l)
			if len(f) > 1 {
				return strings.TrimSuffix(strings.SplitN(f[1], "@", 2)[0], ":")
			}
		}
	}
	return ""
}

// listenHostPort splits an address:port; an unspecified or empty host gives wildcard true.
func listenHostPort(l string) (host string, port string, wildcard bool, err error) {
	ap, err := netip.ParseAddrPort(l)
	if err != nil {
		return "", "", false, err
	}
	return ap.Addr().String(), fmt.Sprint(ap.Port()), ap.Addr().IsUnspecified(), nil
}
