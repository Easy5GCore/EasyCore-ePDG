package config

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// Node identity (EasyCore, HA pair). The ePDG's configuration file is synced from the active node of a pair to the
// standby, so it cannot hold one node's own values; epdg.nodes lists both nodes with their own addresses instead,
// and each ePDG finds its entry as the one whose address is on its host (the node loopback never floats).

// NodeEntry is one entry of epdg.nodes.
type NodeEntry struct {
	ID   string
	Addr net.IP
}

var reNodeID = regexp.MustCompile(`^[a-z0-9]{1,8}$`)

// ParseNodes reads epdg.nodes: space separated id=address entries.
func ParseNodes(s string) ([]NodeEntry, error) {
	var out []NodeEntry
	seenID, seenAddr := map[string]bool{}, map[string]bool{}
	for _, f := range strings.Fields(s) {
		id, addr, ok := strings.Cut(f, "=")
		if !ok || !reNodeID.MatchString(id) {
			return nil, fmt.Errorf("epdg.nodes: %q is not id=address (id: 1 to 8 of a-z, 0-9)", f)
		}
		ip := net.ParseIP(addr)
		if ip == nil {
			return nil, fmt.Errorf("epdg.nodes: %q: %q is not an IP address", f, addr)
		}
		if seenID[id] || seenAddr[ip.String()] {
			return nil, fmt.Errorf("epdg.nodes: %q repeats a node or an address", f)
		}
		seenID[id], seenAddr[ip.String()] = true, true
		out = append(out, NodeEntry{ID: id, Addr: ip})
	}
	return out, nil
}

// Identity is what the ePDG resolved about itself at start: the node it runs on and the S2b and SWm identity
// that follows from it. The admin API shows it (GET /api/v1/status, identity).
type Identity struct {
	Node        string   `json:"node,omitempty" doc:"this node's id in epdg.nodes; empty when none was found"`
	NodeAddress string   `json:"node_address,omitempty" doc:"this node's own address from epdg.nodes"`
	Note        string   `json:"note,omitempty" doc:"why a per-node setting was not applied"`
	OriginHost  string   `json:"swm_origin_host" doc:"the SWm Origin-Host in use"`
	LocalGTPC   string   `json:"s2b_local_gtpc" doc:"the S2b GTP-C address in use"`
	LocalGTPU   string   `json:"s2b_local_gtpu" doc:"the S2b GTP-U address in use"`
	HoldGTPC    string   `json:"gtpc_hold_address,omitempty" doc:"the address UDP 2123 is held (and discarded) on"`
	HoldGTPU    string   `json:"gtpu_hold_address,omitempty" doc:"the address UDP 2152 is held (and discarded) on"`
	IKEListen   []string `json:"ike_listen_addresses,omitempty" doc:"the SWu addresses IKE listens on"`
}

// PerNodeOriginHost puts the node id after the first label: epdg.epc.example becomes epdg-a.epc.example.
func PerNodeOriginHost(host, node string) string {
	first, rest, ok := strings.Cut(host, ".")
	if !ok {
		return host + "-" + node
	}
	return first + "-" + node + "." + rest
}

// ResolveNode applies the node identity to the configuration once at start, before anything uses it: with
// epdg.nodes naming this host (one of local), swm.origin_host_per_node and gtp.s2b_from_node take effect. Without
// a match the configured values stay (and Note says why), so a node that is not (yet) part of a pair keeps working.
func (c *Config) ResolveNode(local []net.IP) Identity {
	var id Identity
	perNode := c.SWM.OriginHostPerNode || c.GTP.S2BFromNode
	nodes, err := ParseNodes(c.EPDG.Nodes)
	switch {
	case err != nil: // Validate refuses it; kept for callers that skip Validate
		id.Note = err.Error()
	case len(nodes) == 0:
		if perNode {
			id.Note = "epdg.nodes is empty: swm.origin_host_per_node and gtp.s2b_from_node are not applied"
		}
	default:
		var mine []NodeEntry
		for _, n := range nodes {
			for _, ip := range local {
				if ip.Equal(n.Addr) {
					mine = append(mine, n)
					break
				}
			}
		}
		switch len(mine) {
		case 1:
			id.Node, id.NodeAddress = mine[0].ID, mine[0].Addr.String()
			if c.SWM.OriginHostPerNode {
				c.SWM.OriginHost = PerNodeOriginHost(c.SWM.OriginHost, id.Node)
			}
			if c.GTP.S2BFromNode {
				c.GTP.LocalGTPC, c.GTP.LocalGTPU = id.NodeAddress, id.NodeAddress
			}
		case 0:
			id.Note = "no address of epdg.nodes is on this host: the configured SWm and S2b identity stays"
		default:
			id.Note = "several addresses of epdg.nodes are on this host: the configured SWm and S2b identity stays"
		}
	}
	id.OriginHost, id.LocalGTPC, id.LocalGTPU = c.SWM.OriginHost, c.GTP.LocalGTPC, c.GTP.LocalGTPU
	if h := net.ParseIP(c.GTP.HoldAddress); h != nil {
		if !h.Equal(net.ParseIP(c.GTP.LocalGTPC)) {
			id.HoldGTPC = h.String()
		}
		if !h.Equal(net.ParseIP(c.GTP.LocalGTPU)) {
			id.HoldGTPU = h.String()
		}
	}
	return id
}

// LocalAddrs returns the addresses on this host's interfaces (for ResolveNode).
func LocalAddrs() ([]net.IP, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP)
		}
	}
	return out, nil
}
