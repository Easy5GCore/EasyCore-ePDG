package mgmt

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

// GET /api/v1/routing: the transit link as FRR sees it, read only. The OSPF
// neighbours, and with OSPF_BFD=yes the BFD sessions with their timers and
// how often each went down (a host that stalls longer than the detection time
// shows up there first).

type ospfNeighbor struct {
	RouterID  string `json:"router_id"`
	Address   string `json:"address"`
	Interface string `json:"interface"`
	State     string `json:"state"`
	Role      string `json:"role,omitempty"`
	UpMs      int64  `json:"up_ms"`
	DeadDueMs int64  `json:"dead_due_ms"`
}

type bfdPeer struct {
	Peer      string `json:"peer"`
	Local     string `json:"local,omitempty"`
	Interface string `json:"interface,omitempty"`
	// Status is FRR's session status (up, down, init, ...). State is what
	// to show: "no_bfd" for a session that has never come up since bfdd
	// started (the neighbour runs no BFD: OSPF works as before without
	// it), else Status.
	Status           string `json:"status"`
	State            string `json:"state"`
	UptimeS          int64  `json:"uptime_s"`
	DowntimeS        int64  `json:"downtime_s"`
	Diagnostic       string `json:"diagnostic,omitempty"`
	RemoteDiagnostic string `json:"remote_diagnostic,omitempty"`
	RxMs             int64  `json:"rx_ms"`
	TxMs             int64  `json:"tx_ms"`
	Multiplier       int64  `json:"multiplier"`
	RemoteRxMs       int64  `json:"remote_rx_ms"`
	RemoteTxMs       int64  `json:"remote_tx_ms"`
	RemoteMultiplier int64  `json:"remote_multiplier"`
	// RemoteID is the peer's discriminator: 0 while nothing has been heard
	// from it (RFC 5880 6.8.1).
	RemoteID int64 `json:"remote_id"`
	// DetectMs is how long this node waits before it calls the peer down; 0 while the session is not up.
	DetectMs    int64 `json:"detect_ms"`
	SessionUp   int64 `json:"session_up"`
	SessionDown int64 `json:"session_down"`
}

type routingView struct {
	OSPF struct {
		Running   bool           `json:"running"`
		Neighbors []ospfNeighbor `json:"neighbors"`
	} `json:"ospf"`
	BFD struct {
		// Enabled is the site setting OSPF_BFD; Running is whether bfdd answers.
		Enabled bool      `json:"enabled"`
		Running bool      `json:"running"`
		Peers   []bfdPeer `json:"peers"`
	} `json:"bfd"`
	Errors []string `json:"errors,omitempty"`
}

func (s *Server) routing(w http.ResponseWriter, r *http.Request, _ *Owner) {
	s.json(w, 200, s.routingState(r.Context()))
}

// vtyJSON runs one vtysh show command that answers JSON. A daemon that is not
// running answers text ("... is not running"): an error, not a panic.
func (s *Server) vtyJSON(ctx context.Context, cmd string, v any) error {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := s.run.Run(cctx, Cmd{Name: "vtysh", Args: []string{"-c", cmd}})
	out := strings.TrimSpace(res.Output)
	if err != nil {
		if out == "" {
			out = err.Error()
		}
		return &vtyError{cmd: cmd, msg: firstLine(out)}
	}
	if err := json.Unmarshal([]byte(out), v); err != nil {
		return &vtyError{cmd: cmd, msg: firstLine(out)}
	}
	return nil
}

type vtyError struct{ cmd, msg string }

func (e *vtyError) Error() string { return e.cmd + ": " + e.msg }

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if s == "" {
		return "no answer"
	}
	return s
}

func (s *Server) routingState(ctx context.Context) routingView {
	var v routingView
	v.OSPF.Neighbors, v.BFD.Peers = []ospfNeighbor{}, []bfdPeer{}
	if site, err := s.readSite(); err == nil {
		v.BFD.Enabled = site["OSPF_BFD"] == "yes"
	}

	var nb struct {
		Neighbors map[string][]map[string]any `json:"neighbors"`
	}
	if err := s.vtyJSON(ctx, "show ip ospf neighbor json", &nb); err != nil {
		v.Errors = append(v.Errors, err.Error())
	} else {
		v.OSPF.Running = true
		for rid, list := range nb.Neighbors {
			for _, n := range list {
				ifn, _, _ := strings.Cut(str(n, "ifaceName"), ":")
				v.OSPF.Neighbors = append(v.OSPF.Neighbors, ospfNeighbor{
					RouterID: rid, Address: first(str(n, "ifaceAddress"), str(n, "address")), Interface: ifn,
					State: str(n, "nbrState"), Role: str(n, "role"),
					UpMs: num(n, "upTimeInMsec"), DeadDueMs: firstNum(num(n, "routerDeadIntervalTimerDueMsec"), num(n, "deadTimeMsecs")),
				})
			}
		}
		sort.Slice(v.OSPF.Neighbors, func(i, j int) bool { return v.OSPF.Neighbors[i].Address < v.OSPF.Neighbors[j].Address })
	}

	var peers, counters []map[string]any
	if err := s.vtyJSON(ctx, "show bfd peers json", &peers); err != nil {
		if v.BFD.Enabled {
			v.Errors = append(v.Errors, err.Error())
		}
		return v
	}
	v.BFD.Running = true
	_ = s.vtyJSON(ctx, "show bfd peers counters json", &counters)
	key := func(m map[string]any) string {
		return str(m, "peer") + "|" + str(m, "interface") + "|" + str(m, "local")
	}
	cnt := map[string]map[string]any{}
	for _, c := range counters {
		cnt[key(c)] = c
	}
	for _, p := range peers {
		if b, ok := p["multihop"].(bool); ok && b {
			continue // the transit link only (a multihop session belongs to BGP)
		}
		bp := bfdPeer{
			Peer: str(p, "peer"), Local: str(p, "local"), Interface: str(p, "interface"), Status: str(p, "status"),
			UptimeS: num(p, "uptime"), DowntimeS: num(p, "downtime"),
			Diagnostic: str(p, "diagnostic"), RemoteDiagnostic: str(p, "remote-diagnostic"),
			RxMs: num(p, "receive-interval"), TxMs: num(p, "transmit-interval"), Multiplier: num(p, "detect-multiplier"),
			RemoteRxMs: num(p, "remote-receive-interval"), RemoteTxMs: num(p, "remote-transmit-interval"), RemoteMultiplier: num(p, "remote-detect-multiplier"),
			RemoteID: num(p, "remote-id"),
		}
		if bp.Status == "up" {
			// RFC 5880 6.8.4: the remote multiplier times the slower of this node's receive and the peer's transmit interval
			bp.DetectMs = bp.RemoteMultiplier * max(bp.RxMs, bp.RemoteTxMs)
		}
		if c := cnt[key(p)]; c != nil {
			bp.SessionUp, bp.SessionDown = num(c, "session-up"), num(c, "session-down")
		}
		bp.State = bfdState(bp)
		v.BFD.Peers = append(v.BFD.Peers, bp)
	}
	sort.Slice(v.BFD.Peers, func(i, j int) bool { return v.BFD.Peers[i].Peer < v.BFD.Peers[j].Peer })
	return v
}

// bfdState is the state to show for a peer. A session that is not up, has
// never been up since bfdd started, never timed out and has never heard
// from the peer belongs to a neighbour without BFD (bfdd seeds the remote
// timers with its defaults, so they tell nothing).
func bfdState(p bfdPeer) string {
	if p.Status != "up" && p.SessionUp == 0 && p.RemoteID == 0 && (p.Diagnostic == "" || p.Diagnostic == "ok") {
		return "no_bfd"
	}
	return p.Status
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func num(m map[string]any, k string) int64 {
	switch x := m[k].(type) {
	case float64:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	}
	return 0
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func firstNum(a, b int64) int64 {
	if a != 0 {
		return a
	}
	return b
}
