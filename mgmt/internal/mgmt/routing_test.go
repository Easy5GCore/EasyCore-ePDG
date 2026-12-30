package mgmt

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestRouting(t *testing.T) {
	e := newEnv(t)
	tok := e.claim(t)
	// bfdd not running and BFD off: OSPF only, no error for BFD
	e.run.answer["vtysh -c show ip ospf neighbor json"] = `{"neighbors":{"192.0.2.1":[{"nbrPriority":1,"nbrState":"Full/DR","role":"DR","upTimeInMsec":5000,"routerDeadIntervalTimerDueMsec":38000,"ifaceAddress":"198.51.100.1","ifaceName":"ens19:198.51.100.23"}],"192.0.2.9":[{"nbrState":"2-Way/DROther","ifaceAddress":"198.51.100.19","ifaceName":"ens19:198.51.100.23"}]}}`
	e.run.answer["vtysh -c show bfd peers json"] = "bfdd is not running"
	e.run.fail["vtysh -c show bfd peers json"] = true
	var v routingView
	c, b := e.do(t, "GET", "/api/v1/routing", tok, nil)
	if c != 200 || json.Unmarshal(b, &v) != nil {
		t.Fatalf("%d %s", c, b)
	}
	if !v.OSPF.Running || len(v.OSPF.Neighbors) != 2 || v.OSPF.Neighbors[0].Address != "198.51.100.1" || v.OSPF.Neighbors[0].Interface != "ens19" ||
		v.OSPF.Neighbors[0].State != "Full/DR" || v.OSPF.Neighbors[0].DeadDueMs != 38000 {
		t.Fatalf("ospf: %+v", v.OSPF)
	}
	if v.BFD.Running || v.BFD.Enabled || len(v.Errors) != 0 {
		t.Fatalf("bfd off: %+v %v", v.BFD, v.Errors)
	}

	// BFD on: the transit sessions with their detection time and down count; multihop ones are left out
	if err := os.WriteFile(e.s.cfg.Site, []byte(strings.TrimSpace(string(mustRead(e.s.cfg.Site)))+"\nOSPF_BFD=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	delete(e.run.fail, "vtysh -c show bfd peers json")
	e.run.answer["vtysh -c show bfd peers json"] = `[{"multihop":false,"peer":"198.51.100.1","local":"198.51.100.23","interface":"ens19","status":"up","uptime":120,"diagnostic":"ok","remote-diagnostic":"ok","receive-interval":1000,"transmit-interval":1000,"detect-multiplier":3,"remote-receive-interval":500,"remote-transmit-interval":1000,"remote-detect-multiplier":3},
	 {"multihop":false,"peer":"198.51.100.19","interface":"ens19","status":"down","downtime":30,"diagnostic":"control detection time expired","receive-interval":1000,"transmit-interval":1000,"detect-multiplier":3},
	 {"multihop":false,"peer":"198.51.100.31","interface":"ens19","status":"down","downtime":900,"diagnostic":"ok","remote-diagnostic":"ok","remote-id":0,"receive-interval":1000,"transmit-interval":1000,"detect-multiplier":3,"remote-receive-interval":1000,"remote-transmit-interval":1000,"remote-detect-multiplier":3},
	 {"multihop":true,"peer":"192.0.2.47","status":"up"}]`
	e.run.answer["vtysh -c show bfd peers counters json"] = `[{"peer":"198.51.100.1","local":"198.51.100.23","interface":"ens19","session-up":2,"session-down":1},{"peer":"198.51.100.31","interface":"ens19","session-up":0,"session-down":0}]`
	v = routingView{}
	_, b = e.do(t, "GET", "/api/v1/routing", tok, nil)
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if !v.BFD.Enabled || !v.BFD.Running || len(v.BFD.Peers) != 3 {
		t.Fatalf("bfd: %s", b)
	}
	up := v.BFD.Peers[0]
	if up.Peer != "198.51.100.1" || up.DetectMs != 3000 || up.SessionDown != 1 || up.SessionUp != 2 {
		t.Fatalf("up peer: %+v", up)
	}
	if up.State != "up" {
		t.Fatalf("up peer state %q", up.State)
	}
	if v.BFD.Peers[1].DetectMs != 0 || v.BFD.Peers[1].Diagnostic != "control detection time expired" || v.BFD.Peers[1].State != "down" {
		t.Fatalf("down peer (a BFD session that timed out): %+v", v.BFD.Peers[1])
	}
	// a neighbour that never answered BFD: no BFD there, not a failure
	if v.BFD.Peers[2].State != "no_bfd" || v.BFD.Peers[2].Status != "down" {
		t.Fatalf("neighbour without BFD: %+v", v.BFD.Peers[2])
	}

	// BFD on but bfdd not answering: an error
	e.run.answer["vtysh -c show bfd peers json"] = "bfdd is not running"
	e.run.fail["vtysh -c show bfd peers json"] = true
	v = routingView{}
	_, b = e.do(t, "GET", "/api/v1/routing", tok, nil)
	_ = json.Unmarshal(b, &v)
	if v.BFD.Running || len(v.Errors) != 1 || !strings.Contains(v.Errors[0], "bfdd is not running") {
		t.Fatalf("bfdd down: %s", b)
	}
}
