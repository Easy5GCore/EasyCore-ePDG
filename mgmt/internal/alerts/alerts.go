// Package alerts works out the ePDG node's active alerts from what the node
// can read about itself (containers, HA status, disk, certificates, recent
// log lines). Nothing here touches the host: the caller gathers an Input and
// Derive turns it into the list GET /api/v1/alerts/active returns, in the
// shape EasyIMS, EasyOpen5GS and EasyDNS use.
package alerts

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Severities.
const (
	SevInfo     = "info"
	SevWarning  = "warning"
	SevCritical = "critical"
)

// Thresholds.
const (
	DiskWarnPct     = 85
	DiskCritPct     = 95
	CertWarnDays    = 30
	CertCritDays    = 7
	LogErrWarn      = 5
	LogErrCrit      = 50
	LogWindowMinute = 5
)

// Active is one alert: the same JSON as the other products' GET /alerts/active.
type Active struct {
	Rule      string    `json:"rule"`
	Key       string    `json:"key"`
	Title     string    `json:"title"`
	Detail    string    `json:"detail"`
	Severity  string    `json:"severity" enum:"info,warning,critical"`
	Since     time.Time `json:"since" doc:"When the condition was first seen"`
	Firing    bool      `json:"firing" doc:"Always true here: derived alerts have no hold-down"`
	LastSent  time.Time `json:"last_sent"`
	RuleTitle string    `json:"rule_title"`
}

// Titles are the rules' titles.
var Titles = map[string]string{
	"container_down": "ePDG container not running",
	"ike_errors":     "IKE errors",
	"swm_errors":     "SWm (Diameter) errors",
	"ha_state":       "HA pair not healthy",
	"disk_low":       "Disk space low",
	"cert_expiry":    "Certificate expiring",
}

// Container is one compose container.
type Container struct{ Name, State string }

// Disk is one file system.
type Disk struct {
	Mount   string
	UsedPct float64
}

// Cert is one certificate.
type Cert struct {
	File     string
	DaysLeft int
}

// HA is what the node knows of its pair; Paired false means standalone.
type HA struct {
	Paired       bool
	Role         string
	Isolated     bool
	HealthOK     bool
	HealthDetail string
	Failing      []string
	PeerLost     bool
	PeerBadMAC   bool
	PeerNode     string
	Maintenance  bool
}

// Input is everything Derive reads.
type Input struct {
	Containers []Container
	// ContainersKnown: docker answered (an unreadable list raises nothing).
	ContainersKnown bool
	Disks           []Disk
	Certs           []Cert
	HA              HA
	// IKEErrors and SWmErrors are the error lines the ePDG and AAA logged in the last LogWindowMinute minutes; -1: not readable.
	IKEErrors int
	SWmErrors int
}

// Services are the compose services the active node runs.
var Services = []string{"aaa", "epdg"}

// ServiceOf maps a compose container name (epdg-aaa-1, epdg-epdg-1, aaa) to its service.
func ServiceOf(name string) string {
	n := strings.TrimPrefix(name, "/")
	n = regexp.MustCompile(`[-_][0-9]+$`).ReplaceAllString(n, "")
	if rest := strings.TrimPrefix(n, "epdg-"); rest != n && rest != "" {
		n = rest
	}
	return n
}

type cond struct {
	rule, key, title, detail, sev string
}

// Derive lists the alerts of an Input, most serious first. since gives each its first-seen time.
func Derive(in Input, since func(key string) time.Time) []Active {
	var cs []cond
	add := func(rule, key, title, detail, sev string) {
		cs = append(cs, cond{rule, key, title, detail, sev})
	}
	// A standby runs nothing by design.
	standby := in.HA.Paired && in.HA.Role == "standby"
	if in.ContainersKnown && !standby && !in.HA.Maintenance {
		state := map[string]string{}
		for _, c := range in.Containers {
			state[ServiceOf(c.Name)] = c.State
		}
		for _, s := range Services {
			st, ok := state[s]
			switch {
			case !ok:
				add("container_down", s, "The "+s+" container is missing", "No compose container for "+s+" exists on this node.", SevCritical)
			case st != "running":
				add("container_down", s, "The "+s+" container is "+orDash(st), "The "+s+" container should be running on this node.", SevCritical)
			}
		}
	}
	if !standby {
		log := func(rule, what string, n int) {
			switch {
			case n >= LogErrCrit:
				add(rule, rule, what, fmt.Sprintf("%d error lines in the last %d minutes.", n, LogWindowMinute), SevCritical)
			case n >= LogErrWarn:
				add(rule, rule, what, fmt.Sprintf("%d error lines in the last %d minutes.", n, LogWindowMinute), SevWarning)
			}
		}
		log("ike_errors", "IKE errors in the ePDG log", in.IKEErrors)
		log("swm_errors", "SWm errors in the ePDG and AAA logs", in.SWmErrors)
	}
	if h := in.HA; h.Paired {
		switch {
		case h.Role == "fault":
			add("ha_state", "fault", "This node is in HA fault", orDefault(h.HealthDetail, "The node cannot serve and will not take over."), SevCritical)
		case h.Isolated:
			add("ha_state", "isolated", "This node is isolated", "It is active but has not reached its peer for longer than the isolation time; its API refuses writes.", SevCritical)
		case !h.HealthOK && h.Role != "standby":
			add("ha_state", "unhealthy", "HA health checks failing", orDefault(h.HealthDetail, strings.Join(h.Failing, ", ")), SevCritical)
		}
		if h.PeerLost {
			add("ha_state", "peer-lost", "The peer node is not seen", "No valid heartbeat from node "+orDash(h.PeerNode)+" on the pair link or the management path.", SevWarning)
		}
		if h.PeerBadMAC {
			add("ha_state", "peer-badmac", "The peer's heartbeats fail authentication", "Heartbeats arrive but do not verify: the pair key differs between the nodes.", SevCritical)
		}
	}
	for _, d := range in.Disks {
		switch {
		case d.UsedPct >= DiskCritPct:
			add("disk_low", d.Mount, "Disk almost full: "+d.Mount, fmt.Sprintf("%.0f%% of %s is used.", d.UsedPct, d.Mount), SevCritical)
		case d.UsedPct >= DiskWarnPct:
			add("disk_low", d.Mount, "Disk filling up: "+d.Mount, fmt.Sprintf("%.0f%% of %s is used.", d.UsedPct, d.Mount), SevWarning)
		}
	}
	for _, c := range in.Certs {
		switch {
		case c.DaysLeft < 0:
			add("cert_expiry", c.File, "Certificate expired", fmt.Sprintf("%s expired %d days ago.", c.File, -c.DaysLeft), SevCritical)
		case c.DaysLeft < CertCritDays:
			add("cert_expiry", c.File, "Certificate expires within a week", fmt.Sprintf("%s expires in %d days.", c.File, c.DaysLeft), SevCritical)
		case c.DaysLeft < CertWarnDays:
			add("cert_expiry", c.File, "Certificate expires within 30 days", fmt.Sprintf("%s expires in %d days.", c.File, c.DaysLeft), SevWarning)
		}
	}
	out := make([]Active, 0, len(cs))
	for _, c := range cs {
		out = append(out, Active{Rule: c.rule, Key: c.key, Title: c.title, Detail: c.detail, Severity: c.sev, Since: since(c.rule + "|" + c.key).UTC(), Firing: true, RuleTitle: Titles[c.rule]})
	}
	rank := map[string]int{SevCritical: 0, SevWarning: 1, SevInfo: 2}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] < rank[out[j].Severity]
		}
		if !out[i].Since.Equal(out[j].Since) {
			return out[i].Since.Before(out[j].Since)
		}
		return out[i].Rule+out[i].Key < out[j].Rule+out[j].Key
	})
	return out
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// Tracker remembers when each condition was first seen.
type Tracker struct {
	mu   sync.Mutex
	seen map[string]time.Time
	Now  func() time.Time
}

// Track derives the alerts of in and forgets the conditions that cleared.
func (t *Tracker) Track(in Input) []Active {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	if t.seen == nil {
		t.seen = map[string]time.Time{}
	}
	cur := map[string]bool{}
	out := Derive(in, func(k string) time.Time {
		cur[k] = true
		if v, ok := t.seen[k]; ok {
			return v
		}
		t.seen[k] = now()
		return t.seen[k]
	})
	for k := range t.seen {
		if !cur[k] {
			delete(t.seen, k)
		}
	}
	return out
}

var ikeRe = regexp.MustCompile(`(?i)(^|[^a-z])(ike|ikev2|child_sa|ipsec|authentication[_ ]failed)([^a-z].*|)\b(error|fail(ed|ure)?|reject(ed)?|invalid|timeout|timed out)\b`)
var swmRe = regexp.MustCompile(`(?i)\b(swm|diameter|dea|der|aaa)\b.*\b(error|fail(ed|ure)?|reject(ed)?|unable|timeout|timed out)\b`)

// CountErrors counts the lines of a log that look like IKE and SWm failures.
func CountErrors(logText string) (ike, swm int) {
	for _, l := range strings.Split(logText, "\n") {
		if ikeRe.MatchString(l) {
			ike++
		}
		if swmRe.MatchString(l) {
			swm++
		}
	}
	return
}
