package alerts

import (
	"testing"
	"time"
)

func has(as []Active, rule, key, sev string) bool {
	for _, a := range as {
		if a.Rule == rule && a.Key == key && a.Severity == sev && a.Firing {
			return true
		}
	}
	return false
}

func TestDerive(t *testing.T) {
	up := []Container{{"epdg-aaa-1", "running"}, {"epdg-epdg-1", "running"}}
	cases := []struct {
		name      string
		in        Input
		rule, key string
		sev       string
		want      bool
	}{
		{"all up", Input{Containers: up, ContainersKnown: true}, "container_down", "aaa", SevCritical, false},
		{"aaa exited", Input{Containers: []Container{{"epdg-aaa-1", "exited"}, up[1]}, ContainersKnown: true}, "container_down", "aaa", SevCritical, true},
		{"epdg missing", Input{Containers: up[:1], ContainersKnown: true}, "container_down", "epdg", SevCritical, true},
		{"standby runs nothing", Input{ContainersKnown: true, HA: HA{Paired: true, Role: "standby", HealthOK: true}}, "container_down", "aaa", SevCritical, false},
		{"docker unreadable", Input{}, "container_down", "aaa", SevCritical, false},
		{"ike warn", Input{Containers: up, ContainersKnown: true, IKEErrors: 7}, "ike_errors", "ike_errors", SevWarning, true},
		{"ike crit", Input{IKEErrors: 60}, "ike_errors", "ike_errors", SevCritical, true},
		{"swm quiet", Input{SWmErrors: 2}, "swm_errors", "swm_errors", SevWarning, false},
		{"swm unreadable", Input{SWmErrors: -1}, "swm_errors", "swm_errors", SevWarning, false},
		{"ha fault", Input{HA: HA{Paired: true, Role: "fault", HealthDetail: "x"}}, "ha_state", "fault", SevCritical, true},
		{"ha peer lost", Input{HA: HA{Paired: true, Role: "active", HealthOK: true, PeerLost: true}}, "ha_state", "peer-lost", SevWarning, true},
		{"ha unpaired", Input{HA: HA{PeerLost: true}}, "ha_state", "peer-lost", SevWarning, false},
		{"disk warn", Input{Disks: []Disk{{"/", 86}}}, "disk_low", "/", SevWarning, true},
		{"disk crit", Input{Disks: []Disk{{"/", 96}}}, "disk_low", "/", SevCritical, true},
		{"disk ok", Input{Disks: []Disk{{"/", 50}}}, "disk_low", "/", SevWarning, false},
		{"cert 20d", Input{Certs: []Cert{{"a.crt", 20}}}, "cert_expiry", "a.crt", SevWarning, true},
		{"cert 3d", Input{Certs: []Cert{{"a.crt", 3}}}, "cert_expiry", "a.crt", SevCritical, true},
		{"cert expired", Input{Certs: []Cert{{"a.crt", -2}}}, "cert_expiry", "a.crt", SevCritical, true},
		{"cert fine", Input{Certs: []Cert{{"a.crt", 300}}}, "cert_expiry", "a.crt", SevWarning, false},
	}
	for _, c := range cases {
		got := has(Derive(c.in, func(string) time.Time { return time.Unix(0, 0) }), c.rule, c.key, c.sev)
		if got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestTrackerSinceAndClear(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tr := &Tracker{Now: func() time.Time { return now }}
	in := Input{Disks: []Disk{{"/", 90}}}
	a := tr.Track(in)
	now = now.Add(time.Hour)
	b := tr.Track(in)
	if len(b) != 1 || !b[0].Since.Equal(a[0].Since) {
		t.Fatalf("since moved: %v %v", a, b)
	}
	if got := tr.Track(Input{}); len(got) != 0 {
		t.Fatal(got)
	}
	now = now.Add(time.Hour)
	if c := tr.Track(in); !c[0].Since.Equal(now) {
		t.Fatalf("not reset: %v", c[0].Since)
	}
}

func TestOrderSeverityFirst(t *testing.T) {
	out := Derive(Input{Disks: []Disk{{"/a", 90}, {"/b", 99}}}, func(string) time.Time { return time.Unix(0, 0) })
	if len(out) != 2 || out[0].Severity != SevCritical {
		t.Fatal(out)
	}
}

func TestServiceOf(t *testing.T) {
	for in, want := range map[string]string{"epdg-aaa-1": "aaa", "epdg-epdg-1": "epdg", "aaa": "aaa", "epdg": "epdg", "/epdg-epdg-2": "epdg"} {
		if got := ServiceOf(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestCountErrors(t *testing.T) {
	ike, swm := CountErrors("IKE_AUTH failed for peer\nSWm DER timeout\nall fine\nDiameter error 5012")
	if ike != 1 || swm != 2 {
		t.Fatal(ike, swm)
	}
}
