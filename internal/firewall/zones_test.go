package firewall

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"firewall404/internal/policy"
)

func zoneFixture() *policy.ZoneConfig {
	return &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{
		{Name: "WAN", Interfaces: []string{"wan0", "wan1"}},
		{Name: "LAN", Interfaces: []string{"lan0"}},
		{Name: "LAB_2", Interfaces: []string{"eth3"}},
	}, Policies: []policy.ZonePolicy{{From: "LAB_2", To: "LAN", Action: "accept"}},
		Rules: []policy.ZoneRule{{From: "LAN", To: "WAN", Action: "drop", Family: "ipv4", Proto: "both", DPort: "80-90", Source: "192.0.2.0/24"}}}
}

func TestZoneConstraints(t *testing.T) {
	if err := zoneFixture().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*policy.ZoneConfig){
		func(z *policy.ZoneConfig) { z.Groups[0].Interfaces[1] = "lan0" },
		func(z *policy.ZoneConfig) { z.Groups[0].Interfaces[1] = "wan0" },
		func(z *policy.ZoneConfig) { z.Groups[0].Interfaces[0] = "lo" },
		func(z *policy.ZoneConfig) { z.Groups[0].Interfaces[0] = "bad\";drop" },
		func(z *policy.ZoneConfig) { z.Groups[0].Name = "HOST" },
		func(z *policy.ZoneConfig) { z.Groups[0].Name = "LAN" },
		func(z *policy.ZoneConfig) { z.Groups[0].Interfaces = nil },
		func(z *policy.ZoneConfig) { z.Policies = append(z.Policies, z.Policies[0]) },
		func(z *policy.ZoneConfig) { z.Policies[0].From = "MISSING" },
		func(z *policy.ZoneConfig) { z.Rules[0].Action = "jump" },
		func(z *policy.ZoneConfig) { z.Rules[0].DPort = "80;drop" },
		func(z *policy.ZoneConfig) { z.Rules[0].Source = "::1" },
		func(z *policy.ZoneConfig) { z.Rules[0].Family = "both" },
		func(z *policy.ZoneConfig) { z.Rules[0].Proto = "all" },
	} {
		z := zoneFixture()
		mutate(z)
		if z.Validate() == nil {
			t.Fatal(z)
		}
	}
}

func TestZoneCompilation(t *testing.T) {
	s := config("a")
	render := func() string {
		b, err := build(inventory{}, s, protected, 1)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	old := render()
	s.Zones = zoneFixture()
	s.Zones.Enabled = false
	if render() != old || strings.Contains(old, zoneTable) {
		t.Fatal("disabled zones changed legacy batch")
	}
	s.Zones.Enabled = true
	b := render()
	for _, expr := range []string{`iifname { "wan0", "wan1" } counter drop`, `iifname { "lan0" } oifname { "wan0", "wan1" } ct state new counter accept`,
		`iifname { "eth3" } oifname { "lan0" } ct state new counter accept`,
		"udp sport 547 udp dport 546 accept", "udp sport 67 udp dport 68 return",
		"icmpv6 type { 1, 2, 3, 4 } accept", "133, 134, 135, 136",
		"ip saddr 192.0.2.0/24 tcp dport 80-90 counter drop", "udp dport 80-90 counter drop"} {
		if !strings.Contains(b, expr) {
			t.Fatal(expr, b)
		}
	}
	if strings.Index(b, "tcp dport 80-90") > strings.Index(b, "ct state new counter accept") || strings.Contains(b, "flush") {
		t.Fatal(b)
	}
	inv := inventory{"ip " + zoneTable: {{"table", object{Handle: 11}}, {"chain", object{Name: "other"}}}}
	if _, err := build(inv, s, protected, 1); err == nil {
		t.Fatal("foreign table replaced")
	}
	s.Zones = nil
	if got, err := build(inv, s, protected, 1); err != nil || got != old {
		t.Fatal("unmarked table affected legacy upgrade", err)
	}
}

func TestZoneReviewAndRecovery(t *testing.T) {
	e, j, k, now, q := fixture(t)
	// A disabled draft needs no live devices, but still requires review.
	q.Config.Zones = zoneFixture()
	q.Config.Zones.Enabled = false
	preview := func() {
		q.Op = "preview"
		q.ZoneProof = ""
		r, err := e.Handle(q)
		if err != nil || r.ZoneProof == "" || !strings.Contains(r.Preview, "LAB_2") {
			t.Fatal(r, err)
		}
		q.Op = "apply"
		q.ZoneProof = r.ZoneProof
	}
	refuse := func() {
		before := len(k.writes)
		if _, err := e.Handle(q); err == nil || len(k.writes) != before || j.r.Pending != nil {
			t.Fatal("unreviewed write", err)
		}
	}
	refuse()
	preview()
	q.Config.Zones.Rules[0].DPort = "443"
	refuse()
	preview()
	*now = now.Add(5 * time.Minute)
	refuse()
	preview()
	q.Config.Revision = strings.Repeat("b", 32)
	if _, err := e.Handle(q); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(Timeout)
	if err := e.Tick(); err != nil || j.r.Zones != nil {
		t.Fatal(err)
	}
	refuse()
	preview()
	if _, err := e.Handle(q); err != nil {
		t.Fatal(err)
	}
	if err := e.start(); err != nil || j.r.Zones != nil {
		t.Fatal(err)
	}
	preview()
	if _, err := e.Handle(q); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Handle(Request{Op: "confirm", Base: q.Base, Next: q.Config.Revision}); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(j.r)
	if err != nil || !strings.Contains(string(b), "LAB_2") {
		t.Fatal(err)
	}
	if err := e.start(); err != nil || e.current.Zones == nil {
		t.Fatal(err)
	}
}
