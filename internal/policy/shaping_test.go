package policy

import "testing"

func TestShapingPolicy(t *testing.T) {
	a := Shaper{Device: "eth0", Upload: 64, Download: 10000000}
	b := Shaper{Device: "eth1", Upload: 500, Download: 800, Fair: true}
	z := ZoneConfig{Enabled: true, Groups: []Zone{{Name: "WAN", Interfaces: []string{"eth0", "eth1"}}, {Name: "LAN", Interfaces: []string{"lan0"}}}}
	if len((*ZoneConfig)(nil).Shapers()) != 0 || z.Validate() != nil {
		t.Fatal("legacy configuration")
	}
	z.Shaping = []Shaper{a, b}
	if err := z.Validate(); err != nil {
		t.Fatal(err)
	}
	c := z
	c.Shaping = []Shaper{a, b}
	c.Shaping[0].Fair = true
	if c.Equal(&z) {
		t.Fatal("fairness change ignored")
	}
	for _, bad := range []Shaper{a, {Device: "lan0", Upload: 128, Download: 128}, {Device: "eth1", Upload: 63, Download: 64}, {Device: "eth1", Upload: 64, Download: 10000001}} {
		c.Shaping = []Shaper{a, bad}
		if c.Validate() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	z.Enabled = false
	if z.Validate() == nil {
		t.Fatal("disabled zones")
	}
	z.Enabled = true
	z.Groups[1].Interfaces = []string{a.IFB()}
	if z.Validate() == nil {
		t.Fatal("managed IFB assigned to LAN")
	}
}
