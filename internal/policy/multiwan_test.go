package policy

import "testing"

func TestMultiWANPolicy(t *testing.T) {
	fresh := func() *ZoneConfig {
		return &ZoneConfig{Enabled: true, Groups: []Zone{{Name: "WAN", Interfaces: []string{"wan0", "wan1"}}, {Name: "LAN", Interfaces: []string{"inside"}}}, MultiWAN: &MultiWAN{Interval: 5, Down: 3, Up: 4, Delay: 10, NAT: true, Links: []Uplink{
			{Device: "wan0", Source: "192.0.2.1", Gateway: "192.0.2.2", Priority: 10, Targets: "198.51.100.10,198.51.100.11"},
			{Device: "wan1", Source: "192.0.3.1", Gateway: "192.0.3.2", Priority: 20, Targets: "198.51.100.10,198.51.100.11"},
		}}}
	}
	z := fresh()
	if err := z.Validate(); err != nil {
		t.Fatal(err)
	}
	if !z.Equal(fresh()) {
		t.Fatal("identical policies differ")
	}
	for i, change := range []func(*MultiWAN){
		func(c *MultiWAN) { c.Links = c.Links[:1] },
		func(c *MultiWAN) { c.Links[1].Device = "inside" },
		func(c *MultiWAN) { c.Links[1].Device = "wan0" },
		func(c *MultiWAN) { c.Links[0].Priority = 20 },
		func(c *MultiWAN) { c.Links[0].Source = "::ffff:192.0.2.1" },
		func(c *MultiWAN) { c.Links[0].Gateway = "fe80::1" },
		func(c *MultiWAN) { c.Links[0].Targets = "198.51.100.10" },
		func(c *MultiWAN) { c.Links[0].Targets = "198.51.100.10,198.51.100.10" },
		func(c *MultiWAN) { c.Links[0].Targets = "198.51.100.10,127.0.0.1" },
		func(c *MultiWAN) { c.Links[0].Targets = "192.0.3.1,192.0.2.1" },
		func(c *MultiWAN) { c.Links[0].Targets = "example.org,1.1.1.1:22" },
		func(c *MultiWAN) { c.Interval = 0 },
		func(c *MultiWAN) { c.Up = 1 },
		func(c *MultiWAN) { c.Down = 1 },
		func(c *MultiWAN) { c.Delay = 0 },
	} {
		v := fresh()
		change(v.MultiWAN)
		if z.Equal(v) || v.Validate() == nil {
			t.Errorf("invalid policy %d accepted", i)
		}
	}
	z.Enabled = false
	if z.Validate() == nil {
		t.Fatal("WAN policy accepted without zones")
	}
}
