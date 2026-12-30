package policy

import "testing"

func TestServiceScope(t *testing.T) {
	for _, zone := range []string{"LAN", "DMZ", "WAN", "GUEST"} {
		pool := &Pool{Start: "192.0.2.40", End: "192.0.2.90", Gateway: "192.0.2.1", Servers: []string{"192.0.2.1"}}
		config := &Services{Scopes: []Scope{{Device: "eth0", Address: "192.0.2.1/24", DNS: true, DHCP: pool}}, Forwarders: []string{"198.51.100.1"}}
		z := &ZoneConfig{Enabled: true, Groups: []Zone{{Name: zone, Interfaces: []string{"eth0"}}}, Services: config}
		if (z.Validate() == nil) != (zone == "LAN" || zone == "DMZ") {
			t.Fatal(zone)
		}
		if zone != "LAN" {
			continue
		}
		invalid := func() {
			t.Helper()
			if z.Validate() == nil {
				t.Fatal("unsafe settings accepted")
			}
		}
		z.Enabled = false
		invalid()
		z.Enabled = true
		config.Hosts = []Host{{"x\nconf-file=/tmp/test", "192.0.2.3"}}
		invalid()
		config.Hosts = nil
		config.Forwarders = []string{"192.0.2.1"}
		invalid()
		config.Forwarders = []string{"198.51.100.1"}
		pool.Static = []Reservation{{"02:00:00:00:00:01", "192.0.2.50"}}
		invalid()
		pool.Static = nil
		for _, start := range []string{"192.0.2.91", "192.0.2.1", "192.0.2.0", "::1", "192.0.3.44", "192.0.2.40\nport=23"} {
			pool.Start = start
			invalid()
		}
	}
}
