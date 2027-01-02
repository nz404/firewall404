package firewall

import (
	"strings"
	"testing"

	"firewall404/internal/network"
)

func TestPPPoEValidation(t *testing.T) {
	u := network.Uplink{Device: "fwppp1", Parent: "isp.404", Mode: "pppoe", User: "test@isp", Service: "internet", AC: "edge-1", MTU: 1492, MRU: 1492, Metric: 100}
	for _, bad := range []string{"", "-plugin", "a\nplugin /tmp/bad", "bad\x00option", "bad\rfile", "a\tb", strings.Repeat("a", 128)} {
		if _, err := pppOptions(u, "pppoe", bad); err == nil {
			t.Fatal("accepted invalid password")
		}
	}
	for _, change := range []func(*network.Uplink){
		func(p *network.Uplink) { p.Device = "ppp0" },
		func(p *network.Uplink) { p.Parent = "../eth0" },
		func(p *network.Uplink) { p.Parent = "fwppp2" },
		func(p *network.Uplink) { p.User = "test\nplugin" },
		func(p *network.Uplink) { p.AC = "-bad" },
		func(p *network.Uplink) { p.Service = "name file" },
		func(p *network.Uplink) { p.Service = "evil\\\"" },
		func(p *network.Uplink) { p.Mode = "dhcp" },
		func(p *network.Uplink) { p.IPv6 = true },
		func(p *network.Uplink) { p.MRU = 1500 },
		func(p *network.Uplink) { p.MTU = 1279 },
		func(p *network.Uplink) { p.DNS = "::1" },
	} {
		v := u
		change(&v)
		if v.Validate() == nil {
			t.Fatalf("accepted invalid profile %+v", v)
		}
	}
	if u.Family("ipv6").Mode != "disabled" || u.Family("ipv4").Mode != "pppoe" {
		t.Fatal("family projection")
	}
	for _, plugin := range []string{"pppoe", "rp-pppoe"} {
		text, err := pppOptions(u, plugin, "abc\"\\ # plugin xyz")
		if err != nil || strings.Count(text, "\npassword ") != 1 || !strings.Contains(text, "\nhide-password\n") || strings.Contains(text, "\nplugin xyz") {
			t.Fatal("unsafe options", err)
		}
	}
}

func TestPPPoEParent(t *testing.T) {
	u := network.Uplink{Device: "fwppp0", Parent: "isp.404", MTU: 1492, MRU: 1492}
	link := network.Link{Name: u.Parent, Type: "vlan", MAC: "02:00:00:00:00:01", MTU: 1500, Up: true, Owner: "Firewall 404"}
	if !pppParent(link, u, network.View{}, nil) {
		t.Fatal("dedicated VLAN rejected")
	}
	if pppParent(link, u, network.View{Addresses: []network.Item{{Step: network.Step{Name: u.Parent, CIDR: "192.0.2.1/24"}}}}, nil) {
		t.Fatal("claimed addressed port")
	}
	link.Owner = "external"
	if pppParent(link, u, network.View{}, nil) {
		t.Fatal("claimed foreign VLAN")
	}
}
