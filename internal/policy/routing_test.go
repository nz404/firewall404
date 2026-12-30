package policy

import "testing"

func TestRoutingValidation(t *testing.T) {
	z := ZoneConfig{Enabled: true, Groups: []Zone{{Name: "LAN", Interfaces: []string{"edge0"}}}}
	if z.FRR() != nil || z.Validate() != nil {
		t.Fatal("legacy config changed")
	}
	p := BGPPeer{Device: "edge0", Address: "192.0.2.2", RemoteAS: 65002, Import: "198.51.100.0/24"}
	z.Routing = &Routing{RouterID: "192.0.2.1", ASN: 65001, Peers: []BGPPeer{p}}
	if err := z.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", "0.0.0.0/0", "::/0", "198.51.100.1/24", "198.51.100.0/24 le 32", "198.51.100.0/24\nexit", "198.51.100.0/24,198.51.100.0/24"} {
		z.Routing.Peers[0].Import = s
		if z.Validate() == nil {
			t.Fatal("invalid BGP import", s)
		}
	}
	z.Routing.Peers = []BGPPeer{p, p}
	if z.Validate() == nil {
		t.Fatal("duplicate BGP peer")
	}
	z.Routing.Peers = []BGPPeer{p}
	z.Routing.Peers[0].Export = "0.0.0.0/0"
	if z.Validate() == nil {
		t.Fatal("default export")
	}
	z.Routing.Peers[0] = p
	a := OSPFArea{Device: "edge0", Network: "192.0.2.0/24", Area: "0.0.0.0"}
	z.Routing.Areas = []OSPFArea{a}
	if err := z.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"192.0.3.1", "0.0.0.0", "192.0.2.2\nexit"} {
		z.Routing.Areas[0].Neighbor = n
		if z.Validate() == nil {
			t.Fatal("invalid OSPF neighbor", n)
		}
	}
	z.Routing.Areas[0] = a
	z.Routing.Areas[0].Device = "unknown"
	if z.Validate() == nil {
		t.Fatal("unassigned interface")
	}
	z.Routing.Areas[0] = a
	z.Enabled = false
	if z.Validate() == nil {
		t.Fatal("inactive zones")
	}
}
