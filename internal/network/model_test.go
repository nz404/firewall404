package network

import (
	"slices"
	"testing"
)

func TestValidation(t *testing.T) {
	for _, s := range []Step{
		{Kind: "bridge", Name: "../br0"}, {Kind: "vlan", Name: "v", Parent: "eth0", VLAN: 4095},
		{Kind: "link", Name: "lo"}, {Kind: "mtu", Name: "x", MTU: 1279},
		{Kind: "address", Name: "x", CIDR: "::ffff:1.2.3.4/128"},
		{Kind: "route", Name: "x", CIDR: "192.0.2.1/24"}, {Kind: "route", Name: "x", CIDR: "::/0", Metric: 1, Gateway: "192.0.2.1"},
		{Kind: "link", Name: "eth0", Gateway: "1.2.3.4"},
	} {
		if s.Validate() == nil {
			t.Fatal(s)
		}
	}
}
func TestPlans(t *testing.T) {
	v := View{Links: []Link{{Name: "eth0", Owner: "NetworkManager", MTU: 1500, Up: true}}}
	s := Step{Kind: "mtu", Name: "eth0", MTU: 1400}
	c := Change{Steps: []Step{s}}
	if _, err := Prepare(v, nil, c); err == nil {
		t.Fatal("missing override")
	}
	c.Override = true
	p, err := Prepare(v, nil, c)
	if err != nil || len(p.Apply) != 1 || p.Undo[0].MTU != 1500 || len(p.Warnings) == 0 {
		t.Fatal(p, err)
	}
	v.Links[0].MTU = 1400
	restore, err := Prepare(v, p.Saved, Change{Replace: true, Override: true})
	if err != nil || len(restore.Saved) != 0 || !slices.Equal(restore.Apply, p.Undo) {
		t.Fatal(restore, err)
	}
	br := Step{Kind: "bridge", Name: "br-lab"}
	ip := Step{Kind: "address", Name: br.Name, CIDR: "192.0.2.4/24"}
	r := Step{Kind: "route", Name: br.Name, CIDR: "::/0", Gateway: "fe80::1", Metric: 101}
	result, err := Prepare(v, nil, Change{Replace: true, Steps: []Step{ip, r, br}})
	if err != nil || !slices.Equal(result.Apply, []Step{br, ip, r}) || !slices.Equal(result.Undo, []Step{br.inverse()}) {
		t.Fatal(result, err)
	}
}
func TestRouteEdit(t *testing.T) {
	s := Step{Kind: "route", Name: "br0", CIDR: "0.0.0.0/0", Gateway: "192.0.2.1", Metric: 55}
	next := s
	next.Metric = 100
	v := View{Links: []Link{{Name: "br0", Owner: "Firewall 404"}}, Routes: []Item{{Step: s, Table: 254}}}
	c := Change{Steps: []Step{s.inverse(), next}}
	p, err := Prepare(v, nil, c)
	if err != nil || !slices.Equal(p.Undo, []Step{next.inverse(), s}) {
		t.Fatal(p, err)
	}
	v.Routes[0].Locked = true
	if _, err = Prepare(v, nil, c); err == nil {
		t.Fatal("dynamic route accepted")
	}
}
