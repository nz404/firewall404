package firewall

import (
	"slices"
	"strings"
	"testing"

	"firewall404/internal/network"
)

func TestUplinkValidation(t *testing.T) {
	base := network.Uplink{Device: "wan0", Mode: "dhcp", Default: true, Metric: 100}
	for _, mutate := range []func(*network.Uplink){
		func(u *network.Uplink) { u.Device = "--help" },
		func(u *network.Uplink) { u.Mode = "static"; u.Address = "192.0.2.255/24"; u.Gateway = "192.0.2.1" },
		func(u *network.Uplink) { u.Device = "wan0\nup" },
		func(u *network.Uplink) { u.Device = "lo" },
		func(u *network.Uplink) { u.Mode = "manual" },
		func(u *network.Uplink) { u.Gateway = "192.0.2.1" },
		func(u *network.Uplink) { u.DNS = "192.0.2.1, --file" },
		func(u *network.Uplink) { u.DNS = "2001:db8::1%eth1" },
		func(u *network.Uplink) { u.DNS = "::ffff:192.0.2.1" },
		func(u *network.Uplink) { u.Metric = -1 },
		func(u *network.Uplink) { u.MTU = 1279 },
		func(u *network.Uplink) { u.Clone = "ff:ff:ff:ff:ff:ff" },
		func(u *network.Uplink) { u.Clone = "02:11:22:33:44:55\n" },
		func(u *network.Uplink) { u.PD = 56 },
		func(u *network.Uplink) { u.Mode = "static"; u.Address = "192.0.2.2/24"; u.Gateway = "198.51.100.1" },
		func(u *network.Uplink) { u.Mode = "static"; u.Address = "192.0.2.2/24"; u.Gateway = "192.0.2.2" },
	} {
		u := base
		mutate(&u)
		if u.Validate() == nil {
			t.Errorf("accepted %+v", u)
		}
	}
	base.IPv6 = true
	base.PD = 56
	base.DNS = "192.0.2.1,2001:db8::1"
	static := network.Uplink{Device: "wan1", Mode: "static", Address: "2001:db8::2/64", Gateway: "fe80::1", Default: true, Metric: 300}
	for _, u := range []network.Uplink{base, static} {
		if err := u.Validate(); err != nil {
			t.Fatal(err)
		}
		args := (uplink{Profile: u}).arguments()
		if !slices.Equal(args[:4], []string{"connection", "add", "save", "no"}) {
			t.Fatal(args)
		}
		if u.IPv6 && !strings.Contains(strings.Join(args, " "), "ipv6.dhcp-pd-hint ::/56 ipv6.method auto ipv6.ignore-auto-dns yes") {
			t.Fatal(args)
		}
	}
}

func TestUplinkOwnership(t *testing.T) {
	p := uplink{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Profile: network.Uplink{Device: "wan0", Mode: "dhcp", Metric: 1}, Online: true}
	for _, raw := range []string{p.ID + ":foreign\n", ""} {
		nm := func(args ...string) (string, error) {
			switch strings.Join(args, " ") {
			case "-f UUID,NAME connection show":
				return raw, nil
			case "-f GENERAL,IP4,IP6 device show":
				return "GENERAL.DEVICE:wan0\nGENERAL.CON-UUID:user\nGENERAL.STATE:100 (connected)\n", nil
			default:
				t.Fatalf("unexpected mutation %v", args)
				return "", nil
			}
		}
		if p.start(nm) == nil {
			t.Fatal("foreign device taken over")
		}
		if p.stop(nm) == nil && raw != "" {
			t.Fatal("foreign UUID collision ignored")
		}
	}
	e, _, _, _, q := fixture(t)
	e.current.Zones = zoneFixture()
	q.Config.Zones = e.current.Zones
	e.kernel = NewKernel(protected)
	q.Network = &network.Change{Uplink: &network.UplinkChange{Profile: p.Profile, Action: "connect"}, Override: true}
	if _, err := e.Handle(q); err == nil {
		t.Fatal("override accepted")
	}
	q.Network.Override = false
	q.Network.Uplink.Profile.Device = "lan0"
	if _, err := e.Handle(q); err == nil {
		t.Fatal("LAN accepted")
	}
	e.current.Managed.Uplinks = []uplink{p}
	q.Config.Zones = nil
	if _, err := e.Handle(q); err == nil || !strings.Contains(err.Error(), "disconnect") {
		t.Fatal(err)
	}
}
