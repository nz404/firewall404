package firewall

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"firewall404/internal/policy"
)

type RoutingStatus struct {
	Version, Error    string
	Running           bool
	BGP, OSPF, Routes string
}

func (e *Engine) routingStatus(q Request) (Reply, error) {
	if q != (Request{Op: "routing"}) {
		return Reply{}, errors.New("unexpected routing arguments")
	}
	status := e.routing.status()
	return Reply{Routing: &status}, nil
}

func (e *Engine) reviewRouting(z *policy.ZoneConfig) (string, error) {
	r := z.FRR()
	if r.Equal(e.current.Zones.FRR()) {
		return "", nil
	}
	if r == nil {
		return "\nStop managed FRR and remove its forwarding policies.\n", nil
	}
	return e.routing.review(r)
}

func routingConfig(r *policy.Routing) (map[string]string, error) {
	ips := map[string][]netip.Prefix{}
	connected := map[string]bool{}
	devices, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if d.Flags&net.FlagLoopback != 0 || d.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := d.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err == nil && p.Addr().Is4() {
				ips[d.Name] = append(ips[d.Name], p)
				connected[p.Masked().String()] = true
			}
		}
	}
	local := func(dev, ip string) string {
		addr := netip.MustParseAddr(ip)
		for _, nets := range ips {
			for _, p := range nets {
				if p.Addr() == addr {
					return ""
				}
			}
		}
		for _, p := range ips[dev] {
			if p.Contains(addr) {
				return p.Addr().String()
			}
		}
		return ""
	}
	sources := map[string]string{}
	for _, p := range r.Peers {
		src := local(p.Device, p.Address)
		if src == "" {
			return nil, fmt.Errorf("BGP peer %s must be on-link on %s", p.Address, p.Device)
		}
		sources[p.Address] = src
		for _, n := range strings.Split(p.Export, ",") {
			if n != "" && !connected[n] {
				return nil, fmt.Errorf("export %s must match a connected network", n)
			}
		}
	}
	for _, a := range r.Areas {
		if len(ips[a.Device]) != 1 || ips[a.Device][0].Masked().String() != a.Network || a.Neighbor != "" && local(a.Device, a.Neighbor) == "" {
			return nil, fmt.Errorf("%s needs exactly the configured OSPF IPv4 network and a distinct neighbor", a.Device)
		}
	}
	return renderRouting(r, sources), nil
}

// Render separate daemon configs. No redistribution and no default
// origination. Locally originated routes still need per-peer export consent.
func renderRouting(r *policy.Routing, sources map[string]string) map[string]string {
	configs := map[string]string{"zebra": "hostname fw404-zebra\n"}
	if len(r.Peers) > 0 {
		var b strings.Builder
		line := func(s string, args ...any) { fmt.Fprintf(&b, s+"\n", args...) }
		line("hostname fw404-bgp")
		line("bgp as-path access-list LOCAL permit ^$")
		var networks []string
		for i, p := range r.Peers {
			for _, v := range strings.Split(p.Import, ",") {
				line("ip prefix-list IN%d permit %s", i, v)
			}
			if p.Export != "" {
				for _, v := range strings.Split(p.Export, ",") {
					line("ip prefix-list OUT%d permit %s", i, v)
					if !slices.Contains(networks, v) {
						networks = append(networks, v)
					}
				}
			}
			line("ip prefix-list IN%d deny any", i)
			line("ip prefix-list OUT%d deny any", i)
		}
		line("router bgp %d", r.ASN)
		line(" bgp router-id %s", r.RouterID)
		line(" bgp ebgp-requires-policy")
		line(" bgp network import-check")
		line(" no bgp default ipv4-unicast")
		for _, p := range r.Peers {
			line(" neighbor %s remote-as %d", p.Address, p.RemoteAS)
			line(" neighbor %s update-source %s", p.Address, sources[p.Address])
		}
		line(" address-family ipv4 unicast")
		for _, n := range networks {
			line("  network %s", n)
		}
		for i, p := range r.Peers {
			line("  neighbor %s activate", p.Address)
			line("  neighbor %s prefix-list IN%d in", p.Address, i)
			line("  neighbor %s prefix-list OUT%d out", p.Address, i)
			line("  neighbor %s filter-list LOCAL out", p.Address)
			line("  neighbor %s maximum-prefix 32", p.Address)
		}
		line(" exit-address-family")
		line("exit")
		configs["bgpd"] = b.String()
	}
	if len(r.Areas) > 0 {
		var b strings.Builder
		b.WriteString("hostname fw404-ospf\n")
		for _, a := range r.Areas {
			fmt.Fprintf(&b, "interface %s\n ip ospf area %s\n", a.Device, a.Area)
			if a.Passive {
				b.WriteString(" ip ospf passive\n")
			}
			if a.Neighbor != "" {
				b.WriteString(" ip ospf network non-broadcast\n")
			}
			b.WriteString("exit\n")
		}
		fmt.Fprintf(&b, "router ospf\n ospf router-id %s\n", r.RouterID)
		for _, a := range r.Areas {
			if a.Neighbor != "" {
				fmt.Fprintf(&b, " neighbor %s\n", a.Neighbor)
			}
		}
		b.WriteString("exit\n")
		configs["ospfd"] = b.String()
	}
	return configs
}
