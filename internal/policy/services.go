package policy

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

type Services struct {
	Scopes     []Scope  `json:"scopes"`
	Hosts      []Host   `json:"hosts,omitempty"`
	Forwarders []string `json:"forwarders,omitempty"`
}
type Scope struct {
	Device  string `json:"device"`
	Address string `json:"address"`
	DNS     bool   `json:"dns"`
	DHCP    *Pool  `json:"dhcp,omitempty"`
}
type Pool struct {
	Start   string        `json:"start"`
	End     string        `json:"end"`
	Gateway string        `json:"gateway"`
	Servers []string      `json:"servers"`
	Static  []Reservation `json:"static,omitempty"`
}
type Reservation struct {
	MAC string `json:"mac"`
	IP  string `json:"ip"`
}
type Host struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
}

func (z *ZoneConfig) ServiceConfig() *Services {
	if z == nil {
		return nil
	}
	return z.Services
}

// Treat absent optional lists and empty lists identically across JSON round trips.
func (s *Services) Equal(other *Services) bool {
	if s == nil || other == nil {
		return s == other
	}
	return slices.Equal(s.Hosts, other.Hosts) && slices.Equal(s.Forwarders, other.Forwarders) && slices.EqualFunc(s.Scopes, other.Scopes, func(a, b Scope) bool {
		if a.Device != b.Device || a.Address != b.Address || a.DNS != b.DNS {
			return false
		}
		x, y := a.DHCP, b.DHCP
		if x == nil || y == nil {
			return x == y
		}
		return x.Start == y.Start && x.End == y.End && x.Gateway == y.Gateway && slices.Equal(x.Servers, y.Servers) && slices.Equal(x.Static, y.Static)
	})
}

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func serviceIP(v string) netip.Addr {
	a, _ := netip.ParseAddr(v)
	if !a.Is4() || !a.IsGlobalUnicast() || a.As4()[0] == 0 || a.As4()[0] >= 224 {
		return netip.Addr{}
	}
	return a
}
func (z *ZoneConfig) validateServices() error {
	s := z.Services
	if s == nil {
		return nil
	}
	if !z.Enabled || len(s.Scopes) < 1 || len(s.Scopes) > 16 || len(s.Hosts) > 128 {
		return errors.New("services require active zones, 1-16 interfaces and up to 128 hosts")
	}
	seen := map[string]bool{}
	var nets []netip.Prefix
	dns := false
	total, static := 0, 0
	for _, v := range s.Scopes {
		allowed := false
		for _, g := range z.Groups {
			if (g.Name == "LAN" || g.Name == "DMZ") && slices.Contains(g.Interfaces, v.Device) {
				allowed = true
			}
		}
		p, err := netip.ParsePrefix(v.Address)
		usable := func(a netip.Addr) bool {
			return a.IsValid() && p.Contains(a) && p.Masked().Addr() != a && p.Contains(a.Next())
		}
		if !allowed || seen[v.Device] || !v.DNS && v.DHCP == nil || err != nil || p.String() != v.Address || p.Bits() < 8 || !usable(serviceIP(p.Addr().String())) {
			return errors.New("choose a unique LAN/DMZ interface and its IPv4 address with prefix")
		}
		for _, prev := range nets {
			if prev.Overlaps(p) {
				return errors.New("overlapping service networks")
			}
		}
		nets = append(nets, p)
		seen[v.Device] = true
		dns = dns || v.DNS
		d := v.DHCP
		if d == nil {
			continue
		}
		start, end, gw := serviceIP(d.Start), serviceIP(d.End), serviceIP(d.Gateway)
		inside := func(a netip.Addr) bool { return !a.Less(start) && !end.Less(a) }
		if !usable(start) || !usable(end) || end.Less(start) || !usable(gw) || inside(gw) || inside(p.Addr()) || len(d.Servers) < 1 || len(d.Servers) > 3 {
			return errors.New("invalid DHCP pool, gateway or DNS list")
		}
		for a := start; !end.Less(a); a = a.Next() {
			total++
			if total > 4096 {
				return errors.New("maximum 4096 DHCP addresses")
			}
		}
		for _, server := range d.Servers {
			a := serviceIP(server)
			if !a.IsValid() || inside(a) || a == p.Addr() && !v.DNS {
				return errors.New("invalid DHCP DNS server")
			}
		}
		for _, r := range d.Static {
			a := serviceIP(r.IP)
			mac, err := net.ParseMAC(r.MAC)
			static++
			if static > 256 || err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() != r.MAC || r.MAC == "00:00:00:00:00:00" || seen[r.MAC] || seen[r.IP] || !usable(a) || inside(a) || a == gw || a == p.Addr() {
				return errors.New("use unique unicast MACs and free addresses outside the pool")
			}
			seen[r.MAC], seen[r.IP] = true, true
		}
	}
	if dns != (len(s.Forwarders) > 0) || len(s.Forwarders) > 4 || !dns && len(s.Hosts) > 0 {
		return errors.New("DNS requires 1-4 forwarders")
	}
	for _, v := range s.Forwarders {
		a := serviceIP(v)
		if !a.IsValid() {
			return errors.New("invalid forwarder")
		}
		for _, p := range nets {
			if a == p.Addr() {
				return errors.New("DNS forwarding loop")
			}
		}
	}
	for _, h := range s.Hosts {
		if len(h.Name) > 253 || seen["host:"+h.Name] || !serviceIP(h.IP).IsValid() {
			return errors.New("invalid or duplicate override")
		}
		seen["host:"+h.Name] = true
		for _, part := range strings.Split(h.Name, ".") {
			if !dnsLabel.MatchString(part) {
				return errors.New("invalid host name")
			}
		}
	}
	return nil
}
