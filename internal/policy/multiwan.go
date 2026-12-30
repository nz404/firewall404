package policy

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// A family has its own ordered candidates. Lower priority numbers win.
type MultiWAN struct {
	Links    []Uplink `json:"links"`
	Interval int      `json:"interval"`
	Down     int      `json:"down"`
	Up       int      `json:"up"`
	Delay    int      `json:"delay"`
	NAT      bool     `json:"nat"`
}
type Uplink struct {
	Device   string `json:"device"`
	Source   string `json:"source"`
	Gateway  string `json:"gateway"`
	Priority int    `json:"priority"`
	Targets  string `json:"targets"`
}

func (z *ZoneConfig) WAN() *MultiWAN {
	if z == nil {
		return nil
	}
	return z.MultiWAN
}
func (m *MultiWAN) Equal(other *MultiWAN) bool {
	return m == other || m != nil && other != nil && m.Interval == other.Interval && m.Down == other.Down && m.Up == other.Up && m.Delay == other.Delay && m.NAT == other.NAT && slices.Equal(m.Links, other.Links)
}
func (l Uplink) Family() int {
	if strings.Contains(l.Source, ":") {
		return 6
	}
	return 4
}
func (m *MultiWAN) Validate(z *ZoneConfig) error {
	if m == nil {
		return nil
	}
	if !z.Enabled || len(m.Links) < 2 || len(m.Links) > 8 || m.Interval < 3 || m.Interval > 300 || m.Down < 2 || m.Down > 20 || m.Up < 2 || m.Up > 20 || m.Delay < 1 || m.Delay > 900 {
		return errors.New("Multi-WAN requires active zones, 2-8 uplinks, interval 3-300s, thresholds 2-20 and delay 1-900s")
	}
	var devices []string
	for _, g := range z.Groups {
		if g.Name == "WAN" {
			devices = g.Interfaces
		}
	}
	counts := map[int]int{}
	for i, l := range m.Links {
		src, err := netip.ParseAddr(l.Source)
		gw, e := netip.ParseAddr(l.Gateway)
		if !slices.Contains(devices, l.Device) || l.Priority < 1 || l.Priority > 999 || err != nil || e != nil || src.String() != l.Source || gw.String() != l.Gateway || !src.IsGlobalUnicast() || src.Is4In6() || gw.Is4In6() || src.Zone() != "" || gw.Zone() != "" || src == gw || src.BitLen() != gw.BitLen() || !(gw.IsGlobalUnicast() || gw.Is6() && gw.IsLinkLocalUnicast()) {
			return errors.New("invalid WAN device, source IP, gateway or priority")
		}
		counts[l.Family()]++
		for _, other := range m.Links[:i] {
			if other.Family() == l.Family() && (other.Priority == l.Priority || other.Device == l.Device || other.Source == l.Source || other.Source == l.Gateway || l.Source == other.Gateway) {
				return errors.New("use unique WAN devices, sources and priorities per IP family")
			}
		}
		if len(l.Targets) > 240 {
			return errors.New("too many health targets")
		}
		targets := strings.Split(l.Targets, ",")
		if len(targets) < 2 || len(targets) > 5 {
			return errors.New("set 2-5 TCP health targets")
		}
		for j, t := range targets {
			a, err := netip.ParseAddr(t)
			if err != nil || a.String() != t || a.Zone() != "" || a.Is4In6() || !a.IsGlobalUnicast() || a.BitLen() != src.BitLen() || slices.Contains(targets[:j], t) || slices.ContainsFunc(m.Links, func(u Uplink) bool { return u.Source == t }) {
				return errors.New("use distinct unicast probe addresses in the WAN address family")
			}
		}
	}
	if counts[4] == 1 || counts[6] == 1 || m.NAT && counts[4] == 0 {
		return errors.New("configure at least two WANs per enabled family. Masquerade requires IPv4")
	}
	return nil
}
