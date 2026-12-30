package policy

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

type WGServer struct {
	Key      string   `json:"key"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Port     int      `json:"port"`
	Endpoint string   `json:"endpoint"`
	IPv4     string   `json:"ipv4,omitempty"`
	IPv6     string   `json:"ipv6,omitempty"`
	Peers    []WGPeer `json:"peers,omitempty"`
}
type WGPeer struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	IPv4    string `json:"ipv4,omitempty"`
	IPv6    string `json:"ipv6,omitempty"`
	Routes  string `json:"routes,omitempty"`
}

func (z *ZoneConfig) Tunnels() []WGServer {
	if z == nil {
		return nil
	}
	return z.WireGuard
}
func (s WGServer) Equal(b WGServer) bool {
	return s.Key == b.Key && s.Name == b.Name && s.Enabled == b.Enabled && s.Port == b.Port && s.Endpoint == b.Endpoint && s.IPv4 == b.IPv4 && s.IPv6 == b.IPv6 && slices.Equal(s.Peers, b.Peers)
}

var wgName = regexp.MustCompile("^wg404[a-z0-9_-]{1,10}$")
var peerName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,47}$")

func wgEndpoint(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == ""
	}
	if len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !dnsLabel.MatchString(l) {
			return false
		}
	}
	return true
}
func validHost(p netip.Prefix, a netip.Addr) bool {
	if !p.Contains(a) || a.Zone() != "" || a == p.Masked().Addr() {
		return false
	}
	return !a.Is4() || p.Contains(a.Next())
}
func (z *ZoneConfig) validateWG() error {
	if len(z.WireGuard) == 0 {
		return nil
	}
	var vpn []string
	for _, g := range z.Groups {
		if g.Name == "VPN" {
			vpn = g.Interfaces
		}
	}
	if len(vpn) != len(z.WireGuard) || len(vpn) > 8 || !z.Enabled {
		return errors.New("WireGuard requires active zones and an exclusive VPN zone (1-8 servers)")
	}
	keys, names, ports := map[string]bool{}, map[string]bool{}, map[int]bool{}
	addKey := func(k string) bool {
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != k || keys[k] {
			return false
		}
		keys[k] = true
		return true
	}
	var nets []netip.Prefix
	for _, s := range z.WireGuard {
		if !addKey(s.Key) || !wgName.MatchString(s.Name) || names[s.Name] || !slices.Contains(vpn, s.Name) || s.Port < 1024 || s.Port > 65535 || ports[s.Port] || !wgEndpoint(s.Endpoint) || len(s.Peers) > 64 || s.IPv4+s.IPv6 == "" {
			return errors.New("invalid WireGuard server, key, endpoint or duplicate port/interface")
		}
		names[s.Name] = true
		ports[s.Port] = true
		var sub [2]netip.Prefix
		seen := map[netip.Addr]bool{}
		for i, c := range []string{s.IPv4, s.IPv6} {
			if c == "" {
				continue
			}
			p, err := netip.ParsePrefix(c)
			if err != nil || p.Addr().Is4() != (i == 0) || !p.Addr().IsPrivate() || p.Addr().Is4In6() || !validHost(p, p.Addr()) || i == 0 && (p.Bits() < 24 || p.Bits() > 30) || i == 1 && (p.Bits() < 64 || p.Bits() > 126) {
				return errors.New("use private IPv4 /24 to /30 or ULA /64 to /126 with a host address")
			}
			for _, n := range nets {
				if p.Overlaps(n) {
					return errors.New("overlapping WireGuard networks")
				}
			}
			nets = append(nets, p)
			sub[i] = p
			seen[p.Addr()] = true
		}
		labels := map[string]bool{}
		for _, p := range s.Peers {
			if !addKey(p.Key) || !peerName.MatchString(p.Name) || labels[p.Name] || p.IPv4+p.IPv6 == "" || len(p.Routes) > 512 || strings.ContainsAny(p.Routes, "\r\n\t") {
				return errors.New("invalid WireGuard peer, key or duplicate name")
			}
			labels[p.Name] = true
			for i, v := range []string{p.IPv4, p.IPv6} {
				if v == "" {
					continue
				}
				a, err := netip.ParseAddr(v)
				if err != nil || !validHost(sub[i], a) || seen[a] {
					return errors.New("use unique peer addresses inside the tunnel subnet")
				}
				seen[a] = true
			}
			if p.Routes != "" {
				for _, route := range strings.Split(p.Routes, ",") {
					n, err := netip.ParsePrefix(strings.TrimSpace(route))
					if err != nil || n != n.Masked() || n.Addr().Is4In6() || n.Addr().Is4() && p.IPv4 == "" || n.Addr().Is6() && p.IPv6 == "" {
						return errors.New("invalid client route or missing peer address")
					}
				}
			}
		}
	}
	return nil
}
