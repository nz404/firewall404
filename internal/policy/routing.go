package policy

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// Prefix lists are comma-separated canonical IPv4 CIDRs. There is no CLI
// fragment, wildcard, implicit "le 32" or implicit redistribution.
type Routing struct {
	RouterID string     `json:"routerID"`
	ASN      uint32     `json:"asn,omitempty"`
	Peers    []BGPPeer  `json:"peers,omitempty"`
	Areas    []OSPFArea `json:"areas,omitempty"`
}
type BGPPeer struct {
	Device   string `json:"device"`
	Address  string `json:"address"`
	RemoteAS uint32 `json:"remoteAS"`
	Import   string `json:"import"`
	Export   string `json:"export,omitempty"`
}
type OSPFArea struct {
	Device   string `json:"device"`
	Network  string `json:"network"`
	Area     string `json:"area"`
	Passive  bool   `json:"passive,omitempty"`
	Neighbor string `json:"neighbor,omitempty"`
}

func (z *ZoneConfig) FRR() *Routing {
	if z == nil {
		return nil
	}
	return z.Routing
}
func (r *Routing) Equal(o *Routing) bool {
	return r == o || r != nil && o != nil && r.RouterID == o.RouterID && r.ASN == o.ASN && slices.Equal(r.Peers, o.Peers) && slices.Equal(r.Areas, o.Areas)
}
func (r *Routing) Uses(name string) bool {
	return r != nil && (slices.ContainsFunc(r.Peers, func(p BGPPeer) bool { return p.Device == name }) || slices.ContainsFunc(r.Areas, func(a OSPFArea) bool { return a.Device == name }))
}
func ipv4Host(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && a.As4()[0] != 0 && a.As4()[0] < 224
}
func exactPrefixes(s string) bool {
	parts := strings.Split(s, ",")
	if len(parts) > 32 {
		return false
	}
	used := map[string]bool{}
	for _, v := range parts {
		p, err := netip.ParsePrefix(v)
		if err != nil || !p.Addr().Is4() || p.Masked().String() != v || p.Bits() == 0 || !ipv4Host(p.Addr().String()) || used[v] {
			return false
		}
		used[v] = true
	}
	return true
}
func validASN(n uint32) bool { return n != 0 && n != 23456 && n != 65535 && n != 4294967295 }

func (r *Routing) Validate(z *ZoneConfig) error {
	if r == nil {
		return nil
	}
	if !z.Enabled || !ipv4Host(r.RouterID) || len(r.Peers)+len(r.Areas) == 0 || len(r.Peers) > 16 || len(r.Areas) > 16 {
		return errors.New("routing requires active zones, a unicast IPv4 router ID and up to 16 peers and 16 OSPF networks")
	}
	if len(r.Peers) > 0 && !validASN(r.ASN) || len(r.Peers) == 0 && r.ASN != 0 {
		return errors.New("supply a valid local AS only for BGP")
	}
	devices := map[string]bool{}
	for _, g := range z.Groups {
		for _, n := range g.Interfaces {
			devices[n] = true
		}
	}
	used := map[string]bool{}
	for _, p := range r.Peers {
		if !devices[p.Device] || !ipv4Host(p.Address) || used[p.Address] || p.Address == r.RouterID || !validASN(p.RemoteAS) {
			return errors.New("invalid BGP interface, neighbor or remote AS")
		}
		if !exactPrefixes(p.Import) || p.Export != "" && !exactPrefixes(p.Export) {
			return errors.New("BGP needs explicit exact IPv4 import prefixes. Export defaults to deny. Default routes are excluded")
		}
		used[p.Address] = true
	}
	nets := map[string]bool{}
	for _, a := range r.Areas {
		id, err := netip.ParseAddr(a.Area)
		if !devices[a.Device] || nets[a.Device] || nets[a.Network] || err != nil || !id.Is4() || !exactPrefixes(a.Network) || strings.Contains(a.Network, ",") {
			return errors.New("OSPF requires a unique interface, connected IPv4 prefix and dotted area ID")
		}
		nets[a.Device] = true
		nets[a.Network] = true
		if a.Neighbor != "" && (a.Passive || !ipv4Host(a.Neighbor) || !netip.MustParsePrefix(a.Network).Contains(netip.MustParseAddr(a.Neighbor))) {
			return errors.New("OSPF static neighbor must be on an active network")
		}
	}
	return nil
}
