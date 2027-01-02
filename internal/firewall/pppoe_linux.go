package firewall

import (
	"net"

	"firewall404/internal/network"
	nl "github.com/vishvananda/netlink"
)

func pppAddress(name string) (string, string) {
	link, err := nl.LinkByName(name)
	if err != nil || link.Attrs().Flags&net.FlagPointToPoint == 0 {
		return "", ""
	}
	addresses, err := nl.AddrList(link, nl.FAMILY_V4)
	if err != nil || len(addresses) == 0 {
		return "", ""
	}
	a := addresses[0]
	peer := ""
	if a.Peer != nil {
		peer = a.Peer.IP.String()
	}
	return a.IPNet.String(), peer
}

func pppDefault(u network.Uplink) bool {
	l, err := nl.LinkByName(u.Device)
	if err != nil {
		return false
	}
	routes, err := nl.RouteList(l, nl.FAMILY_V4)
	if err != nil {
		return false
	}
	for _, r := range routes {
		if (r.Dst == nil || r.Dst.String() == "0.0.0.0/0") && r.Priority == u.Metric {
			return true
		}
	}
	return false
}

// Never cycle the parent or overwrite a MAC changed by another manager.
func pppMAC(p uplink, start bool) error {
	u := p.Profile
	if u.Clone == "" {
		return nil
	}
	l, err := nl.LinkByName(u.Parent)
	if err != nil {
		return occupied
	}
	from, to := p.MAC, u.Clone
	if !start {
		from, to = to, from
	}
	current := l.Attrs().HardwareAddr.String()
	if current == to {
		return nil
	}
	addr, err := net.ParseMAC(to)
	if current != from || err != nil || nl.LinkSetHardwareAddr(l, addr) != nil {
		return occupied
	}
	return nil
}
