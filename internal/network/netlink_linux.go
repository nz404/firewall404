package network

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const marker = "firewall404-managed"

func exists(path string) bool { _, err := os.Stat(path); return err == nil }
func managers() []string {
	var list []string
	for _, m := range []struct{ name, pattern string }{
		{"ifupdown", "/etc/network/interfaces"}, {"ifupdown", "/etc/network/interfaces.d/*"},
		{"netplan", "/etc/netplan/*.yaml"}, {"netplan", "/run/netplan/*.yaml"},
		{"NetworkManager", "/run/NetworkManager"}, {"systemd-networkd", "/run/systemd/netif/links/*"},
	} {
		paths, _ := filepath.Glob(m.pattern)
		if len(paths) > 0 && !slices.Contains(list, m.name) {
			list = append(list, m.name)
		}
	}
	return list
}
func owner(l nl.Link, managers []string) string {
	a := l.Attrs()
	if a.Alias == marker && (l.Type() == "bridge" || l.Type() == "vlan") {
		return "Firewall 404"
	}
	if a.Flags&net.FlagLoopback != 0 {
		return "kernel"
	}
	for _, p := range []string{"docker", "br-", "veth", "cni", "flannel", "podman"} {
		if strings.HasPrefix(a.Name, p) {
			return "Docker / containers"
		}
	}
	if slices.Contains([]string{"wireguard", "tuntap", "tun", "xfrm", "ipip", "gre", "vti", "sit", "ip6tnl"}, l.Type()) {
		return "VPN / tunnel"
	}
	for _, p := range []string{"wg", "tun", "tap", "tailscale", "zt", "vpn", "ppp", "ipsec"} {
		if strings.HasPrefix(a.Name, p) {
			return "VPN / tunnel"
		}
	}
	id := strconv.Itoa(a.Index)
	if exists("/run/NetworkManager/devices/" + id) {
		return "NetworkManager"
	}
	if exists("/run/systemd/netif/links/" + id) {
		return "systemd-networkd / netplan"
	}
	// Configuration files can use wildcard matches. Default to read-only on ambiguity.
	if len(managers) > 0 {
		return strings.Join(managers, " / ")
	}
	return "external"
}

func Neighbors() ([]Neighbor, bool) {
	rows, err := nl.NeighList(0, nl.FAMILY_ALL)
	if err != nil {
		return nil, false
	}
	names := map[int]string{unix.NUD_INCOMPLETE: "INCOMPLETE", unix.NUD_REACHABLE: "REACHABLE", unix.NUD_STALE: "STALE", unix.NUD_DELAY: "DELAY", unix.NUD_PROBE: "PROBE", unix.NUD_FAILED: "FAILED", unix.NUD_PERMANENT: "PERMANENT", unix.NUD_NOARP: "NOARP"}
	out := []Neighbor{}
	for _, n := range rows {
		if n.IP == nil || n.Family != unix.AF_INET && n.Family != unix.AF_INET6 {
			continue
		}
		if len(out) >= 256 {
			return out, true
		}
		out = append(out, Neighbor{n.LinkIndex, n.IP.String(), n.HardwareAddr.String(), names[n.State]})
	}
	return out, false
}

func Read() (View, error) {
	v := View{Managers: managers(), Links: []Link{}, Addresses: []Item{}, Routes: []Item{}}
	links, err := nl.LinkList()
	if err != nil {
		return v, err
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	for _, l := range links {
		a := l.Attrs()
		row := Link{Name: a.Name, Type: l.Type(), Index: a.Index, Master: a.MasterIndex, MAC: a.HardwareAddr.String(), Status: a.OperState.String(), Up: a.Flags&net.FlagUp != 0, MTU: a.MTU, Owner: owner(l, v.Managers)}
		if vl, ok := l.(*nl.Vlan); ok {
			row.Parent = names[a.ParentIndex]
			row.VLAN = vl.VlanId
		}
		if t := a.Statistics; t != nil {
			row.RX = t.RxBytes
			row.TX = t.TxBytes
			row.RXPackets = t.RxPackets
			row.TXPackets = t.TxPackets
		}
		v.Links = append(v.Links, row)
	}
	routes, err := nl.RouteListFiltered(nl.FAMILY_ALL, &nl.Route{Table: unix.RT_TABLE_UNSPEC}, nl.RT_FILTER_TABLE)
	if err != nil {
		return v, err
	}
	dhcp := map[string]bool{}
	for _, r := range routes {
		dst := "0.0.0.0/0"
		if r.Family == nl.FAMILY_V6 {
			dst = "::/0"
		} else if r.Family != nl.FAMILY_V4 {
			continue
		}
		if r.Dst != nil {
			dst = r.Dst.String()
		}
		s := Step{Kind: "route", Name: names[r.LinkIndex], CIDR: dst, Metric: r.Priority}
		if len(r.Gw) != 0 {
			s.Gateway = r.Gw.String()
		}
		origin := fmt.Sprintf("proto %d", r.Protocol)
		switch r.Protocol {
		case unix.RTPROT_STATIC:
			origin = "static"
		case unix.RTPROT_BOOT:
			origin = "static (boot)"
			s.Boot = true
		case unix.RTPROT_KERNEL:
			origin = "kernel"
		case unix.RTPROT_RA:
			origin = "RA"
		case unix.RTPROT_DHCP:
			origin = "DHCP"
			dhcp[s.Name+"/"+r.Src.String()] = true
		}
		locked := (origin != "static" && !s.Boot) || r.Table != unix.RT_TABLE_MAIN || r.Type != unix.RTN_UNICAST || len(r.MultiPath) != 0 || len(r.Src) != 0 || r.Encap != nil || r.Via != nil || r.MTU != 0 || r.Tos != 0 || r.Flags&unix.RTNH_F_ONLINK != 0 || s.Validate() != nil
		v.Routes = append(v.Routes, Item{s, origin, r.Table, locked})
	}
	addrs, err := nl.AddrList(nil, nl.FAMILY_ALL)
	if err != nil {
		return v, err
	}
	for _, a := range addrs {
		s := Step{Kind: "address", Name: names[a.LinkIndex], CIDR: a.IPNet.String()}
		origin := "static"
		if dhcp[s.Name+"/"+a.IP.String()] || leased(a.LinkIndex, a.IP.String()) {
			origin = "DHCP"
		} else if a.Flags&unix.IFA_F_PERMANENT == 0 {
			origin = "dynamic (DHCP / SLAAC)"
		}
		locked := origin != "static" || a.Peer != nil || a.Label != "" && a.Label != s.Name || s.Validate() != nil
		v.Addresses = append(v.Addresses, Item{s, origin, 0, locked})
	}
	return v, nil
}

func leased(index int, ip string) bool {
	data, err := os.ReadFile("/run/systemd/netif/leases/" + strconv.Itoa(index))
	return err == nil && slices.Contains(strings.Split(string(data), "\n"), "ADDRESS="+ip)
}

// Resolve names again on each operation. Interface indexes change after reboot.
func execute(s Step) error {
	if err := s.Validate(); err != nil {
		return err
	}
	l, err := nl.LinkByName(s.Name)
	var missing nl.LinkNotFoundError
	if err != nil && !errors.As(err, &missing) {
		return err
	}
	if s.Kind == "vlan" || s.Kind == "bridge" {
		if err == nil {
			if l.Type() != s.Kind || l.Attrs().Alias != marker {
				return errors.New("device ownership mismatch")
			}
			if s.Kind == "vlan" {
				parent, e := nl.LinkByName(s.Parent)
				if e != nil || l.Attrs().ParentIndex != parent.Attrs().Index || l.(*nl.Vlan).VlanId != s.VLAN {
					return invalid
				}
			}
			if s.Remove {
				return nl.LinkDel(l)
			}
			return nil
		}
		if s.Remove {
			return nil
		}
		a := nl.NewLinkAttrs()
		a.Name = s.Name
		a.Alias = marker
		if s.Kind == "bridge" {
			return addManaged(&nl.Bridge{LinkAttrs: a})
		}
		parent, e := nl.LinkByName(s.Parent)
		if e != nil {
			return e
		}
		a.ParentIndex = parent.Attrs().Index
		return addManaged(&nl.Vlan{LinkAttrs: a, VlanId: s.VLAN})
	}
	if err != nil {
		if s.Remove {
			return nil
		}
		return err
	}
	switch s.Kind {
	case "mtu":
		if l.Attrs().MTU != s.MTU {
			return nl.LinkSetMTU(l, s.MTU)
		}
	case "link":
		if (l.Attrs().Flags&net.FlagUp != 0) == s.Up {
			return nil
		}
		if s.Up {
			return nl.LinkSetUp(l)
		}
		return nl.LinkSetDown(l)
	case "address", "route":
		v, e := Read()
		if e != nil {
			return e
		}
		actual, e := v.before(s)
		if e != nil || actual == s {
			return e
		}
		if s.Kind == "address" {
			addr, e := nl.ParseAddr(s.CIDR)
			if e != nil {
				return e
			}
			if s.Remove {
				return nl.AddrDel(l, addr)
			}
			return nl.AddrAdd(l, addr)
		}
		_, dst, e := net.ParseCIDR(s.CIDR)
		if e != nil {
			return e
		}
		r := &nl.Route{LinkIndex: l.Attrs().Index, Dst: dst, Gw: net.ParseIP(s.Gateway), Priority: s.Metric, Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_STATIC, Type: unix.RTN_UNICAST}
		if s.Boot {
			r.Protocol = unix.RTPROT_BOOT
		}
		if r.Gw == nil && dst.IP.To4() != nil {
			r.Scope = nl.SCOPE_LINK
		}
		if s.Remove {
			return nl.RouteDel(r)
		}
		return nl.RouteAdd(r)
	}
	return nil
}

// Some kernels ignore IFLA_IFALIAS on creation. Only mark the device
// returned by an exclusive successful add, never an existing link.
func addManaged(link nl.Link) error {
	if err := nl.LinkAdd(link); err != nil {
		return err
	}
	a := link.Attrs()
	if a.Index <= 0 {
		return errors.New("missing new interface index")
	}
	created, err := nl.LinkByIndex(a.Index)
	if err != nil {
		return err
	}
	if created.Type() != link.Type() || created.Attrs().Name != a.Name ||
		created.Attrs().ParentIndex != a.ParentIndex || created.Attrs().Alias != "" && created.Attrs().Alias != marker {
		return errors.New("new interface identity changed")
	}
	if created.Attrs().Alias == marker {
		return nil
	}
	return nl.LinkSetAlias(created, marker)
}

func Run(steps []Step, recovery bool) error {
	var result error
	for _, s := range steps {
		if err := execute(s); err != nil {
			result = errors.Join(result, fmt.Errorf("%s %s: %w", s.Kind, s.Name, err))
			if !recovery {
				break
			}
		}
	}
	return result
}

func Replay(saved []Entry) error {
	if len(saved) == 0 {
		return nil
	}
	v, err := Read()
	if err != nil {
		return err
	}
	for _, e := range saved {
		if l, ok := v.link(e.Target.Name); ok {
			if e.MAC != "" && l.MAC != e.MAC || !e.Override && l.Owner != "Firewall 404" {
				return errors.New("managed interface identity changed")
			}
		}
	}
	return Run(Desired(saved), true)
}

func Verify(steps []Step) error {
	if len(steps) == 0 {
		return nil
	}
	v, err := Read()
	if err != nil {
		return err
	}
	for _, s := range steps {
		got, err := v.before(s)
		if err != nil || got != s {
			return fmt.Errorf("network state changed on %s", s.Name)
		}
	}
	return nil
}
