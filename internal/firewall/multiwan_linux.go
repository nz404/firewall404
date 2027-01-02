package firewall

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"firewall404/internal/policy"
	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	wanProtocol = 204
	wanBase     = 40400
	wanDefault  = 40408
	wanPref     = 32000
)

// Only configured literal addresses on TCP 443. Bind both the device and
// source and use the dedicated table even when testing an inactive WAN.
func probeWAN(c *policy.MultiWAN, ch chan []int) {
	counts := make([]int, len(c.Links))
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i, l := range c.Links {
		for _, target := range strings.Split(l.Targets, ",") {
			wg.Add(1)
			go func() {
				defer wg.Done()
				d := net.Dialer{Timeout: 1500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(l.Source)}, Control: func(_, _ string, raw syscall.RawConn) error {
					var err error
					if e := raw.Control(func(fd uintptr) {
						err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, l.Device)
						if err == nil {
							err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(wanMark(l.Device)))
						}
					}); e != nil {
						return e
					}
					return err
				}}
				conn, err := d.Dial("tcp", net.JoinHostPort(target, "443"))
				if err == nil {
					conn.Close()
					mu.Lock()
					counts[i]++
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	ch <- counts
}

func wanRules(c *policy.MultiWAN, f int) []nl.Rule {
	if c == nil {
		return nil
	}
	family := nl.FAMILY_V4
	bits := 32
	if f == 6 {
		family = nl.FAMILY_V6
		bits = 128
	}
	makeRule := func(priority, table int) nl.Rule {
		r := nl.NewRule()
		r.Priority = priority
		r.Table = table
		r.Family = family
		r.Protocol = wanProtocol
		return *r
	}
	var rules []nl.Rule
	mask := uint32(0xffffffff)
	for i, l := range c.Links {
		if l.Family() != f {
			continue
		}
		if len(rules) == 0 {
			r := makeRule(wanPref, unix.RT_TABLE_MAIN)
			r.SuppressPrefixlen = 0
			rules = append(rules, r)
		}
		mark := makeRule(wanPref+1+i, wanBase+i)
		mark.Mark = wanMark(l.Device)
		mark.Mask = &mask
		src := makeRule(wanPref+10+i, wanBase+i)
		src.Src = &net.IPNet{IP: netip.MustParseAddr(l.Source).AsSlice(), Mask: net.CIDRMask(bits, bits)}
		rules = append(rules, mark, src)
	}
	if len(rules) > 0 {
		r := makeRule(wanPref+20, wanDefault)
		r.Mask = &mask
		rules = append(rules, r)
	}
	return rules
}

func sameWANRule(a, b nl.Rule) bool {
	return a.Family == b.Family && a.Protocol == b.Protocol && a.Priority == b.Priority && a.Table == b.Table && a.Mark == b.Mark &&
		(a.Mask == nil && b.Mask == nil || a.Mask != nil && b.Mask != nil && *a.Mask == *b.Mask) && a.Src.String() == b.Src.String() && a.SuppressPrefixlen == b.SuppressPrefixlen && a.Dst == nil && a.IifName == "" && a.OifName == "" && !a.Invert && a.UIDRange == nil && a.IPProto == 0 && a.Dport == nil && a.Sport == nil && a.Tos == 0 && a.TunID == 0
}
func hasWANRule(list []nl.Rule, r nl.Rule) bool {
	return slices.ContainsFunc(list, func(other nl.Rule) bool { return sameWANRule(r, other) })
}
func wanRoute(l policy.Uplink, table int) (nl.Route, error) {
	link, err := nl.LinkByName(l.Device)
	if err != nil {
		return nl.Route{}, err
	}
	if link.Attrs().Flags&net.FlagUp == 0 || link.Attrs().OperState == nl.OperDown || link.Attrs().OperState == nl.OperLowerLayerDown {
		return nl.Route{}, fmt.Errorf("%s is down", l.Device)
	}
	if link.Attrs().Flags&net.FlagLoopback != 0 {
		return nl.Route{}, errors.New("loopback WAN is not supported")
	}
	src, gw := netip.MustParseAddr(l.Source), netip.MustParseAddr(l.Gateway)
	addrs, err := nl.AddrList(link, nl.FAMILY_ALL)
	if err != nil {
		return nl.Route{}, err
	}
	valid := false
	for _, a := range addrs {
		if a.IP.Equal(net.IP(src.AsSlice())) && (a.Contains(gw.AsSlice()) || gw.IsLinkLocalUnicast() || link.Attrs().Flags&net.FlagPointToPoint != 0 && a.Peer != nil && a.Peer.IP.Equal(gw.AsSlice())) && a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) == 0 {
			valid = true
		}
	}
	if !valid {
		return nl.Route{}, fmt.Errorf("%s needs its configured source address and an on-link gateway", l.Device)
	}
	return nl.Route{Table: table, Protocol: wanProtocol, Priority: 404, LinkIndex: link.Attrs().Index, Src: src.AsSlice(), Gw: gw.AsSlice()}, nil
}
func ownedWANRoute(r nl.Route, known []*policy.MultiWAN, f int) bool {
	if r.Protocol != wanProtocol || r.Priority != 404 || len(r.MultiPath) > 0 || r.Type != unix.RTN_UNICAST {
		return false
	}
	if r.Dst != nil {
		if n, _ := r.Dst.Mask.Size(); n != 0 {
			return false
		}
	}
	for _, c := range known {
		if c == nil {
			continue
		}
		for i, l := range c.Links {
			if l.Family() == f && (r.Table == wanBase+i || r.Table == wanDefault) && r.Gw.Equal(net.ParseIP(l.Gateway)) && r.Src.Equal(net.ParseIP(l.Source)) {
				return true
			}
		}
	}
	return false
}

// Inventory both families before any write. Never flush a table or replace a
// foreign object. Rollback recognizes stable and journaled trial selectors.
func syncWAN(c *policy.MultiWAN, active map[int]string, known []*policy.MultiWAN, dry, strict bool) error {
	var removeRules, addRules []nl.Rule
	var removeRoutes, addRoutes, replaceRoutes []nl.Route
	for _, f := range []int{4, 6} {
		want := wanRules(c, f)
		var owned []nl.Rule
		for _, old := range known {
			owned = append(owned, wanRules(old, f)...)
		}
		if len(want) == 0 && len(owned) == 0 {
			continue
		}
		family := nl.FAMILY_V4
		if f == 6 {
			family = nl.FAMILY_V6
		}
		rules, err := nl.RuleList(family)
		if err != nil {
			return err
		}
		for _, r := range rules {
			reserved := r.Priority >= wanPref && r.Priority <= wanPref+20 || r.Table >= wanBase && r.Table <= wanDefault
			if !reserved {
				continue
			}
			if !hasWANRule(owned, r) {
				if len(want) == 0 {
					continue
				}
				return fmt.Errorf("external IPv%d policy rule at priority %d table %d", f, r.Priority, r.Table)
			}
			if !hasWANRule(want, r) {
				removeRules = append(removeRules, r)
			}
		}
		for _, r := range want {
			if !hasWANRule(rules, r) {
				addRules = append(addRules, r)
			}
		}
		desired := map[int]nl.Route{}
		if c != nil {
			for i, l := range c.Links {
				if l.Family() != f {
					continue
				}
				r, err := wanRoute(l, wanBase+i)
				if err != nil {
					if strict {
						return err
					}
					continue
				}
				desired[r.Table] = r
				if active[f] == l.Device {
					r.Table = wanDefault
					desired[wanDefault] = r
				}
			}
		}
		routes, err := nl.RouteListFiltered(family, &nl.Route{}, nl.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, r := range routes {
			if r.Table < wanBase || r.Table > wanDefault {
				continue
			}
			if !ownedWANRoute(r, known, f) {
				if len(want) == 0 {
					continue
				}
				return fmt.Errorf("external IPv%d route in table %d", f, r.Table)
			}
			d, ok := desired[r.Table]
			delete(desired, r.Table)
			if !ok {
				removeRoutes = append(removeRoutes, r)
				continue
			}
			if r.LinkIndex != d.LinkIndex || !r.Gw.Equal(d.Gw) || !r.Src.Equal(d.Src) {
				replaceRoutes = append(replaceRoutes, d)
			}
		}
		for _, r := range desired {
			addRoutes = append(addRoutes, r)
		}
	}
	if dry {
		return nil
	}
	for _, r := range removeRules {
		if err := nl.RuleDel(&r); err != nil {
			return fmt.Errorf("remove WAN selector: %w", err)
		}
	}
	for _, r := range removeRoutes {
		if err := nl.RouteDel(&r); err != nil {
			return fmt.Errorf("remove WAN route: %w", err)
		}
	}
	for _, r := range addRoutes {
		if err := nl.RouteAdd(&r); err != nil {
			return fmt.Errorf("add WAN route %d: %w", r.Table, err)
		}
	}
	for _, r := range replaceRoutes {
		if err := nl.RouteReplace(&r); err != nil {
			return fmt.Errorf("replace WAN route: %w", err)
		}
	}
	for _, r := range addRules {
		if err := nl.RuleAdd(&r); err != nil {
			return fmt.Errorf("add WAN selector: %w", err)
		}
	}
	return nil
}
