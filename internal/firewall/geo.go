package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

const geoTable = "inet firewall404_geoip"
const geoOwner = "fw404-geoip-v1"

// Build into the same nft transaction as the zone policy. Alternate names to
// avoid merging intervals with the previous generation during validation.
func (k *Kernel) geoScript(inv inventory, z *policy.ZoneConfig) (string, error) {
	g := z.Geo()
	var b strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	prefix := "geo_a_"
	if items := inv[geoTable]; len(items) > 0 {
		var handle uint64
		ours, clean := false, true
		for _, it := range items {
			switch it.kind {
			case "table":
				handle = it.Handle
			case "rule":
				if it.Comment == geoOwner {
					ours = true
				} else {
					clean = false
				}
			case "chain":
				if !slices.Contains([]string{"input", "forward", "output"}, it.Name) {
					clean = false
				}
			case "set":
				if it.Name == "geo_a_ip" {
					prefix = "geo_b_"
				}
				if !slices.Contains([]string{"geo_a_ip", "geo_a_ip6", "geo_b_ip", "geo_b_ip6"}, it.Name) {
					clean = false
				}
			default:
				clean = false
			}
		}
		if !ours && g == nil {
			return "", nil
		}
		if !ours || !clean || handle == 0 {
			return "", foreign(geoTable)
		}
		line("delete table inet handle %d", handle)
	}
	if g == nil {
		return b.String(), nil
	}
	if err := g.Validate(z); err != nil {
		return "", err
	}
	entries, err := g.Ranges()
	if err != nil {
		return "", err
	}
	var links []string
	for _, group := range z.Groups {
		if group.Name == g.Zone {
			for _, dev := range group.Interfaces {
				links = append(links, strconv.Quote(dev))
			}
		}
	}
	if len(links) == 0 {
		return "", errors.New("GeoIP zone missing")
	}
	hook, iface, field := "input", "iifname", "saddr"
	if g.Direction == "out" {
		hook, iface, field = "output", "oifname", "daddr"
	}
	// Allow only the remote endpoint. Exempting both ends would bypass all
	// incoming traffic to an allowlisted gateway or outgoing LAN traffic.
	safe := []string{g.Admin, "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
	if k.Panel.Proxy.IsValid() {
		safe = append(safe, k.Panel.Proxy.String())
	}
	if k.Panel.Allow != "" {
		list, err := panel.Parse(k.Panel.Allow)
		if err != nil {
			return "", err
		}
		for _, p := range list {
			safe = append(safe, p.String())
		}
	}
	if z.Protection != nil {
		for _, v := range z.Protection.Allow {
			if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
				safe = append(safe, a.Unmap().String())
			}
		}
	}
	slices.Sort(safe)
	safe = slices.Compact(safe)
	line("create table %s", geoTable)
	for _, family := range []string{"ip", "ip6"} {
		name := prefix + family
		typ := "ipv4_addr"
		if family == "ip6" {
			typ = "ipv6_addr"
		}
		line("create set %s %s { type %s; flags interval; auto-merge; }", geoTable, name, typ)
		var values []string
		for _, v := range entries {
			if strings.Contains(v, ":") == (family == "ip6") {
				values = append(values, v)
			}
		}
		for batch := range slices.Chunk(values, 512) {
			line("add element %s %s { %s }", geoTable, name, strings.Join(batch, ", "))
		}
	}
	for _, chain := range []string{hook, "forward"} {
		line("create chain %s %s { type filter hook %s priority -7; policy accept; }", geoTable, chain, chain)
		rule := func(expr string) { line("add rule %s %s %s comment %q", geoTable, chain, expr, geoOwner) }
		rule("ct state established,related return")
		rule("icmpv6 type { 1, 2, 3, 4, 130, 131, 132, 133, 134, 135, 136, 143 } return")
		rule("udp sport { 67, 68, 546, 547 } udp dport { 67, 68, 546, 547 } return")
		for _, port := range append([]int{22, k.Panel.Port}, k.Ports...) {
			if port > 0 && port <= 65535 {
				rule(fmt.Sprintf("tcp dport %d return", port))
			}
		}
		for _, v := range safe {
			family := "ip"
			if strings.Contains(v, ":") {
				family = "ip6"
			}
			rule(family + " " + field + " " + v + " return")
		}
		for _, family := range []string{"ip", "ip6"} {
			rule(fmt.Sprintf("ct state new %s { %s } %s %s @%s counter drop", iface, strings.Join(links, ", "), family, field, prefix+family))
		}
	}
	return b.String(), nil
}

// The revision proof includes the complete dataset. Avoid returning megabytes
// of IP ranges to the browser during a review.
func geoPreview(script string, g *policy.GeoIP) string {
	if g == nil {
		return script
	}
	var b strings.Builder
	fmt.Fprintf(&b, "DB-IP Lite %s · %s · %d ranges · SHA256 %s\n", g.Month, g.Countries, g.Count, g.Digest)
	for line := range strings.SplitAfterSeq(script, "\n") {
		if !strings.HasPrefix(line, "add element "+geoTable+" ") {
			b.WriteString(line)
		}
	}
	return b.String()
}
