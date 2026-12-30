package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"firewall404/internal/identity"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

const zoneTable = "firewall404_zones"

// A separate hook enforces denials even when an earlier rule in a shared
// iptables chain accepts. An accept here still traverses the regular filters.
func (mode logMode) zoneFilter(z *policy.ZoneConfig, family string) chains {
	var rows chains
	devices := map[string]string{}
	for _, g := range z.Groups {
		list := make([]string, 0, len(g.Interfaces))
		for _, dev := range g.Interfaces {
			list = append(list, strconv.Quote(dev))
		}
		devices[g.Name] = "{ " + strings.Join(list, ", ") + " } "
	}
	add := func(from, to, match, action, label string, logging bool) {
		if action == "" {
			return
		}
		i := 2
		expr := "iifname " + devices[from]
		if to == "HOST" {
			i = 3
		} else if to != "" {
			expr += "oifname " + devices[to]
		}
		if action == "accept" {
			expr += "ct state new "
		}
		if logging && mode.live {
			rows[i] = append(rows[i], line{expr + match + liveLog(label, action), 0})
		}
		rows[i] = append(rows[i], line{expr + match + "counter " + action, 0})
	}
	for n, r := range z.Rules {
		if r.Family != "both" && (r.Family == "ipv6") != (family == "ip6") {
			continue
		}
		src := ""
		if r.Source != "" {
			src = family + " saddr " + r.Source + " "
		}
		protocols := []string{r.Proto}
		if r.Proto == "both" {
			protocols = []string{"tcp", "udp"}
		}
		for _, proto := range protocols {
			match := src
			if r.DPort != "" {
				match += proto + " dport " + r.DPort + " "
			} else if proto != "all" {
				match += "meta l4proto " + proto + " "
			}
			add(r.From, r.To, match, r.Action, "Z"+strconv.Itoa(n+1), r.Logging)
		}
	}
	overrides := map[[2]string]int{}
	for n, p := range z.Policies {
		overrides[[2]string{p.From, p.To}] = n
	}
	for _, g := range z.Groups {
		apply := func(to string) {
			if n, ok := overrides[[2]string{g.Name, to}]; ok {
				p := z.Policies[n]
				add(g.Name, to, "", p.Action, "P"+strconv.Itoa(n+1), p.Logging)
			} else {
				add(g.Name, to, "", policy.DefaultAction(g.Name, to), "DEFAULT", z.LogDefaults)
			}
		}
		apply("HOST")
		for _, target := range z.Groups {
			apply(target.Name)
		}
	}
	// Cover unassigned egress too. Explicit WAN exceptions precede this fallback.
	if devices["WAN"] != "" {
		add("WAN", "", "", "drop", "DEFAULT", z.LogDefaults)
	}
	return rows
}

func (mode logMode) renderZones(b *strings.Builder, family string, z *policy.ZoneConfig, ports []int, cfg panel.Config, shared bool, regular *chains) {
	key := family + " " + zoneTable
	fmt.Fprintf(b, "create table %s\n", key)
	rows := mode.zoneFilter(z, family)
	for _, i := range []int{2, 3} {
		name := strings.ToLower(hooks[i].parent)
		fmt.Fprintf(b, "create chain %s %s { type filter hook %s priority -5; policy accept; }\n", key, name, name)
		fmt.Fprintf(b, "add rule %s %s counter comment %q\n", key, name, identity.Marker)
		guard := guards(i, family, ports, cfg, true, true)
		if i == 3 && family == "ip" && z.Services != nil {
			var dhcp []string
			for _, scope := range z.Services.Scopes {
				p := netip.MustParsePrefix(scope.Address)
				if scope.DNS {
					for _, proto := range []string{"tcp", "udp"} {
						match := "ip daddr " + p.Addr().String() + " " + proto + " dport 53 "
						render(b, key, name, []line{{match + "iifname != " + strconv.Quote(scope.Device) + " drop", 0}, {match + "ip saddr != " + p.Masked().String() + " drop", 0}})
					}
				}
				if scope.DHCP != nil {
					dhcp = append(dhcp, strconv.Quote(scope.Device))
				}
			}
			if len(dhcp) > 0 {
				render(b, key, name, []line{{"udp dport 67 iifname != { " + strings.Join(dhcp, ", ") + " } drop", 0}, {"udp dport 67 udp sport != 68 drop", 0}})
			}
		}
		render(b, key, name, guard)
		render(b, key, name, rows[i])
		if shared {
			// An iptables base chain may default to DROP. Place zone accepts after
			// existing filters, without moving any rules belonging to other managers.
			if len(regular[i]) == 0 {
				regular[i] = slices.Clone(guard)
			}
			for _, r := range rows[i] {
				if strings.HasSuffix(r.match, "counter accept") {
					regular[i] = append(regular[i], r)
				}
			}
		}
	}
}
