package firewall

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"firewall404/internal/identity"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

type hook struct{ table, parent, name, priority string }

var hooks = []hook{
	{"nat", "PREROUTING", identity.PreRouting, "dstnat"},
	{"nat", "POSTROUTING", identity.PostRouting, "srcnat"},
	{"filter", "FORWARD", identity.Forward, "filter"},
	{"filter", "INPUT", identity.Input, "filter"},
}

type line struct {
	match string
	id    int64
}
type chains [4][]line

func (c chains) empty() bool {
	for _, rules := range c {
		if len(rules) > 0 {
			return false
		}
	}
	return true
}

func ifMatch(kind, name string) string {
	if name == "" {
		return ""
	}
	return kind + "name \"" + name + "\" "
}

// Call only after Snapshot.Validate. No raw expressions are accepted by RPC.
func (mode logMode) compile(s policy.Snapshot, family string, ports []int, ms int64, access ...panel.Config) chains {
	var result chains
	var derived []line
	v6 := family == "ip6"
	ordered := slices.Clone(s.Rules)
	slices.SortStableFunc(ordered, func(a, b policy.Rule) int { return cmp.Compare(a.Priority, b.Priority) })
	for _, r := range ordered {
		if !r.HasFamily(v6) || !r.Active(ms) {
			continue
		}
		sources, dest, to := r.Addresses(v6)
		in, out := ifMatch("iif", r.In), ifMatch("oif", r.Out)
		protocols := []string{r.Proto}
		if r.Proto == "both" {
			protocols = []string{"tcp", "udp"}
		}
		for _, proto := range protocols {
			for _, port := range strings.Split(r.DPort, ",") {
				transport := ""
				if port != "" {
					transport = proto + " dport " + port + " "
				} else if proto != "all" {
					transport = "meta l4proto " + proto + " "
				}
				for _, src := range strings.Split(sources, ",") {
					source := ""
					if src != "" {
						source = family + " saddr " + src + " "
					}
					match := in + out + source + transport
					idx := 2
					verdict := r.Action
					switch r.Type {
					case "filter":
						if r.Chain == "input" {
							idx = 3
						}
					case "dnat", "redirect":
						idx = 0
						match = in + "fib daddr type local " + source + transport
						verdict = "redirect to :" + r.DestPort
						if r.Type == "dnat" {
							target, translated := dest, port
							if r.DestPort != "" {
								if v6 {
									target = "[" + dest + "]"
								}
								target += ":" + r.DestPort
								translated = r.DestPort
							}
							verdict = "dnat to " + target
							derived = append(derived, line{in + source + "ct status dnat " + family + " daddr " + dest + " " + proto + " dport " + translated + " ct original proto-dst " + port + " accept", 0})
						}
					case "snat", "masquerade":
						idx = 1
						if proto == "all" && v6 {
							match += "meta l4proto != ipv6-icmp "
						}
						verdict = "masquerade"
						if r.Type == "snat" {
							verdict = "snat to " + to
						}
						if src != "" {
							derived = append(derived, line{match + "accept", 0})
						}
					}
					add := func(expr string, id int64) { result[idx] = append(result[idx], line{match + expr, id}) }
					if r.Logging == policy.LogKernelAndLive {
						add(fmt.Sprintf("limit rate 5/second log prefix \"FW404-%d \"", r.ID), 0)
					}
					over := "drop"
					if r.Logging != policy.LogOff && mode.live && (r.Connections > 0 || r.Rate > 0) {
						over = "goto " + overName(r.ID)
					}
					if r.Connections > 0 {
						add(fmt.Sprintf("ct state new ct count over %d counter %s", r.Connections, over), r.ID)
					}
					if r.Rate > 0 {
						add(fmt.Sprintf("limit rate over %d/second burst %d packets counter %s", r.Rate, r.Rate, over), r.ID)
					}
					if r.Logging != policy.LogOff && mode.live {
						action := r.Action
						if r.Type != "filter" {
							action = r.Type
						}
						add(liveLog(strconv.FormatInt(r.ID, 10), action), 0)
					}
					add("counter "+verdict, r.ID)
				}
			}
		}
	}
	result[2] = append(result[2], derived...)
	var cfg panel.Config
	if len(access) > 0 {
		cfg = access[0]
	}
	zoned := s.Zones != nil && s.Zones.Enabled
	for i, body := range result {
		if len(body) == 0 && !(i == 3 && cfg.Port != 0) {
			continue
		}
		result[i] = append(guards(i, family, ports, cfg, zoned, false), body...)
	}
	return result
}

func guards(i int, family string, ports []int, cfg panel.Config, zoned, zoneHook bool) []line {
	v6 := family == "ip6"
	var guard []line
	// Check the panel before established connections and before loopback.
	if i == 3 && cfg.Port != 0 && (cfg.Host.IsUnspecified() || cfg.Host.Is6() == v6) {
		match := "tcp dport " + strconv.Itoa(cfg.Port) + " "
		if !cfg.Host.IsUnspecified() {
			match = family + " daddr " + cfg.Host.String() + " " + match
		}
		sources := cfg.Allow
		if cfg.Proxy.IsValid() {
			sources = cfg.Proxy.String()
		}
		list, _ := panel.Parse(sources)
		for _, p := range list {
			if p.Addr().Is6() == v6 {
				guard = append(guard, line{match + family + " saddr " + p.String() + " accept", 0})
			}
		}
		guard = append(guard, line{match + "drop", 0})
	}
	if i == 2 || i == 3 {
		guard = append(guard, line{"ct state established,related accept", 0})
		if v6 && zoneHook {
			// ICMP errors, multicast listener discovery and IPv6 neighbor/router discovery.
			guard = append(guard, line{"icmpv6 type { 1, 2, 3, 4 } accept", 0})
			if i == 3 {
				guard = append(guard, line{"icmpv6 type { 130, 131, 132, 133, 134, 135, 136, 143 } accept", 0})
			}
		} else if v6 {
			guard = append(guard, line{"meta l4proto ipv6-icmp accept", 0})
		}
	}
	if i == 3 {
		guard = append(guard, line{`iifname "lo" accept`, 0})
	}
	if i == 0 || i == 3 {
		action := "accept"
		if i == 0 {
			action = "return"
		}
		for _, p := range ports {
			if i == 3 && p == cfg.Port {
				continue
			}
			guard = append(guard, line{"tcp dport " + strconv.Itoa(p) + " " + action, 0})
		}
	}
	if zoned && (i == 0 || i == 3) {
		match := "udp sport 67 udp dport 68 "
		if v6 {
			match = "udp sport 547 udp dport 546 "
		}
		action := "accept"
		if i == 0 {
			action = "return"
		}
		guard = append(guard, line{match + action, 0})
	}
	return guard
}
