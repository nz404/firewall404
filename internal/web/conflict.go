package web

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"firewall404/internal/policy"
)

type socketKey struct {
	family, proto string
	port          int
}
type portRange struct{ first, last int }
type scope struct {
	rule    policy.Rule
	stage   string
	family  string
	proto   string
	sources []netip.Prefix
	ports   []portRange
}

// TCP LISTEN and unconnected UDP binds only. Never expose PIDs or processes.
func scanSockets(r io.Reader, family, proto string, out map[socketKey]bool) error {
	scan := bufio.NewScanner(r)
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) < 4 || proto == "tcp" && fields[3] != "0A" || proto == "udp" && fields[3] != "07" {
			continue
		}
		addr, hex, ok := strings.Cut(fields[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(hex, 16, 16)
		if err != nil || port == 0 {
			continue
		}
		out[socketKey{family, proto, int(port)}] = true
		// A wildcard IPv6 socket may also receive IPv4.
		if family == "IPv6" && addr == strings.Repeat("0", 32) {
			out[socketKey{"IPv4", proto, int(port)}] = true
		}
	}
	return scan.Err()
}
func listeners() (map[socketKey]bool, []string) {
	out := map[socketKey]bool{}
	var warnings []string
	for _, proto := range []string{"tcp", "udp"} {
		for _, v6 := range []bool{false, true} {
			name, family := proto, "IPv4"
			if v6 {
				name += "6"
				family = "IPv6"
			}
			file, err := os.Open("/proc/net/" + name)
			if os.IsNotExist(err) && v6 {
				continue
			}
			if err == nil {
				err = scanSockets(file, family, proto, out)
				file.Close()
			}
			if err != nil {
				warnings = append(warnings, "/proc/net/"+name+" ?")
			}
		}
	}
	return out, warnings
}

func portRanges(s string) []portRange {
	if s == "" {
		return []portRange{{1, 65535}}
	}
	var out []portRange
	for _, part := range strings.Split(s, ",") {
		left, right, pair := strings.Cut(part, "-")
		a, _ := strconv.Atoi(left)
		b := a
		if pair {
			b, _ = strconv.Atoi(right)
		}
		out = append(out, portRange{a, b})
	}
	slices.SortFunc(out, func(a, b portRange) int { return a.first - b.first })
	return out
}
func prefixes(csv string) []netip.Prefix {
	var list []netip.Prefix
	if csv != "" {
		for _, s := range strings.Split(csv, ",") {
			if a, err := netip.ParseAddr(s); err == nil {
				list = append(list, netip.PrefixFrom(a, a.BitLen()))
			} else {
				p, _ := netip.ParsePrefix(s)
				list = append(list, p)
			}
		}
	}
	return list
}
func overlap(a, b scope) int {
	x, y := a.rule, b.rule
	if a.family != b.family || a.proto != b.proto || a.stage != b.stage ||
		x.In != "" && y.In != "" && x.In != y.In || x.Out != "" && y.Out != "" && x.Out != y.Out ||
		x.Expires > 0 && x.Expires <= y.Starts || y.Expires > 0 && y.Expires <= x.Starts {
		return 0
	}
	for i, j := 0, 0; i < len(a.ports) && j < len(b.ports); {
		u, v := a.ports[i], b.ports[j]
		if u.last < v.first {
			i++
			continue
		}
		if v.last < u.first {
			j++
			continue
		}
		port := max(u.first, v.first)
		if len(a.sources) == 0 || len(b.sources) == 0 {
			return port
		}
		for _, p := range a.sources {
			for _, q := range b.sources {
				if p.Overlaps(q) {
					return port
				}
			}
		}
		break
	}
	return 0
}

func conflicts(rules []policy.Rule, protected []int, now int64, local map[socketKey]bool) []string {
	out := []string{}
	grouped := map[string][]scope{}
	ports := map[string][]int{}
	for socket := range local {
		key := socket.family + "/" + socket.proto
		ports[key] = append(ports[key], socket.port)
	}
	for _, list := range ports {
		slices.Sort(list)
	}
	for _, r := range rules {
		if r.Expires != 0 && r.Expires <= now || r.Type != "dnat" && r.Type != "redirect" && r.Type != "filter" {
			continue
		}
		stage := "prerouting"
		if r.Type == "filter" {
			stage = r.Chain
		}
		for _, six := range []bool{false, true} {
			if !r.HasFamily(six) {
				continue
			}
			family := "IPv4"
			if six {
				family = "IPv6"
			}
			src, _, _ := r.Addresses(six)
			for _, proto := range []string{"tcp", "udp"} {
				if r.Proto != "both" && r.Proto != "all" && r.Proto != proto {
					continue
				}
				key := family + "/" + proto
				item := scope{r, stage, family, proto, prefixes(src), portRanges(r.DPort)}
				for _, block := range item.ports {
					if proto == "tcp" && (stage == "prerouting" || stage == "input" && r.Action != "accept") {
						for _, p := range protected {
							if p >= block.first && p <= block.last {
								out = append(out, fmt.Sprintf("#%d %s %d · management", r.ID, key, p))
								break
							}
						}
					}
					if stage == "prerouting" {
						list := ports[key]
						i, _ := slices.BinarySearch(list, block.first)
						if i < len(list) && list[i] <= block.last {
							out = append(out, fmt.Sprintf("#%d %s %d · listen", r.ID, key, list[i]))
						}
					}
				}
				for _, prev := range grouped[key] {
					if port := overlap(prev, item); port != 0 {
						out = append(out, fmt.Sprintf("#%d → #%d · %s %d · %s", prev.rule.ID, r.ID, key, port, stage))
					}
				}
				if len(out) >= 100 {
					return append(out[:100], "100+")
				}
				grouped[key] = append(grouped[key], item)
			}
		}
	}
	return out
}

func warningsFor(rules []policy.Rule, protected []int, now int64) []string {
	sockets, warnings := listeners()
	return append(conflicts(rules, protected, now, sockets), warnings...)
}
