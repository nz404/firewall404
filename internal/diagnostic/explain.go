package diagnostic

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"firewall404/internal/policy"
)

func matches(q Query, proto, ports, sources string) bool {
	if proto != "all" && proto != q.Protocol && !(proto == "both" && (q.Protocol == "tcp" || q.Protocol == "udp")) {
		return false
	}
	if sources != "" {
		a, _ := IP(q.Source)
		found := false
		for _, item := range strings.Split(sources, ",") {
			p, err := netip.ParsePrefix(item)
			addr, ok := IP(item)
			if err == nil && p.Contains(a) || ok && addr == a {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if ports == "" {
		return true
	}
	port, _ := strconv.Atoi(q.Port)
	for _, item := range strings.Split(ports, ",") {
		lo, hi, pair := strings.Cut(item, "-")
		l, _ := strconv.Atoi(lo)
		h, _ := strconv.Atoi(hi)
		if !pair && l == port || pair && l <= port && port <= h {
			return true
		}
	}
	return false
}

// The input is the destination after any DNAT. Managed filters have no
// destination address field. The selected egress identifies the forwarding path.
func Explain(q Query, s policy.Snapshot, now time.Time) Result {
	a, _ := IP(q.Destination)
	chain, to := "input", "HOST"
	if q.Out != "" {
		chain, to = "forward", ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s → %s  %s %s\n", chain, q.Source, q.Destination, q.Protocol, q.Port)
	if z := s.Zones; z != nil && z.Enabled {
		from := ""
		for _, g := range z.Groups {
			if slices.Contains(g.Interfaces, q.Device) {
				from = g.Name
			}
			if slices.Contains(g.Interfaces, q.Out) {
				to = g.Name
			}
		}
		if from != "" {
			verdict := ""
			for i, r := range z.Rules {
				if r.From == from && r.To == to && (r.Family == "both" || (r.Family == "ipv6") == a.Is6()) && matches(q, r.Proto, r.DPort, r.Source) {
					verdict = fmt.Sprintf("Z%d %s", i+1, r.Action)
					break
				}
			}
			if verdict == "" {
				for i, p := range z.Policies {
					if p.From == from && p.To == to {
						verdict = fmt.Sprintf("P%d %s", i+1, p.Action)
						break
					}
				}
			}
			if verdict == "" && (to != "" || from == "WAN") {
				if d := policy.DefaultAction(from, to); d != "" {
					verdict = "DEFAULT " + d
				}
			}
			if verdict != "" {
				fmt.Fprintf(&b, "%s → %s  %s\n", from, to, verdict)
			}
		}
	}
	for _, r := range s.Rules {
		if r.Type != "filter" || !r.Active(now.UnixMilli()) || !r.HasFamily(a.Is6()) || r.Chain != chain || r.In != "" && r.In != q.Device || r.Out != "" && r.Out != q.Out {
			continue
		}
		src, _, _ := r.Addresses(a.Is6())
		if matches(q, r.Proto, r.DPort, src) {
			fmt.Fprintf(&b, "#%d  %s  %s  %s  %s\n", r.ID, r.Action, r.Proto, r.DPort, src)
			if b.Len() > MaxOutput-2048 {
				return Result{Status: "limited", Text: b.String()}
			}
		}
	}
	status := "ok"
	if strings.Count(b.String(), "\n") == 1 {
		status = "noMatch"
	}
	return Result{Status: status, Text: b.String()}
}
