// Package diagnostic defines the finite set of gateway troubleshooting operations.
package diagnostic

import (
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"firewall404/internal/policy"
)

type Query struct {
	Tool        string `json:"tool"`
	Host        string `json:"host,omitempty"`
	Family      string `json:"family,omitempty"`
	Device      string `json:"device,omitempty"`
	Server      string `json:"server,omitempty"`
	Port        string `json:"port,omitempty"`
	Unit        string `json:"unit,omitempty"`
	Filter      string `json:"filter,omitempty"`
	Lines       int    `json:"lines,omitempty"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Out         string `json:"out,omitempty"`
}

type Result struct {
	Status string            `json:"status"`
	Text   string            `json:"text,omitempty"`
	Checks map[string]string `json:"checks,omitempty"`
	Usage  map[string]int    `json:"usage,omitempty"`
}

var device = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,14}$`)
var label = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var filter = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_ .:/-]{0,47}$`)

func IP(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified() && !a.IsMulticast() && a.String() != "255.255.255.255"
}

func Host(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	last := s[strings.LastIndexByte(s, '.')+1:]
	return strings.ContainsAny(strings.ToLower(last), "abcdefghijklmnopqrstuvwxyz") && !strings.HasPrefix(strings.ToLower(last), "0x")
}

func (q Query) Valid() bool {
	want := Query{Tool: q.Tool}
	switch q.Tool {
	case "ping", "trace", "tcp", "dns":
		want.Host, want.Family = q.Host, q.Family
		if q.Family != "4" && q.Family != "6" {
			return false
		}
		if a, ok := IP(q.Host); ok {
			if q.Tool == "dns" || a.Is6() != (q.Family == "6") {
				return false
			}
		} else if !Host(q.Host) {
			return false
		}
		switch q.Tool {
		case "tcp":
			if !policy.Port(q.Port) {
				return false
			}
			want.Port = q.Port
		case "dns":
			if a, ok := IP(q.Server); q.Server != "" && (!ok || a.IsLinkLocalUnicast()) {
				return false
			}
			want.Server = q.Server
		default:
			want.Device = q.Device
		}
	case "why":
		a, ok := IP(q.Source)
		b, ok2 := IP(q.Destination)
		if !ok || !ok2 || a.Is6() != b.Is6() || !device.MatchString(q.Device) || q.Out != "" && !device.MatchString(q.Out) {
			return false
		}
		if q.Protocol == "tcp" || q.Protocol == "udp" {
			if !policy.Port(q.Port) {
				return false
			}
		} else if q.Protocol != "icmp" || q.Port != "" {
			return false
		}
		want.Source, want.Destination, want.Device, want.Out, want.Protocol, want.Port = q.Source, q.Destination, q.Device, q.Out, q.Protocol, q.Port
	case "log", "restart":
		switch q.Unit {
		case "web", "daemon":
		case "dns", "routing", "inspection", "ha":
			if q.Tool == "log" {
				return false
			}
		default:
			return false
		}
		want.Unit = q.Unit
		if q.Tool == "log" {
			if q.Lines < 1 || q.Lines > 100 || q.Filter != "" && !filter.MatchString(q.Filter) {
				return false
			}
			want.Lines, want.Filter = q.Lines, q.Filter
		}
	case "listen", "connections", "neighbors", "routes", "rules", "services", "health", "report":
	default:
		return false
	}
	return want == q && (q.Device == "" || device.MatchString(q.Device))
}

// Gate applies to the whole installation, not just the browser session.
type Gate struct {
	mu            sync.Mutex
	next, restart time.Time
	active        int
}

func (g *Gate) Begin(now time.Time, restart bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active >= 2 || now.Before(g.next) || restart && now.Before(g.restart) {
		return false
	}
	g.active++
	g.next = now.Add(2 * time.Second)
	if restart {
		g.restart = now.Add(time.Minute)
	}
	return true
}
func (g *Gate) Done() { g.mu.Lock(); g.active--; g.mu.Unlock() }
