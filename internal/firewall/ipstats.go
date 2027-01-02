package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

const ipTable = "fw404_ip_stats"
const ipOwner = "Firewall404-IP-v1"

var safeLink = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$")

type IPSample struct {
	Time       int64
	Links      map[string]map[string]map[string]Counter
	Flowtables *bool
}
type ipMeter struct {
	latest atomic.Pointer[IPSample]
	active atomic.Int64
}

func (m *ipMeter) read() *IPSample {
	now := time.Now()
	m.active.Store(now.Unix())
	s := m.latest.Load()
	if s != nil && now.UnixMilli() >= s.Time && now.UnixMilli()-s.Time < 10000 {
		return s
	}
	return nil
}

// Run outside the transaction lock. Dormant dashboards only need link
// discovery, the kernel counters continue counting between samples.
func (e *Engine) MonitorIP(ctx context.Context) {
	k, ok := e.kernel.(*Kernel)
	if !ok {
		return
	}
	var next time.Time
	var offload *bool
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		now := time.Now()
		scan := now.After(next)
		if scan {
			next = now.Add(time.Minute)
			offload = nil
			if data, err := k.Run("", "list", "flowtables"); err == nil {
				detected := strings.Contains(string(data), "flowtable ")
				offload = &detected
			}
		}
		if scan || now.Unix()-e.meter.active.Load() < 10 {
			links, err := net.Interfaces()
			var sample *IPSample
			if err == nil {
				sample = readIP(k, links, offload)
			}
			e.meter.latest.Store(sample)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

type ipDump struct {
	NFTables []struct {
		Table *struct{ Name, Family, Comment string }
		Chain *struct {
			Name, Hook string
			Prio       int
		}
		Rule    *struct{ Chain, Comment string }
		Counter *struct {
			Name           string
			Bytes, Packets *uint64
		}
	}
}

func readIP(k *Kernel, links []net.Interface, offload *bool) *IPSample {
	raw, err := k.Run("", "-j", "list", "table", "inet", ipTable)
	var script strings.Builder
	counters := map[string]Counter{}
	seen := map[string]bool{}
	if err != nil {
		// Exclusive creation also fails safely if inventory was unreadable.
		fmt.Fprintf(&script, "create table inet %s { comment %q; }\n", ipTable, ipOwner)
		fmt.Fprintf(&script, "create chain inet %s rx { type filter hook prerouting priority -310; policy accept; }\n", ipTable)
		fmt.Fprintf(&script, "create chain inet %s tx { type filter hook postrouting priority 310; policy accept; }\n", ipTable)
	} else {
		var data ipDump
		if json.Unmarshal(raw, &data) != nil {
			return nil
		}
		var owner, rx, tx bool
		for _, v := range data.NFTables {
			if t := v.Table; t != nil {
				owner = t.Name == ipTable && t.Family == "inet" && t.Comment == ipOwner
			}
			if c := v.Chain; c != nil {
				if c.Name == "rx" && c.Hook == "prerouting" && c.Prio == -310 {
					rx = true
				}
				if c.Name == "tx" && c.Hook == "postrouting" && c.Prio == 310 {
					tx = true
				}
			}
			if r := v.Rule; r != nil && strings.HasPrefix(r.Comment, r.Chain+"_") {
				seen[r.Comment] = true
			}
			if c := v.Counter; c != nil {
				if c.Bytes == nil || c.Packets == nil {
					return nil
				}
				counters[c.Name] = Counter{Bytes: *c.Bytes, Packets: *c.Packets}
			}
		}
		if !owner || !rx || !tx {
			return nil
		}
	}
	out := &IPSample{Time: time.Now().UnixMilli(), Links: map[string]map[string]map[string]Counter{}, Flowtables: offload}
	count := len(counters)
	for _, l := range links {
		if !safeLink.MatchString(l.Name) || l.Index <= 0 {
			continue
		}
		row := map[string]map[string]Counter{}
		for _, f := range []string{"ipv4", "ipv6"} {
			row[f] = map[string]Counter{}
			for _, dir := range []string{"rx", "tx"} {
				key := fmt.Sprintf("%s_%s_%d_%x", dir, f, l.Index, l.Name)
				if c, ok := counters[key]; ok {
					if seen[key] {
						row[f][dir] = c
					}
					continue
				}
				if count >= 1024 || seen[key] {
					continue
				}
				count++
				match := "iif"
				if dir == "tx" {
					match = "oif"
				}
				fmt.Fprintf(&script, "create counter inet %s %s\n", ipTable, key)
				fmt.Fprintf(&script, "add rule inet %s %s meta nfproto %s meta %s %d meta %sname %q counter name %s comment %q\n", ipTable, dir, f, match, l.Index, match, l.Name, key, key)
			}
		}
		out.Links[l.Name] = row
	}
	if script.Len() > 0 {
		if _, err = k.Run(script.String(), "-f", "-"); err != nil {
			return nil
		}
	}
	return out
}
