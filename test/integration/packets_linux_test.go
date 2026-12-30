//go:build linux

package integration

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/packetlog"
	"firewall404/internal/policy"
)

func TestLogTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_LOG_NS") != "yes" {
		t.Skip("requires an empty network namespace")
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" || strings.TrimSpace(cmd(t, "nft", "list", "ruleset")) != "" {
		t.Fatal("refusing non-empty namespace", err)
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	client := zonePeer(t, "2", "wan0")
	zonePeer(t, "4", "dmz0")
	for _, path := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		if err = os.WriteFile("/proc/sys/net/"+path, []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	zoneListener(t, "41000")
	zoneListener(t, "41001")
	zoneListener(t, "41003")
	k := firewall.NewKernel([]int{22, 8080})
	k.Packets, err = packetlog.Open(t.Context())
	if err != nil {
		t.Fatal("NFLOG", err)
	}
	if _, err = packetlog.Open(t.Context()); err == nil {
		t.Fatal("group already bound")
	}
	s := policy.Snapshot{Format: 1, Revision: strings.Repeat("0", 32), Backend: "nft", Rules: []policy.Rule{}}
	path := filepath.Join(t.TempDir(), "rules.json")
	raw, _ := json.Marshal(s)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	e, err := firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	send := func(q firewall.Request) firewall.Reply {
		t.Helper()
		r, err := e.Handle(q)
		if err != nil {
			t.Fatal(q.Op, err)
		}
		return r
	}
	if _, err = e.Handle(firewall.Request{Op: "packets", Base: s.Revision}); err == nil {
		t.Fatal("accepted arguments")
	}
	client("dial 192.0.2.1:41001", "echo")
	if len(send(firewall.Request{Op: "packets"}).Packets.Events) != 0 {
		t.Fatal("logged without opt-in")
	}
	for i, backend := range []string{"nft", "iptables"} {
		next := s
		next.Backend = backend
		next.Revision = strings.Repeat(strconv.Itoa(i+1), 32)
		next.Rules = []policy.Rule{
			{ID: 1, Family: "both", Type: "filter", Chain: "input", Action: "accept", Proto: "tcp", DPort: "41000", Logging: policy.LogLive, Rate: 20, Connections: 30},
			{ID: 2, Family: "both", Type: "filter", Chain: "input", Action: "drop", Proto: "tcp", DPort: "41001", Logging: policy.LogLive},
			{ID: 3, Family: "ipv4", Type: "filter", Chain: "input", Action: "accept", Proto: "tcp", DPort: "41003", Logging: policy.LogLive, Connections: 1},
		}
		next.Zones = &policy.ZoneConfig{
			Enabled:  true,
			Groups:   []policy.Zone{{Name: "WAN", Interfaces: []string{"wan0"}}, {Name: "DMZ", Interfaces: []string{"dmz0"}}},
			Policies: []policy.ZonePolicy{{From: "WAN", To: "DMZ", Action: "accept", Logging: true}},
			Rules: []policy.ZoneRule{
				{From: "WAN", To: "HOST", Action: "accept", Proto: "tcp", Family: "both", DPort: "41000-41001", Logging: true},
				{From: "WAN", To: "HOST", Action: "accept", Proto: "tcp", Family: "ipv4", DPort: "41003"},
			}, LogDefaults: true}
		q := firewall.Request{Op: "preview", Base: s.Revision, Config: &next}
		q.ZoneProof = send(q).ZoneProof
		q.Op = "apply"
		send(q)
		if _, err = e.Handle(firewall.Request{Op: "counters"}); err == nil {
			t.Fatal("pending counters")
		}
		start := time.Now().UnixMilli()
		for _, six := range []bool{false, true} {
			client("dial "+net.JoinHostPort(zoneAddr("4", "2", six), "41000"), "echo")
			client("dial "+net.JoinHostPort(zoneAddr("2", "1", six), "41000"), "echo")
			client("dial "+net.JoinHostPort(zoneAddr("2", "1", six), "41001"), "timeout")
		}
		client("hold 192.0.2.1:41003", "echo")
		client("dial 192.0.2.1:41003", "timeout")
		if _, err = e.Handle(firewall.Request{Op: "conntrack", Base: s.Revision}); err == nil {
			t.Fatal("accepted conntrack arguments")
		}
		table := send(firewall.Request{Op: "conntrack"}).Connections
		if table == nil || !table.Available {
			t.Fatal("conntrack unavailable")
		}
		held, ipv6 := false, false
		for _, row := range table.Rows {
			if row.Proto == "TCP" && row.Destination == "192.0.2.1:41003" && row.State == "ESTABLISHED" && strings.HasPrefix(row.Source, "192.0.2.2:") {
				held = true
				t.Log(backend, "conntrack", row.State, row.Source, row.Destination)
			}
			if row.Proto == "TCP" && row.Destination == "[2001:db8:4::2]:41000" {
				ipv6 = true
			}
		}
		if !held || !ipv6 {
			t.Fatal("missing tracked connections", table.Rows)
		}
		client("reuse", "echo")
		client("dial 192.0.2.1:41002", "timeout")
		report := send(firewall.Request{Op: "packets"}).Packets
		if report == nil || !report.Available {
			t.Fatal("no packet report")
		}
		for _, six := range []bool{false, true} {
			check := func(rule, action string, port uint16) {
				t.Helper()
				chain, out, dest := "input", "", zoneAddr("2", "1", six)
				if rule == "P1" {
					chain, out, dest = "forward", "dmz0", zoneAddr("4", "2", six)
				}
				for _, v := range report.Events {
					if v.Time >= start && v.Rule == rule && v.Action == action && v.Chain == chain &&
						v.In == "wan0" && v.Out == out && v.Source == zoneAddr("2", "2", six) &&
						v.Destination == dest && v.Proto == "tcp" && v.DPort == port && v.SPort != 0 {
						t.Log(backend, v)
						return
					}
				}
				t.Fatal("missing", backend, rule, action, port, six, report.Events)
			}
			check("1", "accept", 41000)
			check("2", "drop", 41001)
			check("Z1", "accept", 41000)
			check("P1", "accept", 41000)
			if !six {
				check("DEFAULT", "drop", 41002)
				check("3", "accept", 41003)
				check("3", "drop", 41003)
			}
		}
		if backend == "iptables" {
			// Use the DMZ peer's echo listener to exceed the display limit.
			for range 140 {
				c, err := net.DialTimeout("tcp4", "192.0.4.2:41000", 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
			}
			// Wait out the five-second cache without relying on a wall clock.
			until := time.Now().Add(7 * time.Second)
			for {
				sample := send(firewall.Request{Op: "conntrack"}).Connections
				if sample != nil && sample.Available && sample.Limited && len(sample.Rows) == 128 {
					t.Log("conntrack limited to 128 rows with 140 open sockets")
					break
				}
				if time.Now().After(until) {
					t.Fatal("missing bounded conntrack sample")
				}
				time.Sleep(250 * time.Millisecond)
			}
		}
		send(firewall.Request{Op: "cancel", Base: s.Revision, Next: next.Revision})
		client("dial 192.0.2.1:41001", "echo")
		if strings.Contains(cmd(t, "nft", "list", "ruleset"), "FW404_OVER_") {
			t.Fatal("leftover logger")
		}
	}
}
