package integration

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
	nl "github.com/vishvananda/netlink"
)

func wanPeerTask(t *testing.T, id, task string) {
	switch task {
	case "wan-init":
		for _, a := range []string{"198.51.100.10/32", "198.51.100.11/32", "198.51.100.20/32", "2001:db8:9::10/128", "2001:db8:9::11/128", "2001:db8:9::20/128"} {
			cmd(t, "ip", "addr", "add", a, "dev", "lo")
		}
		zoneListener(t, "443")
		ln, err := net.Listen("tcp", ":41002")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				addr, _, _ := net.SplitHostPort(c.RemoteAddr().String())
				fmt.Fprint(c, id+" "+addr)
				c.Close()
			}
		}()
		fmt.Println("ready")
	case "wan-unplug":
		cmd(t, "ip", "link", "set", "peer0", "down")
		fmt.Println("down")
	case "wan-path":
		fmt.Println(wanDial(t, "198.51.100.20:41002"))
	case "wan-dnat":
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("198.51.100.20")}, Timeout: 2 * time.Second}
		c, err := d.Dial("tcp", "192.0."+id+".1:41003")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Write([]byte("test"))
		var buf [4]byte
		if _, err = io.ReadFull(c, buf[:]); err != nil {
			t.Fatal(err)
		}
		fmt.Println(string(buf[:]))
	default:
		_, addr, _ := strings.Cut(task, " ")
		op := "del"
		if strings.HasPrefix(task, "wan-up") {
			op = "add"
		}
		cmd(t, "ip", "addr", op, addr, "dev", "lo")
		fmt.Println("done")
	}
}
func wanDial(t *testing.T, addr string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMultiWANTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_WAN_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" || strings.TrimSpace(cmd(t, "nft", "list", "ruleset")) != "" {
		t.Fatal("refusing non-empty namespace")
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	a := zonePeer(t, "2", "wan0")
	b := zonePeer(t, "3", "wan1")
	lan := zonePeer(t, "4", "lan0")
	a("wan-init", "ready")
	b("wan-init", "ready")
	if err = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, dev := range []string{"all", "wan0", "wan1"} {
		if err = os.WriteFile("/proc/sys/net/ipv4/conf/"+dev+"/rp_filter", []byte("0\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd(t, "ip", "route", "add", "default", "via", "192.0.2.2")
	cmd(t, "nft", "add", "table", "ip", "admin_test")
	cmd(t, "nft", "add", "chain", "ip", "admin_test", "incoming", "{ type nat hook prerouting priority -100; policy accept; }")
	cmd(t, "nft", "add", "rule", "ip", "admin_test", "incoming", "tcp", "dport", "41003", "dnat", "to", "192.0.4.2:41000")
	base := policy.Snapshot{Format: 1, Revision: strings.Repeat("0", 32), Backend: "nft", Rules: []policy.Rule{}}
	path := filepath.Join(t.TempDir(), "rules.json")
	raw, _ := json.Marshal(base)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	k := firewall.NewKernel([]int{22, 9443})
	k.Panel = panel.Config{Host: netip.MustParseAddr("::"), Port: 9443, Allow: "192.0.4.2"}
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
	m := &policy.MultiWAN{Interval: 3, Down: 2, Up: 3, Delay: 2, NAT: true}
	for _, six := range []bool{false, true} {
		for i, id := range []string{"2", "3"} {
			targets := "198.51.100.10,198.51.100.11"
			if six {
				targets = "2001:db8:9::10,2001:db8:9::11"
			}
			m.Links = append(m.Links, policy.Uplink{Device: []string{"wan0", "wan1"}[i], Source: zoneAddr(id, "1", six), Gateway: zoneAddr(id, "2", six), Priority: i + 1, Targets: targets})
		}
	}
	proposal := func(id string, c *policy.MultiWAN) firewall.Request {
		s := base
		s.Revision = strings.Repeat(id, 32)
		s.Zones = &policy.ZoneConfig{Enabled: true, MultiWAN: c, Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{"wan0", "wan1"}}, {Name: "LAN", Interfaces: []string{"lan0"}}}, Policies: []policy.ZonePolicy{{From: "WAN", To: "LAN", Action: "accept"}}}
		return firewall.Request{Op: "preview", Base: send(firewall.Request{Op: "status"}).Revision, Config: &s}
	}
	apply := func(id string, c *policy.MultiWAN, decision string) {
		t.Helper()
		q := proposal(id, c)
		q.ZoneProof = send(q).ZoneProof
		q.Op = "apply"
		r := send(q)
		if decision != "" {
			send(firewall.Request{Op: decision, Base: q.Base, Next: r.Pending})
		}
	}
	external := nl.NewRule()
	external.Family = nl.FAMILY_V4
	external.Priority = 32000
	external.Table = 123
	if err = nl.RuleAdd(external); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Handle(proposal("1", m)); err == nil {
		t.Fatal("conflicting selector accepted")
	}
	if err = nl.RuleDel(external); err != nil {
		t.Fatal(err)
	}
	apply("1", m, "confirm")
	status := func() *firewall.WANReport { return send(firewall.Request{Op: "multiwan"}).WAN }
	wait := func(ok func(*firewall.WANReport) bool) {
		t.Helper()
		until := time.Now().Add(26 * time.Second)
		for {
			if err = e.Tick(); err != nil {
				t.Fatal(err)
			}
			s := status()
			if s.Error != "" {
				t.Fatal(s.Error)
			}
			if ok(s) {
				return
			}
			if time.Now().After(until) {
				t.Fatalf("WAN timeout %+v", s)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	wait(func(r *firewall.WANReport) bool {
		return r.Links[0].Reachable == 2 && r.Links[1].Reachable == 2 && r.Links[2].Reachable == 2
	})
	lan("wan-path", "2 192.0.2.1")
	b("wan-dnat", "test")
	if got := wanDial(t, "[2001:db8:9::20]:41002"); got != "2 2001:db8:2::1" {
		t.Fatal(got)
	}
	a("wan-down 198.51.100.10/32", "done")
	wait(func(r *firewall.WANReport) bool { return r.Links[0].Reachable == 1 })
	if !status().Links[0].Active {
		t.Fatal("single failure triggered switch")
	}
	a("wan-down 198.51.100.11/32", "done")
	wait(func(r *firewall.WANReport) bool { return r.Links[0].Failures == 1 })
	lan("wan-path", "2 192.0.2.1")
	wait(func(r *firewall.WANReport) bool { return r.Links[1].Active })
	lan("wan-path", "3 192.0.3.1")
	a("wan-dnat", "test")
	if !status().Links[2].Active {
		t.Fatal("IPv4 failure affected IPv6")
	}
	e, err = firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	lan("wan-path", "3 192.0.3.1")
	t.Log("restart preserved the current backup WAN")
	if os.Getenv("FIREWALL404_WAN_TIMEOUT") == "yes" {
		apply("5", nil, "")
		t.Log("waiting for 120-second Multi-WAN rollback")
		time.Sleep(121 * time.Second)
		if err = e.Tick(); err != nil {
			t.Fatal(err)
		}
		if send(firewall.Request{Op: "status"}).Pending != "" {
			t.Fatal("timeout did not clear pending")
		}
		lan("wan-path", "3 192.0.3.1")
		t.Log("timeout restored the selected backup WAN and NAT")
	}
	a("wan-up 198.51.100.10/32", "done")
	wait(func(r *firewall.WANReport) bool { return r.Links[0].Successes == 2 })
	lan("wan-path", "3 192.0.3.1")
	wait(func(r *firewall.WANReport) bool { return r.Links[0].Active })
	lan("wan-path", "2 192.0.2.1")
	if len(status().History) != 2 {
		t.Fatal("missing switch history")
	}
	apply("2", nil, "cancel")
	lan("wan-path", "2 192.0.2.1")
	apply("3", nil, "")
	e, err = firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	if len(status().History) != 2 {
		t.Fatal("history missing on restart")
	}
	lan("wan-path", "2 192.0.2.1")
	if !strings.Contains(cmd(t, "ip", "route", "show", "default"), "192.0.2.2") {
		t.Fatal("external default lost before carrier test")
	}
	a("wan-unplug", "down")
	wait(func(r *firewall.WANReport) bool { return r.Links[1].Active && r.Links[3].Active })
	lan("wan-path", "3 192.0.3.1")
	if got := wanDial(t, "[2001:db8:9::20]:41002"); got != "3 2001:db8:3::1" {
		t.Fatal(got)
	}
	t.Log("link down switched both families")
	apply("4", nil, "confirm")
	for _, family := range []int{nl.FAMILY_V4, nl.FAMILY_V6} {
		rules, err := nl.RuleList(family)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.Protocol == 204 {
				t.Fatal("stale selector")
			}
		}
		routes, err := nl.RouteListFiltered(family, &nl.Route{}, nl.RT_FILTER_TABLE)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range routes {
			if r.Protocol == 204 {
				t.Fatal("stale WAN route")
			}
		}
	}
	if !strings.Contains(cmd(t, "ip", "route", "show", "default"), "192.0.2.2") {
		t.Fatal("main default lost")
	}
	cmd(t, "nft", "list", "table", "ip", "admin_test")
	if strings.Contains(cmd(t, "nft", "list", "tables"), "firewall404_wan") {
		t.Fatal("stale table")
	}
}
