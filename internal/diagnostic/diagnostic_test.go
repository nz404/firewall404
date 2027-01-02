package diagnostic

import (
	"context"
	"strings"
	"testing"
	"time"

	"firewall404/internal/policy"
)

func TestDiagnosticValidation(t *testing.T) {
	good := []Query{
		{Tool: "ping", Family: "6", Device: "eth0.2", Host: "2001:db8::1"},
		{Tool: "trace", Family: "4", Host: "a-b.example"},
		{Tool: "dns", Family: "6", Host: "example.org", Server: "192.0.2.1"},
		{Tool: "tcp", Family: "4", Host: "192.0.2.2", Port: "65535"},
		{Tool: "log", Unit: "daemon", Lines: 100, Filter: "timeout:"},
	}
	for _, q := range good {
		if !q.Valid() {
			t.Fatal(q)
		}
	}
	for _, s := range []string{"-n", "--help", "-1", "a;b", "test\nx", "a b", "$(id)", "a|id", "../tmp", "a\x00b", "1.2.3.999", "::ffff:192.0.2.1", "fe80::1%eth0", "http://host/", "127.1", "[::1]", "0x7f000001", strings.Repeat("a", 64) + ".org"} {
		if (Query{Tool: "ping", Family: "4", Host: s}).Valid() || (Query{Tool: "dns", Family: "6", Host: "example.org", Server: s}).Valid() {
			t.Fatal(s)
		}
	}
	for _, port := range []string{"", "0", "-1", "65536", "22,80", "+1", " 80", "00080", "80;id"} {
		if (Query{Tool: "tcp", Family: "4", Host: "example.org", Port: port}).Valid() {
			t.Fatal(port)
		}
	}
	for _, q := range []Query{
		{Tool: "restart", Unit: "sshd"}, {Tool: "restart", Unit: "web", Host: "example.org"},
		{Tool: "log", Unit: "daemon", Lines: 101}, {Tool: "log", Unit: "web", Lines: 30, Filter: "--output=cat"},
		{Tool: "rules", Unit: "daemon"}, {Tool: "sh"}, {Tool: "trace", Family: "4", Host: "example.org", Device: "-i"},
		{Tool: "why", Source: "192.0.2.2", Destination: "2001:db8::1", Device: "eth0", Protocol: "udp", Port: "53"},
	} {
		if q.Valid() {
			t.Fatal(q)
		}
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254"} {
		_, r := Resolve(context.Background(), Query{Tool: "tcp", Family: "4", Host: host, Port: "80"})
		if r.Status != "invalid" {
			t.Fatal(host, r)
		}
	}
}

func TestDiagnosticLimits(t *testing.T) {
	var g Gate
	now := time.Now()
	if !g.Begin(now, true) || g.Begin(now, false) || !g.Begin(now.Add(3*time.Second), false) || g.Begin(now.Add(7*time.Second), false) {
		t.Fatal("limits")
	}
	g.Done()
	if g.Begin(now.Add(9*time.Second), true) {
		t.Fatal("restart cooldown")
	}
	g.Done()
	if !g.Begin(now.Add(time.Minute), true) {
		t.Fatal("expiry")
	}
	var b bounded
	if _, err := b.Write(make([]byte, MaxOutput+5)); err == nil || b.Len() != MaxOutput || !b.full {
		t.Fatal("limit")
	}
}
func TestReportWhitelist(t *testing.T) {
	leak := "password=abc token=secret -----BEGIN PRIVATE KEY----- 8.8.8.8 2606:4700::1111"
	r := Report(map[string]string{"web": leak, "unknown": leak, "ram": "ok"})
	for _, s := range strings.Fields(leak) {
		if strings.Contains(r, s) {
			t.Fatal("sensitive report")
		}
	}
	if !strings.Contains(r, "ram: ok") {
		t.Fatal(r)
	}
}
func TestExplain(t *testing.T) {
	q := Query{Tool: "why", Source: "2001:db8::15", Destination: "2001:db8:1::12", Protocol: "tcp", Port: "443", Device: "eth0", Out: "eth1"}
	rule := policy.Rule{ID: 7, Family: "ipv6", Type: "filter", Chain: "forward", Proto: "both", DPort: "80,440-450", Sources6: "2001:db8::/64", Action: "drop", In: "eth0", Out: "eth1"}
	z := &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{"eth0"}}, {Name: "LAN", Interfaces: []string{"eth1"}}}}
	s := policy.Snapshot{Rules: []policy.Rule{rule}, Zones: z}
	read := func() string { return Explain(q, s, time.Now()).Text }
	if !strings.Contains(read(), "#7") || !strings.Contains(read(), "DEFAULT drop") {
		t.Fatal(read())
	}
	s.Rules[0].Expires = 1
	if strings.Contains(read(), "#7") {
		t.Fatal("expired")
	}
	s.Rules[0].Expires = 0
	q.Port = "22"
	z.Policies = []policy.ZonePolicy{{From: "WAN", To: "LAN", Action: "reject"}}
	if strings.Contains(read(), "#7") || !strings.Contains(read(), "P1 reject") {
		t.Fatal(read())
	}
	z.Rules = []policy.ZoneRule{{From: "WAN", To: "LAN", Action: "accept", Family: "ipv6", Proto: "tcp", DPort: "22"}}
	if !strings.Contains(read(), "Z1 accept") || strings.Contains(read(), "P1") {
		t.Fatal(read())
	}
	q.Port = "443"
	q.Source = "2001:db8:2::1"
	if strings.Contains(read(), "#7") {
		t.Fatal("CIDR")
	}
}
