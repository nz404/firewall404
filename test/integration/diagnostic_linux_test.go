//go:build linux

package integration

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"firewall404/internal/diagnostic"
)

// Run only inside a new, isolated namespace. No packets leave the test host.
func TestDiagnosticNamespace(t *testing.T) {
	if os.Getenv("FIREWALL404_DIAGNOSTIC_NS") != "yes" {
		t.Skip("requires a disposable network namespace")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("requires an empty network namespace")
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	cmd(t, "ip", "addr", "add", "192.0.2.10/32", "dev", "lo")
	cmd(t, "ip", "-6", "addr", "add", "2001:db8::10/128", "dev", "lo", "nodad")
	cmd(t, "nft", "add", "table", "inet", "test_diag")
	cmd(t, "nft", "add", "chain", "inet", "test_diag", "in", "{ type filter hook input priority 0; }")
	cmd(t, "nft", "add", "rule", "inet", "test_diag", "in", "tcp", "dport", "53", "counter")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv := exec.CommandContext(ctx, "/usr/sbin/dnsmasq", "--keep-in-foreground", "--user=nobody", "--group=nogroup", "--conf-file=/dev/null", "--no-hosts", "--no-resolv", "--pid-file=", "--bind-interfaces", "--interface=lo", "--address=/diagnostic.test/192.0.2.10", "--address=/diagnostic.test/2001:db8::10")
	srv.Stderr = os.Stderr
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { srv.Process.Kill(); srv.Wait() }()
	for _, family := range []string{"4", "6"} {
		host := "192.0.2.10"
		if family == "6" {
			host = "2001:db8::10"
		}
		q := diagnostic.Query{Tool: "tcp", Family: family, Host: host, Port: "53"}
		until := time.Now().Add(4 * time.Second)
		for {
			_, r := diagnostic.Resolve(ctx, q)
			if r.Status == "ok" {
				break
			}
			if time.Now().After(until) {
				t.Fatal("TCP", family, r)
			}
			time.Sleep(100 * time.Millisecond)
		}
		q = diagnostic.Query{Tool: "dns", Family: family, Host: "diagnostic.test", Server: host}
		if _, r := diagnostic.Resolve(ctx, q); r.Status != "ok" || !strings.Contains(r.Text, host) {
			t.Fatal("DNS", family, r)
		}
		t.Log("DNS and TCP IPv" + family + " OK")
		for _, tool := range []string{"ping", "trace"} {
			r := diagnostic.Read(ctx, diagnostic.Query{Tool: tool, Host: host, Family: family, Device: "lo"})
			if r.Status == "unsupported" && os.Getenv("FIREWALL404_REQUIRE_PROBES") != "yes" {
				t.Log(tool, "unsupported")
				continue
			}
			if r.Status != "ok" || !strings.Contains(r.Text, host) {
				t.Fatal(tool, family, r)
			}
		}
	}
	for _, tool := range []string{"routes", "neighbors", "rules", "listen"} {
		r := diagnostic.Read(ctx, diagnostic.Query{Tool: tool})
		if tool == "listen" && r.Status == "unsupported" && os.Getenv("FIREWALL404_REQUIRE_PROBES") != "yes" {
			t.Log(tool, "unsupported")
			continue
		}
		if r.Status != "ok" {
			t.Fatal(tool, r)
		}
		if tool == "rules" && (!strings.Contains(r.Text, "counter packets") || strings.Contains(r.Text, "counter packets 0 ")) {
			t.Fatal(r)
		}
		if tool == "routes" && (!strings.Contains(r.Text, "192.0.2.10") || !strings.Contains(r.Text, "2001:db8::10")) {
			t.Fatal(r)
		}
		if tool == "listen" && !strings.Contains(r.Text, ":53") {
			t.Fatal(r)
		}
	}
}
