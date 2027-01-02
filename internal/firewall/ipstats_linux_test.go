package firewall

import (
	"net"
	"os"
	"os/exec"
	"testing"
)

func TestIPCounterNamespace(t *testing.T) {
	if os.Getenv("FIREWALL404_IP_NS") != "yes" {
		t.Skip("requires isolated network namespace")
	}
	if b, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	checkIPCounters(t, "lo", "127.0.0.1", "::1")
}

func checkIPCounters(t *testing.T, dev, ipv4, ipv6 string) {
	t.Helper()
	k := NewKernel(nil)
	orig := k.Run
	k.Run = func(s string, a ...string) ([]byte, error) {
		b, err := orig(s, a...)
		if err != nil && s != "" {
			t.Fatal(s, err)
		}
		return b, err
	}
	view := func() map[string]map[string]Counter {
		links, err := net.Interfaces()
		if err != nil {
			t.Fatal(err)
		}
		snap := readIP(k, links, nil)
		if snap == nil {
			t.Fatal("counter inventory unavailable")
		}
		return snap.Links[dev]
	}
	view()
	ping := func(family, address string) {
		out, err := exec.Command("/usr/bin/ping", "-"+family, "-I", dev, "-c", "2", "-i", "0.2", "-W", "2", address).CombinedOutput()
		if err != nil {
			t.Fatal(string(out), err)
		}
	}
	ping("6", ipv6)
	ping("4", ipv4)
	before := view()
	for _, f := range []string{"4", "6"} {
		if f == "4" {
			ping(f, ipv4)
		} else {
			ping(f, ipv6)
		}
		after := view()
		for _, proto := range []string{"ipv4", "ipv6"} {
			for _, dir := range []string{"rx", "tx"} {
				a, ok := before[proto][dir]
				b, found := after[proto][dir]
				if !ok || !found || proto == "ipv"+f && (b.Bytes <= a.Bytes || b.Packets <= a.Packets) || proto != "ipv"+f && b != a {
					t.Fatalf("traffic IPv%s changed unexpected %s %s counters: %v -> %v", f, proto, dir, before, after)
				}
			}
		}
		t.Logf("IPv%s on %s: %v -> %v", f, dev, before, after)
		before = after
	}
}
