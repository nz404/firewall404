package firewall

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	"firewall404/internal/network"
)

func TestFamilyCompatibility(t *testing.T) {
	const legacy = `{"Profile":{"device":"eth0","mode":"dhcp","ipv6":true,"metric":50,"dns":"192.0.2.53","default":true},"Online":true}`
	var p uplink
	if err := json.Unmarshal([]byte(legacy), &p); err != nil {
		t.Fatal(err)
	}
	v4, v6 := p.family("ipv4"), p.family("ipv6")
	if v4.DNS != "192.0.2.53" || v6.DNS != "" || !v6.SuppressDNS || v6.Metric != 50 {
		t.Fatal(v4, v6)
	}
	p.setFamilies(v4, v6)
	args := strings.Join(p.arguments(), " ")
	if !strings.Contains(args, "ipv6.ignore-auto-dns yes") || !strings.Contains(args, "ipv4.dns 192.0.2.53") {
		t.Fatal(args)
	}
	for _, ip := range []network.IPConfig{
		{Family: "ipv6", Mode: "static", Address: "192.0.2.4/24", Metric: 10},
		{Family: "ipv4", Mode: "dhcp", Metric: 20, DNS: "2001:db8::1"},
		{Family: "ipv4", Mode: "dhcp", PD: 56, Metric: 10},
		{Family: "ipv4", Mode: "disabled", Gateway: "--help"},
		{Family: "ipv4.method", Mode: "dhcp", Metric: 10},
		{Family: "ipv6", Mode: "static", Address: "2001:db8::1/64", Metric: 1, DNS: "--help"},
	} {
		if ip.Validate("eth0") == nil {
			t.Fatal(ip)
		}
	}
}

func TestFamilyArgumentsAndFailure(t *testing.T) {
	p := uplink{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Online: true, Profile: network.Uplink{Device: "eth0", Mode: "dhcp", Metric: 100, IPv6: true}}
	updated := p
	v6 := p.family("ipv6")
	v6.Metric = 200
	updated.setFamilies(p.family("ipv4"), v6)
	calls := 0
	nm := func(args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch joined {
		case "-f UUID,NAME connection show":
			return p.ID + ":" + p.name(), nil
		case "-f GENERAL,IP4,IP6 device show":
			return "GENERAL.DEVICE:eth0\nGENERAL.CON-UUID:" + p.ID + "\nGENERAL.STATE:100 (connected)", nil
		}
		calls++
		if !strings.HasPrefix(joined, "device modify eth0 ipv6.") || strings.Contains(joined, "ipv4.") || strings.Contains(joined, "802-3-ethernet") {
			t.Fatal(joined)
		}
		return "", nmUnavailable
	}
	if editFamily(nm, p, updated, "ipv6") == nil || calls != 1 {
		t.Fatal("unexpected fallback", calls)
	}
}

func TestIPLeaseFacts(t *testing.T) {
	d := &nmDevice{}
	readLeases(func(args ...string) (string, error) {
		return "GENERAL.DEVICE:eth0\nDHCP4.OPTION[1]:dhcp_lease_time = 600\nDHCP4.OPTION[2]:expiry = -20\nDHCP6.OPTION[1]:ip6_prefix = 2001:db8:2::/56\nGENERAL.CON-UUID:untrusted\n", nil
	}, map[string]*nmDevice{"eth0": d})
	if d.Duration4 != 600 || d.Lease4 != 0 || d.DelegatedPrefix != "2001:db8:2::/56" || d.UUID != "" {
		t.Fatal(d)
	}
}

func TestCounterOwnership(t *testing.T) {
	k := NewKernel(nil)
	k.Run = func(input string, args ...string) ([]byte, error) {
		if input != "" {
			t.Fatal("foreign table modified", input)
		}
		return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw404_ip_stats","comment":"admin"}}]}`), nil
	}
	if readIP(k, []net.Interface{{Index: 1, Name: "lo"}}, nil) != nil {
		t.Fatal("trusted unrelated counter table")
	}
}
