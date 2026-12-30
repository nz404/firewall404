package firewall

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"firewall404/internal/network"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

func TestPanelFilter(t *testing.T) {
	cfg := panel.Config{Host: netip.MustParseAddr("::"), Port: 9443, Allow: "192.0.2.0/24,2001:db8::/48"}
	for _, backend := range []string{"iptables", "nft"} {
		s := policy.Snapshot{Format: 1, Backend: backend, Revision: strings.Repeat("1", 32), Rules: []policy.Rule{}}
		b, err := build(inventory{}, s, []int{22, 2222, 9443}, 0, cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range []string{"ip saddr 192.0.2.0/24 accept", "ip6 saddr 2001:db8::/48 accept", "tcp dport 22 accept", "tcp dport 2222 accept", "tcp dport 9443 drop"} {
			if !strings.Contains(b, x) {
				t.Fatal(b)
			}
		}
		if strings.Contains(b, "tcp dport 9443 accept") || strings.Index(b, "9443 drop") > strings.Index(b, "established") {
			t.Fatal(b)
		}
	}
}
func TestAllowlistTrial(t *testing.T) {
	s := config("1")
	j := &memory{r: record{Snapshot: s}}
	k := NewKernel(protected)
	k.Panel = panel.Config{Host: netip.MustParseAddr("::"), Port: 9443, Allow: panel.Open}
	k.Run = func(_ string, _ ...string) ([]byte, error) { return []byte("{\"nftables\":[]}"), nil }
	now := time.Now()
	e := &Engine{store: j, kernel: k, proc: labProc(t), now: func() time.Time { return now }}
	if err := e.start(); err != nil {
		t.Fatal(err)
	}
	next := s
	next.Revision = strings.Repeat("2", 32)
	q := Request{Op: "preview", Base: s.Revision, Config: &next, Network: &network.Change{Allow: "192.0.2.1", Client: "192.0.2.1"}}
	pre, err := e.Handle(q)
	if err != nil {
		t.Fatal(err)
	}
	q.Op = "apply"
	if _, err = e.Handle(q); err == nil {
		t.Fatal("preview not required")
	}
	q.Network.Proof = pre.Proof
	res, err := e.Handle(q)
	if err != nil || res.Allow != "192.0.2.1" || res.Deadline-res.Now != 120000 {
		t.Fatal(res, err)
	}
	now = now.Add(Timeout)
	if err = e.Tick(); err != nil || k.Panel.Allow != panel.Open {
		t.Fatal(err, k.Panel)
	}
	if _, err = e.Handle(q); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Handle(Request{Op: "confirm", Base: q.Base, Next: next.Revision}); err != nil {
		t.Fatal(err)
	}
	k.Panel.Allow = panel.Open
	if err = e.start(); err != nil || k.Panel.Allow != "192.0.2.1" {
		t.Fatal(err, k.Panel)
	}
}
