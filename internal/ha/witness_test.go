package ha

import (
	"testing"
	"time"
)

func TestExclusiveLease(t *testing.T) {
	start := time.Unix(100, 0)
	w := arbiter{until: start.Add(LeaseTime), nodes: map[string]seen{}}
	a := Beat{Peer: "b", VIP: "192.0.2.10", VRID: 10, Ready: true, Digest: "first"}
	b := a
	b.Peer = "a"
	if w.decide(start, "a", a).Owner != "" {
		t.Fatal("restart quarantine")
	}
	now := start.Add(LeaseTime)
	if w.decide(now, "a", a).Owner != "a" {
		t.Fatal("grant")
	}
	g := w.decide(now, "b", b)
	if g.Owner != "a" || !g.PeerReady {
		t.Fatal(g)
	}
	a.Maintenance = true
	w.decide(now.Add(time.Second), "a", a)
	if g = w.decide(now.Add(time.Second), "b", b); g.Owner != "a" || g.PeerReady {
		t.Fatal(g)
	}
	now = now.Add(LeaseTime)
	b.Digest = "stale"
	if g = w.decide(now, "b", b); g.Owner != "" {
		t.Fatal(g)
	}
	b.Digest = "first"
	if g = w.decide(now, "b", b); g.Owner != "b" {
		t.Fatal(g)
	}
	a.Maintenance = false
	if g = w.decide(now, "a", a); g.Owner != "b" {
		t.Fatal(g)
	}
	if MaxLocal+8*time.Second >= LeaseTime {
		t.Fatal("unsafe overlap")
	}
}
