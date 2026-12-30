package dashboard

import (
	"testing"
	"time"
)

func TestProcCounters(t *testing.T) {
	if cpu := cpuTime("cpu 10 2 3 80 5 1 1 2 9 1"); cpu != (Usage{19, 104}) {
		t.Fatal(cpu)
	}
	for _, line := range []string{"cpu0 0 0 0 0", "cpu 1 2 3", "cpu 1 x 1 5"} {
		if cpuTime(line) != (Usage{}) {
			t.Fatal(line)
		}
	}
	link, ok := parseLink("  enp1s0.2: 9876543210 1 0 0 0 0 0 0 12345 1 0 0 0 0 0 0")
	if !ok || link.Name != "enp1s0.2" || link.RX != 9876543210 || link.TX != 12345 {
		t.Fatal(link)
	}
	for _, line := range []string{"bad: 1 2", "", "en0: -1 1 0 0 0 0 0 0 123 1 0 0 0 0 0 0"} {
		if _, ok := parseLink(line); ok {
			t.Fatal(line)
		}
	}
}

func TestRatesAndResets(t *testing.T) {
	var m Monitor
	now := time.Unix(1, 0)
	first := m.sample(now, Usage{20, 100}, Metrics{Links: []Link{{Name: "wan", RX: 100, TX: 20}}})
	if first.CPU != nil || first.Links[0].In != nil {
		t.Fatal("first sample")
	}
	if m.Read(now.Add(time.Second)).Time != first.Time {
		t.Fatal("uncached")
	}
	next := m.sample(now.Add(2*time.Second), Usage{30, 140}, Metrics{Links: []Link{{Name: "lan"}, {Name: "wan", RX: 130, TX: 60}}})
	if next.CPU == nil || *next.CPU != 25 || next.Links[0].In != nil || *next.Links[1].In != 120 || *next.Links[1].Out != 160 {
		t.Fatal(next)
	}
	reset := m.sample(now.Add(4*time.Second), Usage{2, 10}, Metrics{Links: []Link{{Name: "wan", RX: 1, TX: 500}}})
	if reset.CPU != nil || reset.Links[0].In != nil || reset.Links[0].Out != nil {
		t.Fatal(reset)
	}
	stale := m.sample(now.Add(time.Minute), Usage{12, 30}, Metrics{Links: []Link{{Name: "wan", RX: 100, TX: 505}}})
	if stale.CPU != nil || stale.Links[0].In != nil {
		t.Fatal(stale)
	}
}
