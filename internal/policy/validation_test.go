package policy

import (
	"strings"
	"testing"
)

func TestRejectMalformedInput(t *testing.T) {
	r := Rule{ID: 1, Family: "ipv6", Type: "dnat", Proto: "tcp", In: "eth0", DPort: "443", DestPort: "8443", Destination6: "2001:db8::1", Sources6: "2001:db8::/32"}
	s := Snapshot{Format: 1, Revision: strings.Repeat("a", 32), Backend: "nft", Rules: []Rule{r}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Rule){
		func(r *Rule) { r.In = "bad\"; drop" }, func(r *Rule) { r.DPort = "443\naccept" },
		func(r *Rule) { r.DPort = "80-90" }, func(r *Rule) { r.Sources6 = "::/129" },
		func(r *Rule) { r.DestPort = "65536" }, func(r *Rule) { r.Destination6 = "192.0.2.1" },
		func(r *Rule) { r.Destination6 = "fe80::1%eth0" }, func(r *Rule) { r.Rate = 1 },
		func(r *Rule) { r.Action = "drop" }, func(r *Rule) { r.Priority = -1 },
		func(r *Rule) { r.Starts = 100; r.Expires = 10 }, func(r *Rule) { r.Logging = 3 },
		func(r *Rule) { r.Proto = "all" }, func(r *Rule) { r.Chain = "output" },
	} {
		s.Rules[0] = r
		mutate(&s.Rules[0])
		if s.Validate() == nil {
			t.Fatal(s.Rules)
		}
	}
	s.Rules = []Rule{r, r}
	if s.Validate() == nil {
		t.Fatal("duplicate ID")
	}
}
