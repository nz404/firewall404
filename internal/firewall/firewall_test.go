package firewall

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"firewall404/internal/identity"
	"firewall404/internal/migration/legacy"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

func build(inv inventory, s policy.Snapshot, ports []int, now int64, access ...panel.Config) (string, error) {
	return (logMode{live: true}).build(inv, s, ports, now, access...)
}

func config(rev string) policy.Snapshot {
	return policy.Snapshot{Format: 1, Revision: strings.Repeat(rev, 32), Backend: "nft", Rules: []policy.Rule{
		{ID: 1, Family: "both", Type: "filter", Chain: "input", Proto: "all", Action: "drop", Priority: 100},
		{ID: 2, Family: "both", Type: "dnat", Proto: "both", In: "wan0", DPort: "443", DestPort: "8443", Destination: "192.0.2.2", Destination6: "2001:db8::2"},
	}}
}

var protected = []int{22, 8080, 9443}

func TestAtomicAndProtected(t *testing.T) {
	s := config("a")
	writes := 0
	k := NewKernel(protected)
	k.Run = func(input string, args ...string) ([]byte, error) {
		if args[0] == "-j" {
			return []byte(`{"nftables":[]}`), nil
		}
		if args[0] == "-c" {
			return nil, nil
		}
		writes++
		for _, part := range []string{"ip firewall404", "ip6 firewall404", "dnat to [2001:db8::2]:8443", "tcp dport 22 return", "tcp dport 9443 accept", "ipv6-icmp accept"} {
			if !strings.Contains(input, part) {
				t.Fatal(part)
			}
		}
		if strings.Index(input, "tcp dport 9443 accept") > strings.Index(input, "counter drop") || strings.Contains(input, "flush") {
			t.Fatal(input)
		}
		return nil, nil
	}
	if _, err := k.Install(s, 1, true); err != nil || writes != 0 {
		t.Fatal(err)
	}
	if _, err := k.Install(s, 1, false); err != nil || writes != 1 {
		t.Fatal(err)
	}
}
func TestForeignObjects(t *testing.T) {
	for _, name := range []string{identity.Table, legacy.Table} {
		key := "ip " + name
		inv := inventory{key: {{"table", object{Handle: 1}}, {"chain", object{Name: "external"}}}}
		if _, e := build(inv, config("a"), protected, 0); e == nil {
			t.Fatal("foreign table accepted")
		}
	}
	inv := inventory{"ip filter": {{"chain", object{Name: identity.Input}}, {"rule", object{Chain: identity.Input, Comment: "other", Handle: 1}}}}
	if _, e := build(inv, config("a"), protected, 0); e == nil {
		t.Fatal("foreign rule accepted")
	}
}
func TestCutoverOnlyVerified(t *testing.T) {
	target := legacy.Chains[3] + "_A"
	jump, _ := json.Marshal(map[string]string{"target": target})
	inv := inventory{"ip filter": {
		{"chain", object{Name: target}},
		{"rule", object{Chain: target, Comment: legacy.Marker, Handle: 9}},
		{"rule", object{Chain: "INPUT", Comment: legacy.Marker, Handle: 4, Expr: []map[string]json.RawMessage{{"counter": json.RawMessage("{}")}, {"jump": jump}}}},
	}}
	if _, e := build(inv, config("a"), protected, 0); e == nil {
		t.Fatal("implicit cutover accepted")
	}
	b, err := inv.remove("ip", true)
	if err != nil || !strings.Contains(b, "delete rule ip filter INPUT handle 4") || !strings.Contains(b, "delete chain ip filter "+target) || strings.Contains(b, "flush") {
		t.Fatal(b, err)
	}
	inv["ip filter"][2].Chain = "DOCKER"
	if _, e := inv.remove("ip", true); e == nil {
		t.Fatal("foreign jump accepted")
	}
}

type memory struct {
	r    record
	fail bool
}

func (m *memory) Load() (record, error) { return m.r, nil }
func (m *memory) Save(r record) error {
	if m.fail {
		return errors.New("storage unavailable")
	}
	m.r = r
	return nil
}

type sim struct {
	writes []string
	fail   bool
}

func (s *sim) Install(p policy.Snapshot, now int64, preview bool) (string, error) {
	if s.fail {
		return "", errors.New("kernel unavailable")
	}
	b, e := build(inventory{}, p, protected, now)
	if e == nil && !preview {
		s.writes = append(s.writes, p.Revision)
	}
	return b, e
}
func (s *sim) Counters() (map[int64]Counter, error) { return nil, nil }
func fixture(t *testing.T) (*Engine, *memory, *sim, *time.Time, Request) {
	t.Helper()
	base, next := config("1"), config("2")
	now := time.Now()
	j := &memory{r: record{Snapshot: base}}
	k := &sim{}
	e := &Engine{store: j, kernel: k, now: func() time.Time { return now }}
	if err := e.start(); err != nil {
		t.Fatal(err)
	}
	return e, j, k, &now, Request{Op: "apply", Base: base.Revision, Config: &next}
}
func TestTimeoutAndLateConfirmation(t *testing.T) {
	e, j, k, now, q := fixture(t)
	r, err := e.Handle(q)
	if err != nil || r.Deadline-r.Now != 120000 || j.r.Pending == nil {
		t.Fatal(r, err)
	}
	if _, err = e.Handle(q); err == nil {
		t.Fatal("second transaction accepted")
	}
	*now = now.Add(Timeout)
	if _, err = e.Handle(Request{Op: "confirm", Base: q.Base, Next: r.Pending}); err == nil {
		t.Fatal("late confirm")
	}
	if e.status().RolledBack != r.Pending || j.r.Pending != nil || k.writes[len(k.writes)-1] != q.Base {
		t.Fatal("failed rollback")
	}
}
func TestJournalFailureAndRetry(t *testing.T) {
	e, j, k, _, q := fixture(t)
	j.fail = true
	if _, err := e.Handle(q); err == nil || len(k.writes) != 1 {
		t.Fatal("write before journal")
	}
	j.fail = false
	k.fail = true
	if _, err := e.Handle(q); err == nil || j.r.Pending == nil {
		t.Fatal("lost pending journal")
	}
	k.fail = false
	if err := e.Tick(); err != nil || j.r.Pending != nil {
		t.Fatal("recovery failed")
	}
	r, err := e.Handle(q)
	if err != nil {
		t.Fatal(err)
	}
	j.fail = true
	if _, err = e.Handle(Request{Op: "confirm", Base: q.Base, Next: r.Pending}); err == nil {
		t.Fatal("confirmed without storage")
	}
	j.fail = false
	if err = e.Tick(); err != nil || j.r.Revision != q.Base || j.r.Pending != nil {
		t.Fatal("recovery failed", err)
	}
}
func TestScheduleAndRestart(t *testing.T) {
	e, j, k, now, q := fixture(t)
	q.Config.Rules[0].Starts = now.UnixMilli() + 2000
	q.Config.Rules[0].Expires = now.UnixMilli() + 4000
	if _, err := e.Handle(q); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{3, 4} {
		*now = now.Add(2 * time.Second)
		if err := e.Tick(); err != nil || len(k.writes) != n {
			t.Fatal(n, err)
		}
	}
	if err := e.start(); err != nil || j.r.Pending != nil || j.r.Revision != q.Base || e.status().RolledBack != q.Config.Revision {
		t.Fatal(err)
	}
}
