package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func labProc(t *testing.T) procFS {
	t.Helper()
	p := procFS(t.TempDir())
	write := func(name, value string) {
		path := filepath.Join(string(p), name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("sys/kernel/random/boot_id", "lab")
	for _, dev := range []string{"all", "default", "eth0", "eth1"} {
		dir := "sys/net/ipv6/conf/" + dev + "/"
		write(dir+"forwarding", "0")
		ra := "1"
		if dev == "eth1" {
			ra = "0"
		}
		write(dir+"accept_ra", ra)
	}
	return p
}

func TestForwardRestart(t *testing.T) {
	e, j, _, clock, q := fixture(t)
	p := labProc(t)
	e.proc = p
	apply := Request{Op: "apply", Base: q.Base, Next: q.Config.Revision, Action: &Action{Forward: "ipv6"}}
	verify := func(dev, name string, want int) {
		t.Helper()
		if val, err := p.get("ipv6", dev, name); val != want || err != nil {
			t.Fatal(dev, name, val, err)
		}
	}
	for _, mode := range []string{"crash", "timeout", "confirm"} {
		if _, err := e.Handle(apply); err != nil {
			t.Fatal(err)
		}
		verify("all", "forwarding", 1)
		verify("default", "accept_ra", 2)
		verify("eth0", "accept_ra", 2)
		verify("eth1", "accept_ra", 0)
		switch mode {
		case "crash":
			if err := e.start(); err != nil {
				t.Fatal(err)
			}
		case "timeout":
			*clock = clock.Add(121 * time.Second)
			if err := e.Tick(); err != nil {
				t.Fatal(err)
			}
		case "confirm":
			if _, err := e.Handle(Request{Op: "confirm", Base: q.Base, Next: apply.Next}); err != nil {
				t.Fatal(err)
			}
			if !j.r.Managed.IPv6 {
				t.Fatal("missing preference")
			}
			if err := p.set("ipv6", "all", "forwarding", 0); err != nil {
				t.Fatal(err)
			}
			if err := e.start(); err != nil {
				t.Fatal(err)
			}
			verify("all", "forwarding", 1)
			return
		}
		verify("all", "forwarding", 0)
		verify("default", "accept_ra", 1)
		verify("eth1", "accept_ra", 0)
		if j.r.Pending != nil || j.r.Trial != nil {
			t.Fatal("pending")
		}
	}
}

func TestActionValidation(t *testing.T) {
	e, _, _, _, q := fixture(t)
	e.proc = labProc(t)
	q.Action = &Action{Forward: "ipv6"}
	for _, req := range []Request{q, {Op: "live", Config: q.Config}, {Op: "apply", Base: q.Base, Next: q.Config.Revision, Action: &Action{Forward: "../ipv4"}}, {Op: "apply", Base: q.Base, Next: q.Config.Revision, Action: &Action{Forward: "ipv4", Edit: &Edit{}}}} {
		if _, err := e.Handle(req); err == nil {
			t.Fatal("invalid action accepted")
		}
	}
}

func TestLiveOrderAndConcurrentWriter(t *testing.T) {
	const sample = `{"nftables":[
 {"table":{"family":"ip","name":"filter","handle":1}},
 {"chain":{"family":"ip","table":"filter","name":"INPUT","handle":3,"type":"filter","hook":"input","prio":0}},
 {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":21,"comment":"other","expr":[{"accept":null}]}},
 {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":30,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":24680}},{"counter":{"packets":8,"bytes":256}},{"accept":null}]}}]}`
	raw := sample
	k := NewKernel(protected)
	writes := 0
	k.Run = func(s string, args ...string) ([]byte, error) {
		switch args[0] {
		case "-j":
			return []byte(raw), nil
		case "-c":
			if !strings.Contains(s, "handle 30 tcp dport 24681 counter packets 8 bytes 256 drop") {
				t.Fatal(s)
			}
			raw = strings.Replace(sample, "24680", "24682", 1)
		default:
			writes++
		}
		return nil, nil
	}
	chains, _, err := k.scanLive()
	if err != nil || len(chains) != 1 {
		t.Fatal(err)
	}
	rows := chains[0].Rules
	if len(rows) != 2 || rows[0].Edit != nil || rows[1].Number != 2 || rows[1].Edit == nil {
		t.Fatal(rows)
	}
	edit := *rows[1].Edit
	edit.Port = 22
	if _, err = k.planEdit(edit); err == nil {
		t.Fatal("management")
	}
	edit.Port = 24681
	edit.Action = "drop"
	p, err := k.planEdit(edit)
	if err != nil {
		t.Fatal(err)
	}
	if err = k.replace(*p, false); !errors.Is(err, stale) {
		t.Fatal(err)
	}
	if err = k.replace(*p, true); err != nil || writes != 0 {
		t.Fatal(err, writes)
	}
	for _, wrong := range []string{
		strings.Replace(sample, "24680", "8080", 1),
		strings.Replace(sample, `"=="`, `"!="`, 1),
		strings.Replace(sample, `"handle":30`, `"handle":30,"comment":"integration"`, 1),
		strings.ReplaceAll(sample, `"INPUT"`, `"DOCKER"`),
		strings.Replace(sample, `"counter":{"packets":8,"bytes":256}`, `"limit":{"rate":1}`, 1),
	} {
		raw = wrong
		_, eligible, err := k.scanLive()
		if err != nil || len(eligible) > 0 {
			t.Fatal(err, eligible)
		}
	}
}

func TestFilterCompiler(t *testing.T) {
	s := config("a")
	r := s.Rules[0]
	r.Proto = "tcp"
	r.Action = "accept"
	r.DPort = "443"
	r.Logging = 1
	r.Rate = 8
	r.Connections = 3
	s.Rules[0] = r
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	rules := (logMode{live: true}).compile(s, "ip6", protected, 1)
	body := fmt.Sprint(rules[3])
	for _, part := range []string{"ipv6-icmp accept", "tcp dport 22 accept", "ct count over 3", "limit rate over 8/second", "log prefix", "counter accept"} {
		if !strings.Contains(body, part) {
			t.Fatal(part, body)
		}
	}
	var counterRow object
	if err := json.Unmarshal([]byte(`{"expr":[{"counter":{"packets":3,"bytes":55}}]}`), &counterRow); err != nil {
		t.Fatal(err)
	}
	if v, ok := counter(counterRow); !ok || v.Packets != 3 || v.Bytes != 55 {
		t.Fatal(v)
	}
}
