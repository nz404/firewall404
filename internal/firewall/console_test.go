package firewall

import (
	"strings"
	"testing"
	"time"
)

func TestSafeExpiry(t *testing.T) {
	e, _, _, clock, q := fixture(t)
	k := NewKernel(protected)
	e.kernel = k
	writes := 0
	foreign := false
	k.Run = func(input string, args ...string) ([]byte, error) {
		if args[0] == "-j" {
			if foreign {
				return []byte(`{"nftables":[{"table":{"family":"ip","name":"firewall404","handle":1}}]}`), nil
			}
			return []byte(`{"nftables":[]}`), nil
		}
		if args[0] == "-f" {
			writes++
			if strings.Contains(input, "flush") {
				t.Fatal(input)
			}
		}
		return nil, nil
	}
	pause := Request{Op: "safe/pause"}
	if _, err := e.Handle(pause); err == nil {
		t.Fatal("web peer paused rules")
	}
	if _, err := e.Console(q); err == nil {
		t.Fatal("root passthrough")
	}
	foreign = true
	if _, err := e.Console(pause); err == nil || e.pauseID != "" || writes != 0 {
		t.Fatal("foreign table accepted")
	}
	foreign = false
	r, err := e.Console(pause)
	if err != nil || !r.Paused || r.Deadline-r.Now != 120000 {
		t.Fatal(r, err)
	}
	if _, err = e.Handle(q); err == nil {
		t.Fatal("apply while paused")
	}
	if _, err = e.Console(Request{Op: "safe/keep", Next: "wrong"}); err == nil {
		t.Fatal("wrong ticket")
	}
	*clock = clock.Add(120 * time.Second)
	if err = e.Tick(); err != nil || e.pauseID != "" || writes != 1 {
		t.Fatal(err, writes)
	}
	if _, err = e.Console(Request{Op: "safe/keep", Next: r.Proof}); err == nil {
		t.Fatal("late confirmation")
	}
	if _, err = e.Handle(q); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Console(pause); err == nil {
		t.Fatal("pending trial ignored")
	}
}
