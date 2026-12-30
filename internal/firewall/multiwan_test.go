package firewall

import (
	"firewall404/internal/policy"
	"testing"
	"time"
)

func TestWANHysteresis(t *testing.T) {
	w := wanState{}
	c := &policy.MultiWAN{Interval: 3, Down: 2, Up: 3, Delay: 5, Links: []policy.Uplink{
		{Device: "backup", Priority: 50}, {Device: "main", Priority: 10},
	}}
	w.setConfig(c)
	check := func(seconds, backup, main int, want string) {
		t.Helper()
		w.observe([]int{backup, main}, time.Unix(int64(seconds), 0))
		w.selected = w.choose()
		if w.selected[4] != want {
			t.Fatalf("at %d selected %s, expected %s", seconds, w.selected[4], want)
		}
	}
	check(0, 2, 1, "main")
	check(3, 2, 0, "main")
	check(6, 2, 0, "main")
	check(9, 2, 1, "main")
	check(12, 2, 0, "main")
	check(18, 1, 0, "backup")
	check(21, 0, 0, "backup")
	check(27, 0, 0, "backup")
	check(30, 0, 2, "backup")
	check(33, 0, 1, "backup")
	check(36, 0, 0, "backup")
	check(39, 0, 1, "backup")
	check(42, 0, 1, "backup")
	check(45, 0, 1, "main")
}
func TestMultiWANForeignTable(t *testing.T) {
	inv := inventory{wanTable: []entry{{kind: "table", object: object{Handle: 7}}, {kind: "rule", object: object{Comment: "admin"}}}}
	if script, err := wanScript(inv, nil); err != nil || script != "" {
		t.Fatal("disabled should ignore foreign table")
	}
	if _, err := wanScript(inv, &policy.ZoneConfig{MultiWAN: &policy.MultiWAN{}}); err == nil {
		t.Fatal("adopted foreign table")
	}
	inv[wanTable] = append(inv[wanTable], entry{kind: "rule", object: object{Comment: wanOwner}})
	if _, err := wanScript(inv, nil); err == nil {
		t.Fatal("removed mixed ownership table")
	}
}
