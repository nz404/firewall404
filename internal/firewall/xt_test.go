package firewall

import (
	"encoding/json"
	"strings"
	"testing"

	"firewall404/internal/migration/legacy"
)

func TestOpaqueComment(t *testing.T) {
	name := legacy.Chains[3] + "_A"
	for _, tc := range []struct {
		tag string
		ok  bool
	}{{legacy.Marker, true}, {legacy.Marker + "-77", true}, {"admin", false}, {"invalid " + legacy.Marker, false}} {
		inv := inventory{"ip filter": {{"chain", object{Name: name}}, {"rule", object{Chain: name, Handle: 2, Expr: []map[string]json.RawMessage{{"xt": json.RawMessage(`{"type":"match","name":"comment"}`)}}}}}}
		err := inv.resolveLegacyComments(func(f, table string) ([]byte, error) {
			return []byte("-A " + name + " -m comment --comment " + tc.tag + " -j ACCEPT\n"), nil
		})
		if (err == nil) != tc.ok {
			t.Fatal(tc, err)
		}
		if !tc.ok {
			continue
		}
		b, err := inv.handoff("begin")
		if err != nil || !strings.Contains(b, "insert rule ip filter "+name+" return") {
			t.Fatal(err, b)
		}
		if _, err = inv.handoff("confirm"); err == nil {
			t.Fatal("unprepared cutover accepted")
		}
	}
}
func TestNoUnrelatedSetInterference(t *testing.T) {
	_, err := inspect([]byte(`{"nftables":[{"set":{"family":"ip","table":"filter","name":"external","type":["ipv4_addr","inet_service"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
}
