package firewall

import (
	"testing"
	"time"

	"firewall404/internal/policy"
)

func TestProtectionDNSLog(t *testing.T) {
	l := &matchLog{}
	w := &dnsLog{log: l, domains: map[string]string{"bad.example": "apps"}, allow: map[string]bool{"good.bad.example": true}, action: "block"}
	w.Write([]byte("dnsmasq: 1 192.0.2.2/123 query[A] a.ba"))
	w.Write([]byte("d.example from 192.0.2.2\nquery[AAAA] good.bad.example from 192.0.2.3\n"))
	r := l.report(time.Now())
	if len(r.Events) != 1 || r.Events[0].Target != "a.bad.example" || r.Hits["apps"] != 1 {
		t.Fatal(r)
	}
	for range 300 {
		l.add(Match{Time: time.Now().UnixMilli(), Source: "apps", Client: "test", Target: "domain", Action: "block"})
	}
	if len(l.report(time.Now()).Events) != 256 || len(l.report(time.Now().Add(6*time.Minute)).Events) != 0 {
		t.Fatal("retention")
	}
}
func TestProtectionRefusesForeignTable(t *testing.T) {
	k := NewKernel(nil)
	inv := inventory{guardKey: []entry{{kind: "table", object: object{Handle: 1}}, {kind: "rule", object: object{Comment: "admin"}}}}
	if script, err := k.guardScript(inv, nil); script != "" || err != nil {
		t.Fatal("Off affected foreign table")
	}
	if _, err := k.guardScript(inv, &policy.ZoneConfig{Protection: &policy.Protection{IP: "block"}}); err == nil {
		t.Fatal("would overwrite foreign rules")
	}
	inv[guardKey] = append(inv[guardKey], entry{kind: "rule", object: object{Comment: guardMark}})
	if _, err := k.guardScript(inv, nil); err == nil {
		t.Fatal("would delete admin rule")
	}
}
