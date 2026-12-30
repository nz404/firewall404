package web

import (
	"database/sql"
	"testing"

	"firewall404/internal/firewall"
	"firewall404/internal/transition"
)

type zoneClient struct{ *fake }

func (c zoneClient) Call(q firewall.Request) (firewall.Reply, error) {
	if q.Op == "wg/client" && q.WG != nil && q.WG.Server == "test" && q.WG.Peer == "phone" {
		return firewall.Reply{WGClient: "test-only profile"}, nil
	}
	r, err := c.fake.Call(q)
	if q.Op == "preview" {
		r.ZoneProof = "review"
	}
	return r, err
}

func TestZonesWeb(t *testing.T) {
	b := fixture(t)
	b.s.fw = zoneClient{b.s.fw.(*fake)}
	b.s.coord = transition.New(b.s.db, b.s.fw, persist)
	b.login("admin", "", 200)
	b.call("users/create", object{"username": "read", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	viewer := browser{T: t, s: b.s}
	viewer.login("read", "", 200)
	viewer.call("ha", nil, 403)
	viewer.call("ha/sync/preview", map[string]any{}, 403)
	viewer.call("routing", nil, 403)
	viewer.call("inspection", nil, 403)
	viewer.call("inspection/update", map[string]any{}, 403)
	viewer.call("shaping", nil, 403)
	viewer.call("multiwan", nil, 403)
	viewer.call("protection", nil, 403)
	viewer.call("geo/prepare", object{"countries": "ID"}, 403)
	for _, op := range []string{"wg/status", "wg/new", "wg/client"} {
		viewer.call(op, object{}, 403)
	}
	b.call("wg/client", object{}, 403)
	result := b.call("wg/client", object{"server": "test", "peer": "phone", "password": pass}, 200)
	if result["profile"] != "test-only profile" || result["qr"] == nil {
		t.Fatal("missing client profile or QR")
	}
	for _, op := range []string{"zones/preview", "zones/apply", "rollback/preview"} {
		viewer.call(op, object{}, 403)
	}
	base := b.call("state", nil, 200)["revision"]
	zones := object{"enabled": true, "groups": []object{{"name": "WAN", "interfaces": []string{"wan0"}}, {"name": "LAN", "interfaces": []string{"lan0"}}},
		"services": object{"scopes": []object{{"device": "lan0", "address": "192.0.2.1/24", "dns": true}}, "forwarders": []string{"198.51.100.53"}, "hosts": []object{}}}
	zones["protection"] = object{"ip": "off", "lan": "monitor", "dmz": "off", "apps": []string{"game.example"}}
	q := object{"revision": base, "zones": zones}
	b.call("zones/apply", q, 409)
	q["zoneProof"] = b.call("zones/preview", q, 200)["zoneProof"]
	other := browser{T: t, s: b.s}
	other.login("admin", "", 200)
	other.call("zones/apply", q, 403)
	q["password"] = pass
	other.call("zones/apply", q, 409)
	next := b.call("zones/apply", q, 200)["revision"]
	var raw string
	if err := b.s.db.QueryRow("SELECT value FROM meta WHERE key='firewall404_zones'").Scan(&raw); err != sql.ErrNoRows {
		t.Fatal("early commit", err)
	}
	other.call("confirm", object{"revision": next}, 403)
	b.call("confirm", object{"revision": next}, 200)
	if err := Initialize(b.s.db); err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		if got := viewer.call("state", nil, 200)["zones"]; (got != nil) != want {
			t.Fatal(got)
		}
	}
	check(true)
	if viewer.call("state", nil, 200)["zones"].(object)["protection"] != nil {
		t.Fatal("viewer received protection settings")
	}
	if viewer.call("state", nil, 200)["zones"].(object)["services"] != nil {
		t.Fatal("viewer received service configuration")
	}
	backup := b.call("backup", nil, 200)
	if backup["version"] != float64(5) || backup["zones"] == nil || backup["zones"].(object)["services"] == nil {
		t.Fatal(backup)
	}
	undo := object{"revision": next}
	b.call("rollback", undo, 409)
	undo["zoneProof"] = b.call("rollback/preview", undo, 200)["zoneProof"]
	next = b.call("rollback", undo, 200)["revision"]
	b.call("confirm", object{"revision": next}, 200)
	check(false)
	backup["revision"] = next
	b.call("restore", backup, 409)
	pre := b.call("restore/preview", backup, 200)
	backup["zoneProof"] = pre["zoneProof"]
	backup["network"].(object)["proof"] = pre["proof"]
	next = b.call("restore", backup, 200)["revision"]
	b.call("confirm", object{"revision": next}, 200)
	check(true)
	next = b.call("aliases", object{"name": "dns", "ports": "53", "operation": "create", "revision": next}, 200)["revision"]
	b.call("confirm", object{"revision": next}, 200)
	check(true)
}
