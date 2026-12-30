package web

import (
	"firewall404/internal/firewall"
	"firewall404/internal/policy"
	"firewall404/internal/transition"
	"testing"
)

func TestSharedPolicy(t *testing.T) {
	h := &policy.HA{Device: "lan0", VIP: "192.0.2.254", VRID: 44, Link: "sync0", Local: "10.40.0.2", Peer: "10.40.0.1", Witness: "10.40.0.3"}
	c := configuration{Backend: "auto", Zones: &policy.ZoneConfig{Enabled: true, HA: h, Groups: []policy.Zone{{Name: "LAN", Interfaces: []string{"lan0"}}}}, Rules: []row{}, Aliases: []alias{}}
	remote := share(c)
	remote.LogDefaults = true
	got, err := mergeShared(c, remote)
	if err != nil || got.Zones.HA != h || !got.Zones.LogDefaults || c.Zones.LogDefaults || got.Backend != c.Backend {
		t.Fatal(err)
	}
	remote.Rules = []row{{}}
	if _, err = mergeShared(c, remote); err == nil {
		t.Fatal("invalid rule")
	}
	remote = share(c)
	remote.Groups = nil
	if _, err = mergeShared(c, remote); err == nil {
		t.Fatal("different topology")
	}
	remote = share(c)
	remote.VRID++
	if _, err = mergeShared(c, remote); err == nil {
		t.Fatal("different pair")
	}
	for _, v := range []string{h.Peer, h.Local, "8.8.8.8", "::1", "10.0.0.3\n"} {
		h.Witness = v
		if err = h.Validate(c.Zones); err == nil {
			t.Fatal(v)
		}
	}
}

type standbyClient struct{ zoneClient }

func (c standbyClient) Call(q firewall.Request) (firewall.Reply, error) {
	if q.Op == "ha" {
		st := &firewall.HAStatus{Running: true, WitnessOnline: true}
		st.Owner = "10.40.0.1"
		return firewall.Reply{HA: st}, nil
	}
	return c.zoneClient.Call(q)
}
func TestHAReviewAndCommit(t *testing.T) {
	b := fixture(t)
	b.s.fw = standbyClient{zoneClient{b.s.fw.(*fake)}}
	b.s.coord = transition.New(b.s.db, b.s.fw, persist)
	b.login("admin", "", 200)
	h := &policy.HA{Device: "lan0", VIP: "192.0.2.254", VRID: 44, Link: "sync0", Local: "10.40.0.2", Peer: "10.40.0.1", Witness: "10.40.0.3"}
	z := &policy.ZoneConfig{Enabled: true, HA: h, Groups: []policy.Zone{{Name: "LAN", Interfaces: []string{"lan0"}}}}
	q := object{"revision": b.call("state", nil, 200)["revision"], "zones": z}
	q["zoneProof"] = b.call("zones/preview", q, 200)["zoneProof"]
	q["password"] = pass
	rev := b.call("zones/apply", q, 200)["revision"]
	b.call("confirm", object{"revision": rev}, 200)
	b.s.pullHA = func(*policy.HA) (sharedPolicy, error) {
		return sharedPolicy{Format: 1, VIP: h.VIP, VRID: h.VRID, Groups: z.Groups, Rules: []row{}, Aliases: []alias{}, LogDefaults: true}, nil
	}
	q = object{"revision": rev, "password": pass}
	b.call("ha/sync", q, 400)
	review := b.call("ha/sync/preview", q, 200)
	if review["comparison"] == nil {
		t.Fatal("missing diff")
	}
	q["zoneProof"] = review["zoneProof"]
	rev = b.call("ha/sync", q, 200)["revision"]
	b.call("cancel", object{"revision": rev}, 200)
	b.call("ha/sync", q, 400)
	q["zoneProof"] = b.call("ha/sync/preview", q, 200)["zoneProof"]
	rev = b.call("ha/sync", q, 200)["revision"]
	b.call("confirm", object{"revision": rev}, 200)
	_, committed, err := b.s.current()
	if err != nil || !committed.Config.Zones.LogDefaults || !committed.Config.Zones.HA.Equal(h) {
		t.Fatal(err)
	}
}
