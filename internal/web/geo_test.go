package web

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"firewall404/internal/policy"
	"firewall404/internal/transition"
)

func TestGeoPrepare(t *testing.T) {
	b := fixture(t)
	s := b.s
	a := actor{IP: "192.0.2.1", SID: "one"}
	calls := 0
	fetch := func(context.Context, string) ([]byte, error) {
		calls++
		if calls > 1 {
			return nil, errors.New("offline")
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		gz.Write([]byte("0.0.0.0,1.1.1.0,ZZ\n1.1.1.1,1.1.1.1,AU\n1.1.1.2,255.255.255.255,ZZ\n::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ\n"))
		gz.Close()
		return buf.Bytes(), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.prepareGeo(t.Context(), a, "AU", fetch)
	if err != nil {
		t.Fatal(err)
	}
	g := res.(policy.GeoIP)
	g.Zone = "WAN"
	g.Direction = "in"
	if g.Data != "" || s.hydrateGeo(actor{SID: "two"}, &g, nil) == nil {
		t.Fatal("unsafe draft")
	}
	g.Admin = "203.0.113.5"
	if err = s.hydrateGeo(a, &g, nil); err != nil || g.Admin != a.IP || g.Data == "" {
		t.Fatal("admin or data binding", err)
	}
	if _, err = s.prepareGeo(t.Context(), a, "AU", fetch); err != nil || calls != 1 {
		t.Fatal("month cache")
	}
	later := s.now().AddDate(0, 1, 0)
	s.now = func() time.Time { return later }
	if _, err = s.prepareGeo(t.Context(), a, "AU", fetch); err == nil || s.geo.draft.Digest != g.Digest {
		t.Fatal("last good lost")
	}
	meta := g
	meta.Data = ""
	if err = s.hydrateGeo(a, &meta, &g); err != nil || !meta.Equal(&g) {
		t.Fatal("other zone changes lost GeoIP")
	}
}
func TestGeoWebLifecycle(t *testing.T) {
	b := fixture(t)
	b.s.fw = zoneClient{b.s.fw.(*fake)}
	b.s.coord = transition.New(b.s.db, b.s.fw, persist)
	b.login("admin", "", 200)
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write([]byte("0.0.0.0,1.1.1.0,ZZ\n1.1.1.1,1.1.1.1,AU\n1.1.1.2,255.255.255.255,ZZ\n::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ\n"))
	w.Close()
	b.s.geo.raw = buf.Bytes()
	b.s.geo.month = b.s.now().UTC().Format("2006-01")
	meta := b.call("geo/prepare", object{"countries": "AU"}, 200)
	meta["zone"] = "WAN"
	meta["direction"] = "in"
	zones := object{"enabled": true, "groups": []object{{"name": "WAN", "interfaces": []string{"wan0"}}}, "geoip": meta}
	change := func(z object) {
		q := object{"revision": b.call("state", nil, 200)["revision"], "zones": z, "password": pass}
		q["zoneProof"] = b.call("zones/preview", q, 200)["zoneProof"]
		rev := b.call("zones/apply", q, 200)["revision"]
		b.call("confirm", object{"revision": rev}, 200)
	}
	change(zones)
	saved := b.call("state", nil, 200)["zones"].(object)
	if saved["geoip"].(object)["data"] != nil {
		t.Fatal("full dataset in state")
	}
	saved["logDefaults"] = true
	change(saved)
	backup := b.call("backup", nil, 200)
	if backup["zones"].(object)["geoip"].(object)["data"] == nil {
		t.Fatal("backup missing dataset")
	}
	delete(saved, "geoip")
	change(saved)
	if b.call("state", nil, 200)["zones"].(object)["geoip"] != nil {
		t.Fatal("disable failed")
	}
	b.s.geo.draft = nil
	b.s.geo.raw = nil
	backup["revision"] = b.call("state", nil, 200)["revision"]
	review := b.call("restore/preview", backup, 200)
	backup["zoneProof"] = review["zoneProof"]
	backup["network"].(object)["proof"] = review["proof"]
	rev := b.call("restore", backup, 200)["revision"]
	b.call("confirm", object{"revision": rev}, 200)
	if b.call("state", nil, 200)["zones"].(object)["geoip"].(object)["digest"] != meta["digest"] {
		t.Fatal("offline restore failed")
	}
}
func TestGeoLiveDownload(t *testing.T) {
	month := os.Getenv("FW404_GEO_LIVE")
	if month == "" {
		t.SkipNow()
	}
	raw, err := fetchGeo(t.Context(), month)
	if err != nil {
		t.Fatal(err)
	}
	g, err := policy.SelectGeo(bytes.NewReader(raw), month, "ID")
	if err != nil {
		t.Fatal(err)
	}
	t.Log(g.Count, "Indonesia ranges from the official endpoint")
}
