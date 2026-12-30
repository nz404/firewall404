package policy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func geoFixture(s string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	gz.Write([]byte(s))
	gz.Close()
	return b.Bytes()
}
func TestGeoInput(t *testing.T) {
	csv := "0.0.0.0,1.1.1.0,ZZ\n1.1.1.1,1.1.1.1,AU\n1.1.1.2,255.255.255.255,ZZ\n::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ\n"
	g, err := SelectGeo(bytes.NewReader(geoFixture(csv)), "2026-12", "AU")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := g.Ranges()
	if err != nil || len(entries) != 1 || entries[0] != "1.1.1.1" {
		t.Fatal(entries, err)
	}
	g.Data += "a"
	if _, err = g.Ranges(); err == nil {
		t.Fatal("corrupt data")
	}
	for _, raw := range []string{csv[:40], strings.Replace(csv, "1.1.1.2", "1.1.1.3", 1), strings.Replace(csv, "1.1.1.2", "1.1.1.1", 1), strings.Replace(csv, "AU", "xx", 1)} {
		if _, err := SelectGeo(bytes.NewReader(geoFixture(raw)), "2026-12", "AU"); err == nil {
			t.Fatal("accepted malformed CSV")
		}
	}
	for _, v := range []string{"ZZ", "AU,AU", "AU,", "aU", "US;", "AU,US"} {
		if _, err := SelectGeo(bytes.NewReader(geoFixture(csv)), "2026-12", v); err == nil {
			t.Fatal(v)
		}
	}
}
func TestGeoPolicyAndPrivilegedParsing(t *testing.T) {
	g := &GeoIP{Zone: "WAN", Admin: "192.0.2.10", Month: "2026-12", Countries: "ID", Direction: "in", Count: 1}
	z := &ZoneConfig{Enabled: true, Groups: []Zone{{Name: "WAN", Interfaces: []string{"wan0"}}}, GeoIP: g}
	pack := func(raw string) { g.Data = base64.StdEncoding.EncodeToString(geoFixture(raw)); g.Digest = g.digest() }
	pack("192.0.2.1,192.0.2.5,ID\n")
	if err := z.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Ranges(); err != nil {
		t.Fatal(err)
	}
	for _, modify := range []func(*GeoIP){
		func(p *GeoIP) { p.Zone = "LAN" }, func(p *GeoIP) { p.Admin = "10.0.0.1/8" }, func(p *GeoIP) { p.Direction = "forward" },
		func(p *GeoIP) { p.Month = "2026-13" }, func(p *GeoIP) { p.Count = MaxGeoRanges + 1 },
	} {
		next, meta := *z, *g
		modify(&meta)
		next.GeoIP = &meta
		if next.Equal(z) || next.Validate() == nil {
			t.Fatal("invalid GeoIP policy accepted")
		}
	}
	for _, raw := range []string{"192.0.2.1,192.0.2.5,US\n", "192.0.2.5,192.0.2.1,ID\n", "192.0.2.1,192.0.2.5; flush ruleset,ID\n", "fe80::1%eth0,fe80::2,ID\n", "192.0.2.1,::1,ID\n"} {
		pack(raw)
		if _, err := g.Ranges(); err == nil {
			t.Fatal("invalid privileged data accepted")
		}
	}
	z.Enabled = false
	if z.Validate() == nil {
		t.Fatal("GeoIP without zone filtering")
	}
}
func TestGeoOfficial(t *testing.T) {
	path := os.Getenv("FW404_GEO_CSV")
	if path == "" {
		t.SkipNow()
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g, err := SelectGeo(f, "2026-12", "US,ID")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := g.Ranges()
	if err != nil || len(entries) < 50000 {
		t.Fatal(err)
	}
	t.Log(len(entries), "ranges", len(g.Data), "bytes")
}
