package policy

import (
	"strings"
	"testing"
)

func TestProtectionValidation(t *testing.T) {
	p := &Protection{IP: "block", LAN: "off", DMZ: "off", Feeds: []Source{{"ip", Drop6}}}
	z := &ZoneConfig{Protection: p, Groups: []Zone{}}
	if err := z.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"http://feeds.example/list", "https://127.0.0.1/a", "https://user@feeds.example/a", "https://feeds.example:443/a", "https://feeds.example/a?key=secret", "https://localhost/data"} {
		p.Feeds[0].URL = url
		if z.Validate() == nil {
			t.Fatal(url)
		}
	}
	p.Feeds[0].URL = Drop4
	p.Force = true
	if z.Validate() == nil {
		t.Fatal("forced DNS requires LAN block")
	}
	p.LAN = "block"
	if z.Validate() == nil {
		t.Fatal("missing resolver")
	}
	z.Enabled = true
	z.Groups = []Zone{{Name: "LAN", Interfaces: []string{"eth0"}}}
	z.Services = &Services{Scopes: []Scope{{Device: "eth0", Address: "192.0.2.1/24", DNS: true}}, Forwarders: []string{"192.0.3.1"}}
	if err := z.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Apps = []string{"a.test\nserver=bad"}
	if z.Validate() == nil {
		t.Fatal("dnsmasq directive injection")
	}
}
func TestFeedParse(t *testing.T) {
	source := Source{Kind: "ip", URL: "https://example.org/list"}
	for _, v := range []string{"", "  # empty", "1.2.3.4\nerror", "0.0.0.0/0", "1.2.3.4/24", "::ffff:192.0.2.1", "1.2.3.4 ; drop", "fe80::1%lan", "::/0", strings.Repeat("x", MaxFeedBytes+1)} {
		if _, err := ParseFeed(source, v); err == nil {
			t.Fatal("invalid list accepted")
		}
	}
	got, err := ParseFeed(source, "# networks\r\n192.0.2.1\n192.0.2.1\n2001:db8::/32")
	if err != nil || len(got) != 2 {
		t.Fatal(err, got)
	}
	if _, err = ParseFeed(Source{Kind: "ip", URL: Drop4}, `{"cidr":"192.0.2.0/24"}`); err == nil {
		t.Fatal("missing trailer")
	}
	source.Kind = "apps"
	got, err = ParseFeed(source, "*.Game.EXAMPLE\n")
	if err != nil || got[0] != "game.example" {
		t.Fatal(err)
	}
	for _, v := range []string{"<html>", "test", "google.com\naddress=/bad/", "-bad.example", "192.0.2.1"} {
		if _, err = ParseFeed(source, v); err == nil {
			t.Fatal(v)
		}
	}
}
