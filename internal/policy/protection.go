package policy

import (
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

type Protection struct {
	IP    string   `json:"ip"`
	LAN   string   `json:"lan"`
	DMZ   string   `json:"dmz"`
	Force bool     `json:"force,omitempty"`
	DoT   bool     `json:"dot,omitempty"`
	DoH   bool     `json:"doh,omitempty"`
	Feeds []Source `json:"feeds,omitempty"`
	Apps  []string `json:"apps,omitempty"`
	Allow []string `json:"allow,omitempty"`
}

type Source struct {
	Kind string `json:"kind"`
	URL  string `json:"url"`
}

const (
	Drop4  = "https://www.spamhaus.org/drop/drop_v4.json"
	Drop6  = "https://www.spamhaus.org/drop/drop_v6.json"
	Feodo  = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
	Hagezi = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/"
)

func Catalog() []Source {
	return []Source{
		{"ip", Drop4}, {"ip", Drop6}, {"ip", Feodo}, {"ip", Hagezi + "ips/tif.txt"},
		{"malware", Hagezi + "wildcard/tif.mini-onlydomains.txt"},
		{"phishing", Hagezi + "wildcard/fake-onlydomains.txt"},
		{"ads", Hagezi + "wildcard/light-onlydomains.txt"},
		{"apps", Hagezi + "wildcard/native.tiktok.extended-onlydomains.txt"},
		{"doh", Hagezi + "ips/doh.txt"}, {"doh-domain", Hagezi + "wildcard/doh-onlydomains.txt"},
	}
}
func (s Source) IsIP() bool { return s.Kind == "ip" || s.Kind == "doh" }

func Domain(v string) bool {
	if len(v) > 253 || !strings.Contains(v, ".") {
		return false
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return false
	}
	for _, part := range strings.Split(v, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}
func (z *ZoneConfig) Guard() *Protection {
	if z == nil {
		return nil
	}
	return z.Protection
}

func (z *ZoneConfig) DNSMode(dev string) string {
	if z.Guard() != nil {
		for _, g := range z.Groups {
			if slices.Contains(g.Interfaces, dev) {
				switch g.Name {
				case "LAN":
					return z.Protection.LAN
				case "DMZ":
					return z.Protection.DMZ
				}
			}
		}
	}
	return "off"
}
func (p *Protection) Sources() []Source {
	if p == nil {
		return nil
	}
	out := slices.Clone(p.Feeds)
	if p.DoH {
		for _, s := range Catalog() {
			if s.Kind == "doh" || s.Kind == "doh-domain" {
				out = append(out, s)
			}
		}
	}
	return out
}

func (z *ZoneConfig) validateProtection() error {
	p := z.Guard()
	if p == nil {
		return nil
	}
	fail := errors.New("Setelan proteksi tidak valid atau DNS belum aktif di zona")
	valid := func(s string) bool { return s == "off" || s == "monitor" || s == "block" }
	if !valid(p.IP) || !valid(p.LAN) || !valid(p.DMZ) || len(p.Feeds) > 10 || len(p.Apps) > 128 || len(p.Allow) > 256 {
		return fail
	}
	if (p.Force || p.DoT || p.DoH) && p.LAN != "block" {
		return fail
	}
	for name, mode := range map[string]string{"LAN": p.LAN, "DMZ": p.DMZ} {
		if mode == "off" {
			continue
		}
		if !z.Enabled || z.Services == nil {
			return fail
		}
		found := false
		for _, g := range z.Groups {
			if g.Name != name {
				continue
			}
			for _, dev := range g.Interfaces {
				ok := slices.ContainsFunc(z.Services.Scopes, func(s Scope) bool { return s.Device == dev && s.DNS })
				if name == "LAN" && p.Force && !ok {
					return fail
				}
				found = found || ok
			}
		}
		if !found {
			return fail
		}
	}
	dns := p.LAN != "off" || p.DMZ != "off"
	seen := map[string]bool{}
	hasIP := false
	for _, s := range p.Sources() {
		u, err := url.Parse(s.URL)
		if err != nil || len(s.URL) > 512 || u.Scheme != "https" || strings.HasSuffix("."+u.Hostname(), ".abuseipdb.com") || !Domain(u.Hostname()) || u.Host != u.Hostname() || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || seen[s.URL] {
			return fail
		}
		seen[s.URL] = true
		for _, c := range Catalog() {
			if c.URL == s.URL && c.Kind != s.Kind {
				return fail
			}
		}
		switch s.Kind {
		case "ip":
			hasIP = true
		case "malware", "phishing", "ads", "apps":
			if !dns {
				return fail
			}
		case "doh", "doh-domain":
			if !p.DoH || !slices.Contains(Catalog(), s) {
				return fail
			}
		default:
			return fail
		}
	}
	if (p.IP != "off") != hasIP || !dns && (len(p.Apps) > 0 || !hasIP) {
		return fail
	}
	for _, v := range p.Apps {
		if !Domain(v) {
			return fail
		}
	}
	for _, v := range p.Allow {
		if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" && !a.Is4In6() && a.String() == v {
			continue
		}
		if !Domain(v) {
			return fail
		}
	}
	return nil
}
