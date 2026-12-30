package integration

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

func geoInput(t *testing.T, month, codes string) *policy.GeoIP {
	t.Helper()
	const fixture = `0.0.0.0,192.0.2.1,ZZ
192.0.2.2,192.0.3.2,ID
192.0.3.3,255.255.255.255,ZZ
::,2001:db8:2::1,ZZ
2001:db8:2::2,2001:db8:3::2,ID
2001:db8:3::3,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ
`
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write([]byte(fixture))
	w.Close()
	g, err := policy.SelectGeo(&buf, month, codes)
	if err != nil {
		t.Fatal(err)
	}
	g.Admin = "198.51.100.1"
	g.Zone = "EDGE"
	g.Direction = "in"
	return g
}

func TestGeoTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_GEO_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" || strings.TrimSpace(cmd(t, "nft", "list", "ruleset")) != "" {
		t.Fatal("refusing non-empty namespace")
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	edge := zonePeer(t, "2", "edge0")
	lan := zonePeer(t, "3", "lan0")
	for _, port := range []string{"22", "2222", "41000"} {
		zoneListener(t, port)
	}
	for _, path := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		if err = os.WriteFile("/proc/sys/net/"+path, []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd(t, "nft", "add", "table", "inet", "admin_test")
	base := policy.Snapshot{Format: 1, Revision: strings.Repeat("0", 32), Backend: "nft", Rules: []policy.Rule{}}
	path := filepath.Join(t.TempDir(), "rules.json")
	raw, _ := json.Marshal(base)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	k := firewall.NewKernel([]int{22, 2222, 9443})
	k.Panel = panel.Config{Host: netip.MustParseAddr("::"), Port: 9443, Allow: "198.51.100.0/24"}
	e, err := firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	send := func(q firewall.Request) firewall.Reply {
		t.Helper()
		r, err := e.Handle(q)
		if err != nil {
			t.Fatal(q.Op, err)
		}
		return r
	}
	proposal := func(id string, g *policy.GeoIP) firewall.Request {
		s := base
		s.Revision = strings.Repeat(id, 32)
		s.Zones = &policy.ZoneConfig{Enabled: true, GeoIP: g, Groups: []policy.Zone{{Name: "EDGE", Interfaces: []string{"edge0"}}, {Name: "LAN", Interfaces: []string{"lan0"}}}, Policies: []policy.ZonePolicy{{From: "EDGE", To: "LAN", Action: "accept"}, {From: "LAN", To: "EDGE", Action: "accept"}}}
		return firewall.Request{Op: "preview", Base: send(firewall.Request{Op: "status"}).Revision, Config: &s}
	}
	apply := func(id string, g *policy.GeoIP, decision string) {
		t.Helper()
		q := proposal(id, g)
		r := send(q)
		if strings.Contains(r.Preview, "add element inet firewall404_geoip") {
			t.Fatal("oversized preview")
		}
		q.ZoneProof = r.ZoneProof
		q.Op = "apply"
		result := send(q)
		send(firewall.Request{Op: decision, Base: q.Base, Next: result.Pending})
	}
	in := geoInput(t, "2026-01", "ID")
	edge("dial 192.0.2.1:41000", "echo")
	apply("1", in, "confirm")
	edge("dial 192.0.2.1:41000", "timeout")
	edge("dial [2001:db8:2::1]:41000", "timeout")
	edge("dial 192.0.3.2:41000", "timeout")
	edge("dial 192.0.2.1:22", "echo")
	edge("dial [2001:db8:2::1]:2222", "echo")
	lan("dial 192.0.3.1:41000", "echo")
	invalid := *in
	invalid.Data = "bad"
	if _, err = e.Handle(proposal("2", &invalid)); err == nil {
		t.Fatal("accepted corrupt update")
	}
	edge("dial 192.0.2.1:41000", "timeout")
	admin := geoInput(t, "2026-02", "ID")
	admin.Admin = "192.0.2.2"
	k.Panel.Allow = "2001:db8:2::/64"
	apply("3", admin, "confirm")
	edge("dial 192.0.2.1:41000", "echo")
	edge("dial [2001:db8:2::1]:41000", "echo")
	k.Panel.Allow = panel.Open
	open := geoInput(t, "2026-04", "ID")
	apply("a", open, "confirm")
	edge("dial 192.0.2.1:41000", "echo")
	k.Panel.Allow = "198.51.100.0/24"
	out := geoInput(t, "2026-03", "ID")
	out.Direction = "out"
	apply("4", out, "confirm")
	edge("dial 192.0.2.1:41000", "echo")
	lan("dial 192.0.2.2:41000", "timeout")
	dial := func(want bool) {
		c, err := net.DialTimeout("tcp", "192.0.2.2:41000", 1500*time.Millisecond)
		if c != nil {
			c.Close()
		}
		if want != (err == nil) {
			t.Fatal("unexpected outbound verdict", err)
		}
		if !want {
			if n, ok := err.(net.Error); !ok || !n.Timeout() {
				t.Fatal(err)
			}
		}
	}
	dial(false)
	q := proposal("9", nil)
	q.ZoneProof = send(q).ZoneProof
	q.Op = "apply"
	send(q)
	dial(true)
	e, err = firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	dial(false)
	t.Log("restart restored the confirmed outbound block without a download")
	if os.Getenv("FIREWALL404_GEO_TIMEOUT") == "yes" {
		trial := proposal("b", nil)
		trial.ZoneProof = send(trial).ZoneProof
		trial.Op = "apply"
		pending := send(trial)
		if pending.Deadline <= pending.Now || pending.Deadline-pending.Now > 120000 {
			t.Fatal("invalid confirmation window")
		}
		dial(true)
		t.Log("waiting for GeoIP rollback after 120 seconds")
		time.Sleep(121 * time.Second)
		if err = e.Tick(); err != nil {
			t.Fatal(err)
		}
		dial(false)
		t.Log("outbound block restored after timeout")
	}
	apply("5", nil, "cancel")
	dial(false)
	apply("6", nil, "confirm")
	dial(true)
	lan("dial 192.0.2.2:41000", "echo")
	if strings.Contains(cmd(t, "nft", "list", "tables"), "firewall404_geoip") {
		t.Fatal("GeoIP table still installed")
	}
	cmd(t, "nft", "list", "table", "inet", "admin_test")
	if file := os.Getenv("FW404_GEO_CSV"); file != "" {
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		code := os.Getenv("FW404_GEO_CODE")
		if code == "" {
			code = "ID"
		}
		g, err := policy.SelectGeo(f, "2026-12", code)
		if err != nil {
			t.Fatal(err)
		}
		g.Admin = in.Admin
		g.Zone = in.Zone
		g.Direction = "in"
		apply("7", g, "confirm")
		t.Log(g.Count, "official intervals installed")
		apply("8", nil, "confirm")
	}
	cmd(t, "nft", "add", "table", "inet", "firewall404_geoip")
	if _, err = e.Handle(proposal("c", in)); err == nil {
		t.Fatal("overwriting an external GeoIP table")
	}
	cmd(t, "nft", "list", "table", "inet", "firewall404_geoip")
}
