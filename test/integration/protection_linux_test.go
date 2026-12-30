package integration

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/packetlog"
	"firewall404/internal/policy"
)

func TestProtectionTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_PROTECTION_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" || strings.TrimSpace(cmd(t, "nft", "list", "ruleset")) != "" {
		t.Fatal("fresh namespace required")
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	cmd(t, "nft", "add", "table", "inet", "admin_test")
	lan := zonePeer(t, "3", "lan0")
	wan := zonePeer(t, "2", "wan0")
	dmz := zonePeer(t, "4", "dmz0")
	for _, name := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		if err = os.WriteFile("/proc/sys/net/"+name, []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "state")
	base := strings.Repeat("0", 32)
	raw, _ := json.Marshal(policy.Snapshot{Format: 1, Backend: "nft", Rules: []policy.Rule{}, Revision: base})
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	k := firewall.NewKernel([]int{22, 8080})
	k.Packets, err = packetlog.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	k.Panel.Allow = "192.0.3.2"
	e, err := firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { e.Close() }()
	send := func(q firewall.Request) firewall.Reply {
		t.Helper()
		res, err := e.Handle(q)
		if err != nil {
			t.Fatal(q.Op, err)
		}
		return res
	}
	ip := policy.Source{Kind: "ip", URL: "https://feeds.example.net/ip"}
	domain := policy.Source{Kind: "malware", URL: "https://feeds.example.net/domain"}
	rev := 0
	apply := func(p *policy.Protection) {
		t.Helper()
		rev++
		z := &policy.ZoneConfig{Enabled: true, Protection: p, Groups: []policy.Zone{{Name: "LAN", Interfaces: []string{"lan0"}}, {Name: "WAN", Interfaces: []string{"wan0"}}}, Services: &policy.Services{Scopes: []policy.Scope{{Device: "lan0", Address: "192.0.3.1/24", DNS: true}}, Forwarders: []string{"192.0.2.2"}, Hosts: []policy.Host{{Name: "test.home", IP: "192.0.3.15"}}}}
		z.Groups = append(z.Groups, policy.Zone{Name: "DMZ", Interfaces: []string{"dmz0"}})
		z.Policies = []policy.ZonePolicy{{From: "LAN", To: "DMZ", Action: "accept"}}
		z.Services.Scopes = append(z.Services.Scopes, policy.Scope{Device: "dmz0", Address: "192.0.4.1/24", DNS: true})
		next := &policy.Snapshot{Format: 1, Backend: "nft", Rules: []policy.Rule{}, Revision: fmt.Sprintf("%032x", rev), Zones: z}
		q := firewall.Request{Op: "preview", Config: next, Base: base}
		q.ZoneProof = send(q).ZoneProof
		q.Op = "apply"
		send(q)
		send(firewall.Request{Op: "confirm", Base: base, Next: next.Revision})
		base = next.Revision
	}
	update := func(s policy.Source, data string) firewall.Request {
		return firewall.Request{Op: "protection/update", Base: base, Feed: &firewall.FeedUpdate{Source: s, Data: data}}
	}
	p := policy.Protection{IP: "monitor", LAN: "monitor", DMZ: "off", Feeds: []policy.Source{ip, domain}}
	apply(&p)
	var list strings.Builder
	list.WriteString("peer.home\n")
	if os.Getenv("FW404_LARGE_TEST") == "yes" {
		for i := range 132000 {
			fmt.Fprintf(&list, "host%d.test\n", i)
		}
	}
	send(update(domain, list.String()))
	var nets strings.Builder
	nets.WriteString("2001:db8:2::2\n192.0.2.2\n192.0.3.2\n192.0.4.2\n")
	if os.Getenv("FW404_LARGE_TEST") == "yes" {
		for i := range 38900 {
			fmt.Fprintf(&nets, "198.%d.%d.%d\n", i/32768+1, (i/128)%256, i%128*2)
		}
	}
	send(update(ip, nets.String()))
	wan("upstream", "ready")
	lan("forwarded", "192.0.2.45")
	lan("dial [2001:db8:2::2]:41000", "echo")
	time.Sleep(200 * time.Millisecond)
	report := func() *firewall.ProtectionReport { return send(firewall.Request{Op: "protection"}).Protection }
	if len(report().Events) < 2 || report().Feeds[0].Hits == 0 || report().Feeds[1].Hits == 0 {
		t.Fatal("missing monitor events", report().Events)
	}
	block := p
	block.IP = "block"
	block.LAN = "block"
	block.DMZ = "monitor"
	block.DoT = true
	block.DoH = true
	block.Force = true

	apply(&block)
	lan("dial 192.0.4.2:41001", "timeout")
	send(update(ip, "2001:db8:2::2\n192.0.2.2\n192.0.3.2\n"))
	wan("upstream", "ready")
	dmz("dmz-dns", "192.0.2.45")
	lan("dial 192.0.4.2:443", "echo")
	for _, s := range block.Sources() {
		if s.Kind == "doh" {
			send(update(s, "192.0.4.2\n"))
		}
	}
	lan("dial 192.0.4.2:443", "timeout")
	if _, err = e.Handle(update(domain, "bad name\n")); err == nil {
		t.Fatal("invalid domain refresh accepted")
	}

	lan("blocked", "NXDOMAIN")
	lan("forced", "192.0.3.15")
	lan("dial 192.0.2.2:41000", "echo") // DNS forwarder exemption
	lan("dial [2001:db8:2::2]:41000", "timeout")
	lan("dial 192.0.2.2:853", "timeout")
	if _, err = e.Handle(update(ip, "<html>bad feed</html>")); err == nil || !report().Feeds[0].Failed {
		t.Fatal("invalid refresh")
	}
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	e, err = firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	lan("blocked", "NXDOMAIN")
	lan("dial [2001:db8:2::2]:41000", "timeout")
	allowed := block
	allowed.Allow = []string{"2001:db8:2::2", "peer.home"}
	apply(&allowed)
	wan("upstream", "ready")
	lan("forwarded", "192.0.2.45")
	lan("dial [2001:db8:2::2]:41000", "echo")
	apply(nil)
	lan("dial 192.0.2.2:853", "echo")
	k.Panel.Allow = "0.0.0.0/0,::/0"
	open := p
	open.IP = "block"
	apply(&open)
	if report().Feeds[0].Count == 0 {
		t.Fatal("missing cache after re-enable")
	}
	lan("dial [2001:db8:2::2]:41000", "echo")
	apply(nil)
	cmd(t, "nft", "list", "table", "inet", "admin_test")
	if strings.Contains(cmd(t, "nft", "list", "tables"), "firewall404_protection") {
		t.Fatal("leftover guard table")
	}
}
