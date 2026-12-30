package integration

import (
	"encoding/base64"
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
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func wgClient(t *testing.T, encoded string) {
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal("profile encoding")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(line, " = ")
		fields[k] = v
	}
	key, err := wgtypes.ParseKey(fields["PrivateKey"])
	if err != nil {
		t.Fatal("private key")
	}
	pub, err := wgtypes.ParseKey(fields["PublicKey"])
	if err != nil {
		t.Fatal("server key")
	}
	endpoint, err := net.ResolveUDPAddr("udp", fields["Endpoint"])
	if err != nil {
		t.Fatal("endpoint")
	}
	peer := wgtypes.PeerConfig{PublicKey: pub, Endpoint: endpoint}
	for _, route := range strings.Split(fields["AllowedIPs"], ", ") {
		_, p, err := net.ParseCIDR(route)
		if err != nil {
			t.Fatal("client route")
		}
		peer.AllowedIPs = append(peer.AllowedIPs, *p)
	}
	if _, err := net.InterfaceByName("wgclient"); err == nil {
		cmd(t, "ip", "link", "del", "wgclient")
	}
	cmd(t, "ip", "link", "add", "wgclient", "type", "wireguard")
	c, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.ConfigureDevice("wgclient", wgtypes.Config{PrivateKey: &key, Peers: []wgtypes.PeerConfig{peer}}); err != nil {
		t.Fatal("client setup")
	}
	cmd(t, "ip", "link", "set", "wgclient", "up")
	for _, ip := range strings.Split(fields["Address"], ", ") {
		if strings.Contains(ip, ":") {
			cmd(t, "ip", "-6", "addr", "add", ip, "dev", "wgclient", "nodad")
		} else {
			cmd(t, "ip", "addr", "add", ip, "dev", "wgclient")
		}
	}
	for _, route := range peer.AllowedIPs {
		cmd(t, "ip", "route", "add", route.String(), "dev", "wgclient")
	}
}
func TestWireGuardTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_WG_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" || strings.TrimSpace(cmd(t, "nft", "list", "ruleset")) != "" {
		t.Fatal("refusing non-empty namespace")
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	wan := zonePeer(t, "2", "wan0")
	zoneListener(t, "41000")
	cmd(t, "nft", "add", "table", "inet", "admin_test")
	cmd(t, "ip", "link", "add", "wg404user", "type", "wireguard")
	base := policy.Snapshot{Format: 1, Revision: strings.Repeat("0", 32), Backend: "nft", Rules: []policy.Rule{}}
	path := filepath.Join(t.TempDir(), "rules.json")
	raw, _ := json.Marshal(base)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	k := firewall.NewKernel([]int{22, 9443})
	k.Panel = panel.Config{Host: netip.MustParseAddr("::"), Port: 9443, Allow: "192.0.2.2"}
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
	op := func(name string, w firewall.WGRequest) firewall.Reply {
		return send(firewall.Request{Op: "wg/" + name, WG: &w})
	}
	server := op("new", firewall.WGRequest{}).WGPublic
	peer := op("new", firewall.WGRequest{Server: server}).WGPublic
	s := policy.WGServer{Key: server, Name: "wg404user", Enabled: true, Port: 51820, Endpoint: "192.0.2.1", IPv4: "10.88.0.1/24", IPv6: "fd88::1/64", Peers: []policy.WGPeer{{Name: "phone", Key: peer, Enabled: true, IPv4: "10.88.0.2", IPv6: "fd88::2"}}}
	prepare := func(id string) firewall.Request {
		next := base
		next.Revision = strings.Repeat(id, 32)
		next.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{"wan0"}}}}
		if s.Name != "" {
			next.Zones.Groups = append(next.Zones.Groups, policy.Zone{Name: "VPN", Interfaces: []string{s.Name}})
			next.Zones.WireGuard = []policy.WGServer{s}
			next.Zones.Rules = []policy.ZoneRule{{From: "WAN", To: "HOST", Action: "accept", Proto: "udp", DPort: "51820", Family: "both"}, {From: "VPN", To: "HOST", Action: "accept", Proto: "tcp", DPort: "41000", Family: "both"}}
		}
		return firewall.Request{Op: "preview", Base: send(firewall.Request{Op: "status"}).Revision, Config: &next}
	}
	apply := func(id string, confirm bool) {
		q := prepare(id)
		q.ZoneProof = send(q).ZoneProof
		q.Op = "apply"
		r := send(q)
		if r.Deadline <= r.Now || r.Deadline-r.Now > 120000 {
			t.Fatal("invalid deadline")
		}
		if confirm {
			send(firewall.Request{Op: "confirm", Base: r.Revision, Next: r.Pending})
		}
	}
	if _, err = e.Handle(prepare("1")); err == nil {
		t.Fatal("foreign interface accepted")
	}
	s.Name = "wg404a"
	apply("1", true)
	profile := op("client", firewall.WGRequest{Server: server, Peer: peer}).WGClient
	wan("wg "+base64.StdEncoding.EncodeToString([]byte(profile)), "configured")
	wan("dial 10.88.0.1:41000", "echo")
	wan("dial [fd88::1]:41000", "echo")
	stats := op("status", firewall.WGRequest{}).WGStats[peer]
	if stats.Handshake == 0 || stats.RX == 0 || stats.TX == 0 {
		t.Fatal("missing WireGuard counters")
	}
	s.Peers = append([]policy.WGPeer(nil), s.Peers...)
	s.Peers[0].Enabled = false
	apply("2", false)
	wan("dial 10.88.0.1:41000", "timeout")
	e, err = firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	if send(firewall.Request{Op: "status"}).Pending != "" {
		t.Fatal("trial survived restart")
	}
	if op("client", firewall.WGRequest{Server: server, Peer: peer}).WGClient != profile {
		t.Fatal("key changed on restart")
	}
	wan("wg "+base64.StdEncoding.EncodeToString([]byte(profile)), "configured")
	wan("dial 10.88.0.1:41000", "echo")
	s.Enabled = false
	apply("5", false)
	// Simulate loss of runtime tunnel state during a reboot with a pending disable.
	e, err = firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = net.InterfaceByName(s.Name); err != nil {
		t.Fatal("stable link missing after restart")
	}
	if os.Getenv("FIREWALL404_WG_TIMEOUT") == "yes" {
		apply("6", false)
		t.Log("waiting for the WireGuard 120-second deadline")
		time.Sleep(121 * time.Second)
		if err = e.Tick(); err != nil {
			t.Fatal(err)
		}
		if _, err = net.InterfaceByName(s.Name); err != nil {
			t.Fatal("timeout did not restore tunnel")
		}
		wan("wg "+base64.StdEncoding.EncodeToString([]byte(profile)), "configured")
		wan("dial [fd88::1]:41000", "echo")
	}
	apply("3", true)
	if _, err = net.InterfaceByName(s.Name); err == nil {
		t.Fatal("disabled link remains")
	}
	s.Name = ""
	apply("4", true)
	cmd(t, "ip", "link", "show", "wg404user")
	cmd(t, "nft", "list", "table", "inet", "admin_test")
}
