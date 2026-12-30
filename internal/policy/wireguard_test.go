package policy

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestWireGuardValidation(t *testing.T) {
	key := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(v, 32))) }
	newZone := func() *ZoneConfig {
		s := WGServer{Name: "wg404a", Key: key("s"), Enabled: true, Port: 51820, Endpoint: "vpn.example.org", IPv4: "10.88.0.1/24", IPv6: "fd88::1/64", Peers: []WGPeer{{Name: "phone", Key: key("p"), Enabled: true, IPv4: "10.88.0.2", IPv6: "fd88::2", Routes: "0.0.0.0/0, ::/0"}}}
		return &ZoneConfig{Enabled: true, Groups: []Zone{{Name: "VPN", Interfaces: []string{s.Name}}}, WireGuard: []WGServer{s}}
	}
	if err := newZone().Validate(); err != nil {
		t.Fatal(err)
	}
	for i, mutate := range []func(*WGServer){
		func(s *WGServer) { s.Name = "eth0" },
		func(s *WGServer) { s.Endpoint = "vpn.example.org\nPostUp = x" },
		func(s *WGServer) { s.IPv4 = "10.1.2.3/8" },
		func(s *WGServer) { s.IPv6 = "2001:db8::1/64" },
		func(s *WGServer) { s.Peers[0].Key = s.Key },
		func(s *WGServer) { s.Peers[0].IPv4 = "10.88.0.1" },
		func(s *WGServer) { s.Peers[0].IPv6 = "fd99::2" },
		func(s *WGServer) { s.Peers[0].Routes = "::/0\nDNS = 1.1.1.1" },
		func(s *WGServer) { s.Port = 53 },
	} {
		z := newZone()
		mutate(&z.WireGuard[0])
		if z.Validate() == nil || z.Equal(newZone()) {
			t.Errorf("invalid config %d", i)
		}
	}
	z := newZone()
	z.Groups[0].Name = "WAN"
	if z.Validate() == nil {
		t.Fatal("managed interface in WAN")
	}
	z = newZone()
	z.Enabled = false
	if z.Validate() == nil {
		t.Fatal("disabled zone accepted VPN")
	}
}
