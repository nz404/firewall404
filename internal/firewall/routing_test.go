package firewall

import (
	"strings"
	"testing"

	"firewall404/internal/policy"
)

func TestRoutingTemplates(t *testing.T) {
	p := policy.BGPPeer{Device: "lan0", Address: "192.0.2.2", RemoteAS: 65002, Import: "198.51.100.0/24"}
	r := &policy.Routing{RouterID: "192.0.2.1", ASN: 65001, Peers: []policy.BGPPeer{p}}
	local := map[string]string{p.Address: r.RouterID}
	cfg := renderRouting(r, local)
	if strings.Contains(cfg["bgpd"], "  network ") || strings.Contains(cfg["bgpd"], "redistribute") || !strings.Contains(cfg["bgpd"], "OUT0 deny any") || !strings.Contains(cfg["bgpd"], "prefix-list IN0 in") || !strings.Contains(cfg["bgpd"], "prefix-list OUT0 out") || cfg["ospfd"] != "" {
		t.Fatal(cfg)
	}
	r.Peers[0].Export = "10.0.0.0/24"
	r.Areas = []policy.OSPFArea{{Device: "lan0", Network: "192.0.2.0/24", Area: "0.0.0.0", Neighbor: "192.0.2.2"}}
	cfg = renderRouting(r, local)
	if !strings.Contains(cfg["bgpd"], "OUT0 permit 10.0.0.0/24") || !strings.Contains(cfg["bgpd"], "filter-list LOCAL out") || strings.Contains(cfg["ospfd"], "redistribute") || !strings.Contains(cfg["ospfd"], "ip ospf network non-broadcast") || !strings.Contains(cfg["ospfd"], "neighbor 192.0.2.2") {
		t.Fatal(cfg)
	}
	if _, err := (&Engine{}).routingStatus(Request{Op: "routing", Base: "raw"}); err == nil {
		t.Fatal("accepted extra arguments")
	}
}
