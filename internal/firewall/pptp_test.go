package firewall

import (
	"reflect"
	"strings"
	"testing"

	"firewall404/internal/network"
	"firewall404/internal/policy"
)

func TestPPTPProfile(t *testing.T) {
	u := network.Uplink{Device: "fwppp0", Parent: "wan0", Mode: "pptp", Server: "198.51.100.1", User: "subscriber", MTU: 1380, MRU: 1380, Metric: 100, Reconnect: true}
	for _, bad := range []string{"-debug", "127.0.0.1", "169.254.0.1", "224.0.0.1", "0.0.0.0", "::1", "isp.example", "198.51.100.1 --debug", "198.51.100.1\nplugin x"} {
		v := u
		v.Server = bad
		if v.Validate() == nil {
			t.Fatal("invalid server accepted")
		}
		if _, err := pptpArgs("198.51.100.2 " + bad); err == nil {
			t.Fatal("invalid runtime argument accepted")
		}
	}
	v := u
	v.IPsec = true
	if v.Validate() == nil {
		t.Fatal("accepted L2TP-only IPsec option")
	}
	args, err := pptpArgs("198.51.100.2 " + u.Server)
	if err != nil || !reflect.DeepEqual(args, []string{"/usr/sbin/pptp", u.Server, "--nohostroute", "--localbind", "198.51.100.2", "nodetach"}) {
		t.Fatal("unexpected client arguments")
	}
	options, err := pppOptions(u, "", "dummy-secret")
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"refuse-pap", "refuse-eap", "refuse-chap", "refuse-mschap", "require-mppe-128", "hide-password"} {
		if !strings.Contains(options, "\n"+word+"\n") {
			t.Fatal("missing", word)
		}
	}
	for _, word := range []string{"pty ", "plugin ", "persist", u.Server} {
		if strings.Contains(options, word) {
			t.Fatal("unexpected PPP option")
		}
	}
	e, _, _, _, q := fixture(t)
	e.current.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{"wan0", "fwppp0"}}}}
	for _, op := range []string{"preview", "apply"} {
		q.Op = op
		if _, err := e.planUplink(q, network.Change{Uplink: &network.UplinkChange{Action: "connect", Profile: u}}); err == nil || !strings.Contains(err.Error(), "acknowledgement") {
			t.Fatal("missing risk check", err)
		}
	}
}
