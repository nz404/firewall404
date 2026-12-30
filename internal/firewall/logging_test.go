package firewall

import (
	"strings"
	"testing"

	"firewall404/internal/policy"
)

func TestLiveLoggingModes(t *testing.T) {
	s := config("a")
	s.Rules = s.Rules[:1]
	s.Rules[0].Proto = "tcp"
	s.Rules[0].DPort = "4444"
	for _, mode := range []logMode{{}, {live: true}} {
		for _, setting := range []int{policy.LogOff, policy.LogKernelAndLive, policy.LogLive} {
			s.Rules[0].Logging = setting
			if err := s.Validate(); err != nil {
				t.Fatal(err)
			}
			batch, err := mode.build(inventory{}, s, protected, 1)
			if err != nil {
				t.Fatal(err)
			}
			kernel := strings.Count(batch, `log prefix "FW404-1 "`)
			live := strings.Count(batch, `log prefix "FW404-1-drop" group 404 snaplen 96`)
			if (kernel != 0) != (setting == policy.LogKernelAndLive) ||
				(live != 0) != (setting != policy.LogOff && mode.live) ||
				strings.Count(batch, "tcp dport 4444 counter drop") != 2 {
				t.Fatal(setting, mode, batch)
			}
		}
	}
}

func TestZonePolicyLogging(t *testing.T) {
	z := &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{"wan0"}}},
		Policies: []policy.ZonePolicy{{From: "WAN", To: "HOST", Action: "reject", Logging: true}}}
	s := config("a")
	s.Zones, s.Backend = z, "iptables"
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	batch, err := build(inventory{}, s, protected, 1)
	if err != nil || strings.Count(batch, "FW404-P1-reject") != 2 || strings.Contains(batch, "FW404-DEFAULT") {
		t.Fatal(err, batch)
	}
}
