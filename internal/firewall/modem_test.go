package firewall

import (
	"strings"
	"testing"

	"firewall404/internal/network"
)

func TestModemOptions(t *testing.T) {
	u := network.Uplink{Mode: "modem", Device: "fwppp0", Serial: "/dev/ttyUSB2", Dial: "*99#", APN: "internet.lab", Metric: 99, MTU: 1500, MRU: 1500}
	text, err := pppOptions(u, "", "")
	if err != nil || strings.Contains(text, "connect ") || strings.Contains(text, u.APN) {
		t.Fatal("invalid isolated PPP options")
	}
	for _, edit := range []func(*network.Uplink){
		func(p *network.Uplink) { p.Serial = "/dev/ttyUSB0/../../sda" },
		func(p *network.Uplink) { p.Serial = "/dev/console" },
		func(p *network.Uplink) { p.APN = "isp\"\rATD123" },
		func(p *network.Uplink) { p.APN = "-plugin" },
		func(p *network.Uplink) { p.APN = "internet..isp" },
		func(p *network.Uplink) { p.Dial = "*99#;ATH" },
		func(p *network.Uplink) { p.Dial = "123456" },
		func(p *network.Uplink) {
			p.Mode = "pppoe"
			p.Parent = "eth0"
			p.User = "test"
			p.MTU = 1492
			p.MRU = 1492
		},
		func(p *network.Uplink) { p.Clone = "02:00:00:00:00:01" },
		func(p *network.Uplink) { p.Parent = "eth0" },
		func(p *network.Uplink) { p.User = "isp\nplugin" },
	} {
		p := u
		edit(&p)
		if p.Validate() == nil {
			t.Errorf("accepted invalid profile %+v", p)
		}
	}
	for _, pin := range []string{"123", "123456789", "abcd", "-123", "1234\rATD"} {
		if validPIN.MatchString(pin) {
			t.Error("invalid PIN accepted")
		}
	}
	for _, port := range []string{"/dev/ttyACM0", "/dev/ttyS1", "/dev/ttyUSB12"} {
		if !network.ValidModem(port, "isp-lab.net", "*99***1#") {
			t.Error(port)
		}
	}
}
