package setup

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func fixture() Wizard {
	return Wizard{Inventory: Inventory{
		Devices:   []string{"eth0", "eth1"},
		Addresses: []Address{{"eth0", netip.MustParsePrefix("192.168.1.10/24")}},
		SSH:       []int{22, 2222}, Client: "192.168.1.20",
	}, Lookup: func() (string, error) { panic("unexpected external lookup") }, CheckPort: func(string, string) error { return nil }}
}

func run(t *testing.T, w Wizard, answers ...string) (Plan, string) {
	t.Helper()
	var buf bytes.Buffer
	p, e := w.Run(strings.NewReader(strings.Join(answers, "\n")+"\n"), &buf)
	if e != nil {
		t.Fatal(e, buf.String())
	}
	return p, buf.String()
}
func TestDefaultsAndDraft(t *testing.T) {
	w := fixture()
	p, out := run(t, w, "", "", "", "", "", "2", "2", "1")
	if p.URL() != "https://192.168.1.10:8443/" || p.Allow != w.Client || p.WAN != "eth0" || p.LAN != "eth1" || !strings.Contains(out, "Review before saving") {
		t.Fatal(p, out)
	}
}
func TestManualAndOptIn(t *testing.T) {
	w := fixture()
	p, _ := run(t, w, "2", "", "10.0.0.1", "8.8.8.8", "", "", "", "", "", "", "1")
	if p.Host != "192.168.1.10" || p.Advertise != "8.8.8.8" || p.Allow != w.Client {
		t.Fatal(p)
	}
	calls := 0
	w.Lookup = func() (string, error) {
		calls++
		if calls == 1 {
			return "", errors.New("offline")
		}
		return "1.1.1.1", nil
	}
	p, out := run(t, w, "2", "2", "2", "", "", "", "", "", "", "1")
	if calls != 2 || p.Host != "192.168.1.10" || p.Advertise != "1.1.1.1" || !strings.Contains(out, "port forwarding") {
		t.Fatal(p, out)
	}
}
func TestPublicV6(t *testing.T) {
	w := fixture()
	w.Client = "2001:db8::2"
	w.Addresses = append(w.Addresses, Address{"eth1", netip.MustParsePrefix("2606:4700:4700::1111/64")})
	p, _ := run(t, w, "2", "", "", "", "", "", "", "1")
	if p.URL() != "https://[2606:4700:4700::1111]:8443/" || p.Host != p.Advertise || !p.TLS() {
		t.Fatal(p)
	}
}
func TestBackConflictAndTunnel(t *testing.T) {
	w := fixture()
	w.Busy = []int{8443}
	w.CheckPort = func(host, port string) error {
		if port == "9999" {
			return errors.New("busy")
		}
		return nil
	}
	p, out := run(t, w, "1", "0", "3", "4", "2222", "9999", "0", "", "", "", "1")
	if p.URL() != "http://127.0.0.1:9443/" || p.Allow != "127.0.0.1" || strings.Count(out, "Port unavailable") != 2 {
		t.Fatal(p, out)
	}
}
func TestProxy(t *testing.T) {
	p, _ := run(t, fixture(), "4", "", "", "", "", "", "", "1")
	if p.Proxy != "127.0.0.1" || p.Host != p.Proxy || p.TLS() {
		t.Fatal(p)
	}
}
func TestCancel(t *testing.T) {
	for _, s := range []string{"", "-1\n", "3\n\n\n\n\n", "2\n-1\n"} {
		var out bytes.Buffer
		if p, e := fixture().Run(strings.NewReader(s), &out); !errors.Is(e, ErrCancel) || p != (Plan{}) {
			t.Fatal(s, p, e)
		}
	}
}
func TestPublicCandidates(t *testing.T) {
	for _, v := range []string{"10.0.0.1", "100.64.0.1", "192.0.2.1", "127.0.0.1", "198.18.0.1", "169.254.1.2", "203.0.113.5", "::", "::1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:1.1.1.1"} {
		if Public(netip.MustParseAddr(v)) {
			t.Fatal(v)
		}
	}
}

func TestNoSSHClientAndPEM(t *testing.T) {
	w := fixture()
	w.Client = ""
	p, _ := run(t, w, "1", "", "", "", "2", "chain.pem", "key.pem", "", "", "1")
	if p.Allow != "192.168.1.0/24" || p.Cert != "chain.pem" || p.Key != "key.pem" {
		t.Fatal(p)
	}
	p, _ = run(t, w, "2", "1", "8.8.4.4", "", "", "", "bad", "192.168.1.7", "", "", "", "1")
	if p.Allow != "192.168.1.7" || p.Host != w.Addresses[0].IP() {
		t.Fatal(p)
	}
}
func TestNoAddresses(t *testing.T) {
	w := fixture()
	w.Addresses = nil
	p, _ := run(t, w, "1", "2", "5", "", "", "", "", "1")
	if p.Mode != "tunnel" {
		t.Fatal(p)
	}
}
func TestRevisitPublicSelection(t *testing.T) {
	w := fixture()
	p, _ := run(t, w, "2", "1", "1.1.1.1", "0", "0", "0", "3", "", "", "", "1")
	if p.Mode != "tunnel" || p.Advertise != "127.0.0.1" {
		t.Fatal(p)
	}
}

func TestSetupExposure(t *testing.T) {
	w := fixture()
	for _, answers := range [][]string{
		{"1", "", "", "4", "-1"},
		{"1", "", "", "3", "0.0.0.0/1,128.0.0.0/1", "-1"},
		{"1", "", "", "3", "::/0,192.168.1.20", "-1"},
	} {
		var out bytes.Buffer
		p, err := w.Run(strings.NewReader(strings.Join(answers, "\n")+"\n"), &out)
		if !errors.Is(err, ErrCancel) || p != (Plan{}) || !strings.Contains(out.String(), "Enable 2FA for every admin") {
			t.Fatal(answers, p, err, out.String())
		}
	}
	w.Admin2FA = true
	for _, answers := range [][]string{
		{"1", "", "", "4", "", "", "", ""},
		{"1", "", "", "3", "::/0,192.168.1.20", "", "", "", ""},
		{"1", "", "", "3", "0.0.0.0/1,128.0.0.0/1", "", "", "", ""},
		{"5", "", "", "", "", "", ""},
	} {
		var out bytes.Buffer
		p, err := w.Run(strings.NewReader(strings.Join(answers, "\n")+"\n"), &out)
		if !errors.Is(err, ErrCancel) || p != (Plan{}) || !strings.Contains(out.String(), "I understand the exposure") {
			t.Fatal(answers, p, err, out.String())
		}
	}
	p, _ := run(t, w, "1", "", "", "4", "", "", "", "2", "1")
	if p.Allow != "0.0.0.0/0,::/0" {
		t.Fatal(p)
	}
	w.Client = ""
	w.Addresses[0].Prefix = netip.MustParsePrefix("192.168.1.10/8")
	p, out := run(t, w, "1", "", "", "", "192.168.1.20", "", "", "", "1")
	if p.Allow != "192.168.1.20" || strings.Contains(out, "192.0.0.0/8") {
		t.Fatal(p, out)
	}
}
