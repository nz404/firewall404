package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"firewall404/internal/network"
)

func TestL2TPValidation(t *testing.T) {
	p := uplink{Local: "198.51.100.2", ID: "cafebabe-1111-4222-8333-1234567890ab", Profile: network.Uplink{Device: "fwppp0", Mode: "l2tp", Parent: "wan0", Server: "198.51.100.1", IPsec: true, MTU: 1380, MRU: 1380, Metric: 100, User: "user@isp"}}
	for _, s := range []string{"-1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "198.51.100.1\nredial=yes", "2001:db8::1", "server.example", "224.0.0.1"} {
		bad := p.Profile
		bad.Server = s
		if bad.Validate() == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	for _, s := range []string{"", "short", "-invalidkey", "secret\ninclude test", "key\x00injection"} {
		if writeL2TP(t.TempDir(), p, s) == nil {
			t.Fatal("accepted invalid key")
		}
	}
	root := t.TempDir()
	dir := filepath.Join(root, p.ID)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const key = "demo-key-with-#-and-braces{}"
	if err := writeL2TP(dir, p, key); err != nil {
		t.Fatal(err)
	}
	if readPSK(root, p.ID) != key {
		t.Fatal("PSK failed to round trip")
	}
	data, err := os.ReadFile(filepath.Join(dir, "swanctl.conf"))
	if err != nil || strings.Contains(string(data), key) || !strings.Contains(string(data), "mode = transport") {
		t.Fatal("incorrect transport profile")
	}
	opts, err := pppOptions(p.Profile, "", "example")
	if err != nil || strings.Contains(opts, "plugin") || strings.Contains(opts, "persist") {
		t.Fatal("invalid L2TP PPP options")
	}
}
