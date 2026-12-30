package migration

import (
	"strings"
	"testing"
)

func TestRecognizedInstall(t *testing.T) {
	for name, data := range originals {
		if !recognized(name, []byte(data)) {
			t.Fatal(name)
		}
		if recognized(name, []byte(data+"\nExecStartPost=/usr/bin/false")) {
			t.Fatal("accepted custom file", name)
		}
		old := strings.Replace(name, "firewall404", "natpanel", 1)
		if !recognized(old, []byte(strings.ReplaceAll(data, "firewall404", "natpanel"))) {
			t.Fatal(old)
		}
	}
	if recognized("other.service", []byte(originals["firewall404.service"])) {
		t.Fatal("other")
	}
	cfg, _, err := config([]byte("HOST=localhost\n"))
	if err != nil || !strings.Contains(string(cfg), "FIREWALL404_HOST=127.0.0.1") {
		t.Fatal(string(cfg), err)
	}
}
