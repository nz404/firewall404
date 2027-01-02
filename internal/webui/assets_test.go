package webui

import (
	"bytes"
	"io/fs"
	"testing"
)

func TestAssets(t *testing.T) {
	for _, name := range []string{"index.html", "theme.js", "app.js", "diagnostic.js", "language.js", "linux.js", "network.js", "zones.js", "packets.js", "dashboard.js", "services.js", "history.js", "protection.js", "wireguard.js", "geo.js", "multiwan.js", "ha.js", "routing.js", "inspection.js", "shaping.js", "app.css"} {
		b, err := fs.ReadFile(Assets(), name)
		if err != nil || len(b) == 0 {
			t.Fatal(name, err)
		}
		if name == "index.html" && !bytes.Contains(b, []byte("<title>Firewall 404</title>")) {
			t.Fatal("title")
		}
	}
}
