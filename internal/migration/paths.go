package migration

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"firewall404/internal/identity"
)

// Source identifiers must not be used by the new daemon to create objects.
// These are candidates for ownership checks at cutover, never deletion authority.
const (
	oldDB     = "var/lib/natpanel/natpanel.db"
	oldState  = "var/lib/natpanel-fw/rules.json"
	oldEnv    = "etc/natpanel.env"
	oldSysctl = "etc/sysctl.d/99-natpanel.conf"
	oldMarker = "natpanel-managed-v2"
)

type Candidate struct {
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	Destination string `json:"destination,omitempty"`
}

func Plan() []Candidate {
	plan := []Candidate{
		{"account", "natpanel", identity.User},
		{"database", "/" + oldDB, identity.Database},
		{"state", "/" + oldState, identity.State},
		{"env", "/" + oldEnv, identity.Config},
		{"sysctl", "/" + oldSysctl, "/etc/sysctl.d/99-firewall404.conf"},
		{"marker", oldMarker, identity.Marker},
		{"sudoers", "/etc/sudoers.d/natpanel", ""},
		{"helper", "/usr/local/sbin/natpanel-fw", ""},
		{"helper", "/usr/local/sbin/natpanel-rules.js", ""},
		{"helper", "/usr/local/sbin/natpanel-live.js", ""},
		{"app", "/opt/natpanel", ""},
	}
	for _, name := range []string{"natpanel", "firewall404"} {
		plan = append(plan, Candidate{"unit", name + ".service", identity.WebUnit},
			Candidate{"unit", name + "-fw.service", identity.DaemonUnit},
			Candidate{"unit", name + "-watch.service", identity.DaemonUnit})
	}
	for _, family := range []string{"ip", "ip6"} {
		plan = append(plan, Candidate{"table", family + " natpanel", family + " " + identity.Table})
	}
	for _, pair := range [][2]string{{"PRE", identity.PreRouting}, {"POST", identity.PostRouting}, {"FWD", identity.Forward}, {"IN", identity.Input}} {
		for _, suffix := range []string{"", "_A", "_B"} {
			plan = append(plan, Candidate{"chain", "NATPANEL_" + pair[0] + suffix, pair[1]})
		}
	}
	return plan
}

func validPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0 && strconv.Itoa(int(n)) == s
}

func config(raw []byte) ([]byte, string, error) {
	path := oldDB
	values := map[string]string{"HOST": "127.0.0.1", "PORT": "8080", "COOKIE_SECURE": "1"}
	seen := map[string]bool{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == 39) && v[0] == v[len(v)-1] {
			v = v[1 : len(v)-1]
		}
		if !ok || seen[k] {
			return nil, "", fmt.Errorf("format env baris %d tidak didukung", i+1)
		}
		seen[k] = true
		switch k {
		case "DB":
			if !strings.HasPrefix(v, "/") || !filepath.IsLocal(filepath.FromSlash(v[1:])) || strings.ContainsAny(v, "\\:\x00") ||
				strings.Contains(v, "..") {
				return nil, "", errors.New("path DB khusus tidak aman")
			}
			path = v[1:]
			continue
		case "HOST", "TRUSTED_PROXY":
			ip, err := netip.ParseAddr(v)
			if (err != nil || ip.Zone() != "") && !(k == "HOST" && v == "localhost") && !(k == "TRUSTED_PROXY" && v == "") {
				return nil, "", fmt.Errorf("%s tidak didukung", k)
			}
		case "PORT", "PROTECTED_PORTS":
			items := strings.Split(v, ",")
			if (k == "PORT" && len(items) != 1) || len(items) > 128 {
				return nil, "", errors.New("jumlah port tidak valid")
			}
			for j, p := range items {
				items[j] = strings.TrimSpace(p)
				if !validPort(items[j]) {
					return nil, "", errors.New("port tidak valid")
				}
			}
			v = strings.Join(items, ",")
		case "COOKIE_SECURE":
			if v != "0" && v != "1" {
				return nil, "", errors.New("COOKIE_SECURE tidak valid")
			}
		default:
			return nil, "", fmt.Errorf("opsi env tidak dikenal pada baris %d", i+1)
		}
		if k == "HOST" && v == "localhost" {
			v = "127.0.0.1"
		}
		values[k] = v
	}
	var buf bytes.Buffer
	for _, k := range []string{"HOST", "PORT", "COOKIE_SECURE", "TRUSTED_PROXY", "PROTECTED_PORTS"} {
		if v, ok := values[k]; ok {
			fmt.Fprintf(&buf, "FIREWALL404_%s=%s\n", k, v)
		}
	}
	return buf.Bytes(), path, nil
}

var allowedSetting = regexp.MustCompile(`^(net\.ipv4\.ip_forward=1|net\.ipv6\.conf\.all\.forwarding=1|net/ipv6/conf/[a-zA-Z0-9_][\w.@-]{0,14}/accept_ra=2)$`)

func forwarding(source []byte) ([]byte, error) {
	raw := strings.TrimSpace(string(source))
	if raw != "net.ipv4.ip_forward=1" && !strings.HasPrefix(raw, "# Managed by NATPanel v2\n") {
		return nil, errors.New("pemilik konfigurasi forwarding tidak dikenali")
	}
	raw = strings.TrimPrefix(raw, "# Managed by NATPanel v2\n")
	for _, line := range strings.Split(raw, "\n") {
		if !allowedSetting.MatchString(line) {
			return nil, errors.New("konfigurasi forwarding tidak dikenal")
		}
	}
	return []byte("# Managed by Firewall 404\n" + raw + "\n"), nil
}
