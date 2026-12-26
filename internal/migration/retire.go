package migration

import (
	"errors"
	"strings"
)

// Match the original installer files, including the late release that
// renamed units while retaining the original service account and paths.
var originals = map[string]string{
	"firewall404.service":       "[Unit]\nDescription=Firewall 404 web\nRequires=firewall404-fw.service firewall404-watch.service\nAfter=network.target firewall404-fw.service firewall404-watch.service\n\n[Service]\nUser=natpanel\nGroup=natpanel\nWorkingDirectory=/opt/natpanel\nEnvironmentFile=/etc/natpanel.env\nExecStart=/usr/bin/node /opt/natpanel/server.js\nRestart=on-failure\nStateDirectory=natpanel\nStateDirectoryMode=0700\nPrivateTmp=true\nProtectHome=true\n# Jangan set NoNewPrivileges=true: sudo ke helper akan gagal.\n\n[Install]\nWantedBy=multi-user.target",
	"firewall404-fw.service":    "[Unit]\nDescription=Pulihkan rule Firewall 404 saat boot\nAfter=network-online.target nftables.service netfilter-persistent.service ufw.service firewalld.service docker.service\nWants=network-online.target\n\n[Service]\nType=oneshot\nRemainAfterExit=true\nExecStart=/usr/local/sbin/natpanel-fw restore\n\n[Install]\nWantedBy=multi-user.target",
	"firewall404-watch.service": "[Unit]\nDescription=Firewall 404 firewall deadlines and schedules\nAfter=firewall404-fw.service\nRequires=firewall404-fw.service\n\n[Service]\nType=simple\nExecStart=/usr/local/sbin/natpanel-fw watch\nRestart=always\nRestartSec=1\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target",
	"sudoers":                   "natpanel ALL=(root) NOPASSWD: /usr/local/sbin/natpanel-fw preview, /usr/local/sbin/natpanel-fw apply, /usr/local/sbin/natpanel-fw status, /usr/local/sbin/natpanel-fw live, /usr/local/sbin/natpanel-fw sync",
}

func recognized(name string, b []byte) bool {
	key := strings.Replace(name, "natpanel", "firewall404", 1)
	want, ok := originals[key]
	if !ok {
		return false
	}
	if strings.HasPrefix(name, "natpanel") {
		want = strings.ReplaceAll(want, "firewall404", "natpanel")
	}
	normalize := func(s string) string {
		var out []string
		for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
			if strings.HasPrefix(line, "#") || line == "" {
				continue
			}
			if strings.HasPrefix(line, "Description=") {
				line = "Description="
			}
			out = append(out, line)
		}
		return strings.Join(out, "\n")
	}
	return normalize(string(b)) == normalize(want)
}

var errHost = errors.New("retire hanya tersedia di Linux sebagai root")
