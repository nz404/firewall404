package firewall

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

func pptpAvailable() bool {
	_, err := os.Stat("/usr/lib/systemd/system/firewall404-pptp@.service")
	return err == nil && installed("/usr/sbin/pptp") && installed("/usr/sbin/pppd")
}

// pptp-linux starts pppd directly. Do not use pppd's shell-based pty option.
func pptpArgs(data string) ([]string, error) {
	local, server, ok := strings.Cut(data, " ")
	invalid := errors.New("invalid PPTP endpoints")
	if !ok || local == server {
		return nil, invalid
	}
	for _, s := range []string{local, server} {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || !a.IsGlobalUnicast() || a.As4()[0] == 0 || a.As4()[0] >= 224 || a.String() != s {
			return nil, invalid
		}
	}
	return []string{"/usr/sbin/pptp", server, "--nohostroute", "--localbind", local, "nodetach"}, nil
}

// Restart the transport only for a confirmed, inactive PPP session.
func (e *Engine) retryPPP(p uplink) {
	m := &e.uplinks.ppp
	now := e.now()
	if !isWAN(e.current.Zones, p.Profile.Device) || p.Profile.TunnelPPP() && !isWAN(e.current.Zones, p.Profile.Parent) || slices.Contains(e.uplinks.retry, p.ID) {
		return
	}
	if m.service != nil || !profileID.MatchString(p.ID) || p.Profile.Validate() != nil || now.Before(m.redial[p.ID]) {
		return
	}
	if m.redial == nil {
		m.redial = map[string]time.Time{}
	}
	m.redial[p.ID] = now.Add(30 * time.Second)
	if _, err := net.InterfaceByName(p.Profile.Device); err == nil || p.Profile.TunnelPPP() && !l2Pinned(p) {
		return
	}
	state, err := pppExec("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", p.unitName())
	if err == nil && (state == "inactive" || state == "failed") {
		_ = e.switchUplink(&uplinkTrial{After: p}, false)
	}
}
