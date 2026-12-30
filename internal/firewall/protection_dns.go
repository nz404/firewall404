package firewall

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"firewall404/internal/policy"
)

func (m *services) launch(config string, dns bool, log io.Writer) error {
	cmd := exec.Command(dnsmasq, "--keep-in-foreground", "--conf-file=-")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(config)
	cmd.Stderr = os.Stderr
	if log != nil {
		cmd.Stderr = log
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	m.children = append(m.children, child{dns: dns, cmd: cmd, done: done})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
		return errors.New("dnsmasq startup failed, check permissions and port conflicts")
	case <-time.After(300 * time.Millisecond):
		return nil
	}
}

// Each listener group has one response policy. The DHCP child and its lease
// file stay in place during feed refreshes.
func (m *services) reloadDNS(z *policy.ZoneConfig, g *protection) error {
	if m.active == nil || g == nil {
		return errors.New("DNS unavailable")
	}
	if err := m.stopChildren(true); err != nil {
		return err
	}
	m.zones = z
	if err := m.startDNS(m.active); err != nil {
		m.failure = err.Error()
		return errors.Join(err, m.stopChildren(true))
	}
	m.failure = ""
	return nil
}
func (m *services) startDNS(s *policy.Services) error {
	z := m.zones
	p := z.Guard()
	m.dnsZones = z
	if p == nil || p.LAN == "off" && p.DMZ == "off" {
		if config := m.configs(s)[0]; config != "" {
			return m.launch(config, true, nil)
		}
		return nil
	}
	for _, mode := range []string{"off", "monitor", "block", "block-doh"} {
		group := *s
		group.Scopes = nil
		for _, scope := range s.Scopes {
			if !scope.DNS {
				continue
			}
			key := z.DNSMode(scope.Device)
			if key == "block" && p.DoH {
				for _, g := range z.Groups {
					if g.Name == "LAN" {
						for _, dev := range g.Interfaces {
							if dev == scope.Device {
								key = "block-doh"
							}
						}
					}
				}
			}
			if key == mode {
				group.Scopes = append(group.Scopes, scope)
			}
		}
		if len(group.Scopes) == 0 {
			continue
		}
		config := m.configs(&group)[0]
		if mode == "off" {
			if err := m.launch(config, true, nil); err != nil {
				return err
			}
			continue
		}
		w := &dnsLog{ready: make(chan struct{}, 1), log: &m.guard.log, action: "monitor", domains: map[string]string{}, allow: map[string]bool{}}
		var b strings.Builder
		b.WriteString(config)
		b.WriteString("log-queries=extra\n")
		if mode != "monitor" {
			w.action = "block"
		}
		for _, v := range p.Allow {
			if policy.Domain(v) {
				w.allow[v] = true
			}
		}
		for _, h := range s.Hosts {
			w.allow[h.Name] = true
		}
		for _, v := range p.Apps {
			w.domains[v] = "apps"
		}
		for _, source := range p.Sources() {
			if source.IsIP() || source.Kind == "doh-domain" && mode != "block-doh" {
				continue
			}
			id := sourceID(source)
			for _, v := range m.guard.data[source].entries {
				w.domains[v] = id
			}
		}
		if w.action == "block" {
			for v := range w.domains {
				if !w.exempt(v) {
					fmt.Fprintf(&b, "local=/%s/\n", v)
				}
			}
			for v := range w.allow {
				fmt.Fprintf(&b, "server=/%s/#\n", v)
			}
		}
		if err := m.launch(b.String(), true, w); err != nil {
			return err
		}
		if err := m.waitDNS(group.Scopes, w.ready); err != nil {
			return err
		}
	}
	return nil
}

// dnsmasq emits arbitrary write fragments. Discard everything except bounded
// query metadata matching configured categories. Never forward its query log.
type dnsLog struct {
	ready           chan struct{}
	log             *matchLog
	domains         map[string]string
	allow           map[string]bool
	action, partial string
}

func suffix(v string) string { _, tail, _ := strings.Cut(v, "."); return tail }
func (w *dnsLog) exempt(v string) bool {
	for ; v != ""; v = suffix(v) {
		if w.allow[v] {
			return true
		}
	}
	return false
}
func (w *dnsLog) Write(b []byte) (int, error) {
	raw := w.partial + string(b)
	for {
		line, rest, ok := strings.Cut(raw, "\n")
		if !ok {
			w.partial = raw
			if len(raw) > 2048 {
				w.partial = ""
			}
			break
		}
		raw = rest
		if strings.HasSuffix(line, "cleared cache") {
			select {
			case w.ready <- struct{}{}:
			default:
			}
		}
		fields := strings.Fields(line)
		n := len(fields)
		if n < 4 || !strings.HasPrefix(fields[n-4], "query[") || fields[n-2] != "from" {
			continue
		}
		ip, err := netip.ParseAddr(fields[n-1])
		v := strings.TrimSuffix(strings.ToLower(fields[n-3]), ".")
		if err != nil || !policy.Domain(v) || w.exempt(v) {
			continue
		}
		for name := v; name != ""; name = suffix(name) {
			if id := w.domains[name]; id != "" {
				w.log.add(Match{time.Now().UnixMilli(), ip.String(), v, id, w.action})
				break
			}
		}
	}
	return len(b), nil
}

// Parsing large domain tables can take seconds on small gateways. Check
// actual listening sockets without sending artificial queries to upstream.
func (m *services) waitDNS(scopes []policy.Scope, ready <-chan struct{}) error {
	pending := map[string]bool{}
	for _, s := range scopes {
		addr := netip.MustParsePrefix(s.Address).Addr().As4()
		pending[fmt.Sprintf("%08X:0035", binary.NativeEndian.Uint32(addr[:]))] = true
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) && m.alive() {
		f, err := os.Open("/proc/net/tcp")
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) > 3 && fields[3] == "0A" {
				delete(pending, fields[1])
			}
		}
		f.Close()
		if len(pending) == 0 {
			select {
			case <-ready:
				return nil
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("protected DNS listeners not ready")
}
