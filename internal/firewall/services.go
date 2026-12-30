package firewall

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"

	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"firewall404/internal/policy"
)

const dnsmasq = "/usr/sbin/dnsmasq"

type child struct {
	dns  bool
	cmd  *exec.Cmd
	done chan struct{}
}
type services struct {
	guard           *protection
	zones, dnsZones *policy.ZoneConfig
	leaseFile       string
	active          *policy.Services
	children        []child
	failure         string
	checked         time.Time
}
type Lease struct {
	Device, IP, MAC, Host string
	Expires               int64
}
type ServiceStatus struct {
	Running bool
	Error   string
	Leases  []Lease
}

func (m *services) status(now time.Time) *ServiceStatus {
	res := &ServiceStatus{Running: m.active != nil && m.alive(), Error: m.failure, Leases: []Lease{}}
	if !res.Running {
		return res
	}
	f, err := os.Open(m.leaseFile)
	if err != nil {
		return res
	}
	defer f.Close()
	scan := bufio.NewScanner(io.LimitReader(f, 2<<20))
	for scan.Scan() && len(res.Leases) < 4352 {
		fields := strings.Fields(scan.Text())
		if len(fields) < 4 {
			continue
		}
		expires, err := strconv.ParseInt(fields[0], 10, 64)
		ip, e := netip.ParseAddr(fields[2])
		if err != nil || e != nil || expires <= now.Unix() {
			continue
		}
		for _, v := range m.active.Scopes {
			if v.DHCP != nil && netip.MustParsePrefix(v.Address).Contains(ip) {
				res.Leases = append(res.Leases, Lease{v.Device, fields[2], fields[1], fields[3], expires})
			}
		}
	}
	return res
}

// Separate listeners keep DHCP-only interfaces out of DNS. No config file,
// hosts, resolv.conf, scripts or pid files from the host are used.
func (m *services) configs(s *policy.Services) [2]string {
	var out [2]string
	if s == nil {
		return out
	}
	const base = "bind-dynamic\nno-hosts\nno-resolv\nno-poll\npid-file=\nuser=nobody\nlog-facility=-\n"
	var dns, dhcp strings.Builder
	for i, v := range s.Scopes {
		p := netip.MustParsePrefix(v.Address)
		if v.DNS {
			fmt.Fprintln(&dns, "listen-address="+p.Addr().String())
		}
		if d := v.DHCP; d != nil {
			mask := net.IP(net.CIDRMask(p.Bits(), 32)).String()
			fmt.Fprintf(&dhcp, "interface=%s\ndhcp-range=set:fw%d,%s,%s,%s,1h\ndhcp-option=tag:fw%d,3,%s\ndhcp-option=tag:fw%d,6,%s\n", v.Device, i, d.Start, d.End, mask, i, d.Gateway, i, strings.Join(d.Servers, ","))
			for _, r := range d.Static {
				fmt.Fprintf(&dhcp, "dhcp-host=%s,%s\n", r.MAC, r.IP)
			}
		}
	}
	if dns.Len() != 0 {
		for _, f := range s.Forwarders {
			fmt.Fprintln(&dns, "server="+f)
		}
		for _, h := range s.Hosts {
			fmt.Fprintf(&dns, "host-record=%s,%s\n", h.Name, h.IP)
		}
		out[0] = base + "cache-size=256\n" + dns.String()
	}
	if dhcp.Len() != 0 {
		out[1] = base + "port=0\nexcept-interface=lo\nquiet-dhcp\ndhcp-lease-max=4352\ndhcp-leasefile=" + m.leaseFile + "\n" + dhcp.String()
	}
	return out
}

func serviceLinks(s *policy.Services) error {
	links, err := net.Interfaces()
	if err != nil {
		return err
	}
	found := map[string]bool{}
	for _, link := range links {
		addrs, err := link.Addrs()
		if err != nil {
			return err
		}
		for _, a := range addrs {
			addr, _ := netip.ParsePrefix(a.String())
			for _, v := range s.Scopes {
				p := netip.MustParsePrefix(v.Address)
				if addr.Addr() == p.Addr() {
					if link.Name != v.Device || addr != p || link.Flags&net.FlagLoopback != 0 || link.Flags&net.FlagUp == 0 {
						return errors.New("service address mismatch")
					}
					found[v.Device] = true
				}
			}
			for _, f := range s.Forwarders {
				if addr.Addr().String() == f {
					return errors.New("local DNS forwarder refused")
				}
			}
		}
	}
	for _, v := range s.Scopes {
		if !found[v.Device] {
			return fmt.Errorf("missing service address on %s", v.Device)
		}
	}
	return nil
}

// Refuse any competing local listener, including loopback stubs and
// wildcard sockets. UDP reuse can otherwise allow two DHCP daemons.
func portsFree(dns, dhcp bool) error {
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		tcp := strings.HasPrefix(proto, "tcp")
		if tcp && !dns {
			continue
		}
		f, err := os.Open("/proc/net/" + proto)
		if os.IsNotExist(err) && strings.HasSuffix(proto, "6") {
			continue
		}
		if err != nil {
			return err
		}
		defer f.Close()
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			fields := strings.Fields(scan.Text())
			if len(fields) < 4 || tcp && fields[3] != "0A" {
				continue
			}
			_, port, _ := strings.Cut(fields[1], ":")
			if dns && port == "0035" {
				return errors.New("DNS port 53 in use (check systemd-resolved or dnsmasq)")
			}
			if dhcp && !tcp && port == "0043" {
				return errors.New("DHCP port 67 in use")
			}
		}
		if err := scan.Err(); err != nil {
			return err
		}
	}
	return nil
}

func (m *services) preview(s *policy.Services) (string, error) {
	if s == nil {
		return "", nil
	}
	if err := serviceLinks(s); err != nil {
		return "", err
	}
	configs, old := m.configs(s), m.configs(m.active)
	if err := portsFree(configs[0] != "" && old[0] == "", configs[1] != "" && old[1] == ""); err != nil {
		return "", err
	}
	for _, config := range configs {
		if config == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cmd := exec.CommandContext(ctx, dnsmasq, "--test", "--conf-file=-")
		cmd.Env = []string{"LC_ALL=C"}
		cmd.Stdin = strings.NewReader(config)
		err := cmd.Run()
		cancel()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", errors.New("dnsmasq unavailable. Run sudo firewall404-activate --modules (4)")
			}
			return "", fmt.Errorf("dnsmasq configuration check failed: %w", err)
		}
	}
	return "\nDNS / DHCP\n" + strings.Join(configs[:], "\n"), nil
}

func (m *services) alive() bool {
	for _, c := range m.children {
		select {
		case <-c.done:
			return false
		default:
		}
	}
	return len(m.children) > 0
}
func (m *services) stop() error {
	if err := m.stopChildren(false); err != nil {
		return err
	}
	m.active = nil
	m.dnsZones = nil
	return nil
}
func (m *services) stopChildren(dnsOnly bool) error {
	for _, c := range m.children {
		if dnsOnly && !c.dns {
			continue
		}
		if err := c.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return err
		}
		select {
		case <-c.done:
		case <-time.After(time.Second):
			if err := c.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return err
			}
			select {
			case <-c.done:
			case <-time.After(time.Second):
				return errors.New("dnsmasq did not stop")
			}
		}
	}
	m.children = slices.DeleteFunc(m.children, func(c child) bool { return !dnsOnly || c.dns })
	return nil
}
func (m *services) start(s *policy.Services) (err error) {
	m.failure = ""
	if s == nil {
		return nil
	}
	if m.active.Equal(s) && m.alive() {
		dnsActive := func(g *policy.Protection) bool { return g != nil && (g.LAN != "off" || g.DMZ != "off") }
		if (dnsActive(m.zones.Guard()) || dnsActive(m.dnsZones.Guard())) && !m.zones.Equal(m.dnsZones) {
			return m.reloadDNS(m.zones, m.guard)
		}
		return nil
	}
	if err = m.stop(); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, m.stop())
			m.failure = err.Error()
		}
	}()
	if _, err = m.preview(s); err != nil {
		return err
	}
	if err = probeDHCP(s); err != nil {
		return err
	}
	if err = m.startDNS(s); err != nil {
		return err
	}
	if config := m.configs(s)[1]; config != "" {
		if err = m.launch(config, false, nil); err != nil {
			return err
		}
	}
	m.active = s
	return nil
}
func (m *services) check() error {
	if !m.alive() {
		return errors.New("dnsmasq stopped")
	}
	return serviceLinks(m.active)
}
