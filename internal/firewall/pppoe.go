package firewall

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"firewall404/internal/network"
)

type pppManager struct {
	redial  map[string]time.Time
	dir     string
	service func(uplink, bool) error
	poll    time.Time
	cursor  int
	applied map[string]string
}

const pppUnit = "firewall404-pppoe@"

var pppUnavailable = errors.New("PPPoE unsupported. Install ppp and the Firewall 404 PPPoE unit")
var pppFailed = errors.New("PPPoE not connected. Check ISP credentials, service, VLAN and carrier")

func pppPlugin() string {
	if _, err := os.Stat("/usr/sbin/pppd"); err != nil {
		return ""
	}
	for _, root := range []string{"/usr/lib/pppd/", "/usr/lib64/pppd/"} {
		for _, name := range []string{"pppoe", "rp-pppoe"} {
			matches, _ := filepath.Glob(root + "*/" + name + ".so")
			if len(matches) > 0 {
				return name
			}
		}
	}
	return ""
}
func pppAvailable() bool {
	_, err := os.Stat("/usr/lib/systemd/system/" + pppUnit + ".service")
	return err == nil && pppPlugin() != ""
}

// Only printable ASCII is accepted. Quote backslashes and quotes for the
// pppd options reader. Never interpolate ISP values into a command line.
func pppOptions(u network.Uplink, plugin, password string) (string, error) {
	if u.Validate() != nil || !u.PPP() || password == "" && u.Mode != "modem" || len(password) > 127 || len(password) > 0 && password[0] == '-' || strings.IndexFunc(password, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
		return "", errors.New("invalid PPP settings or password")
	}
	var b strings.Builder
	b.WriteString("noauth\nnoipdefault\nnoipv6\nhide-password\n")
	if u.Mode == "modem" {
		b.WriteString("local\n115200\nnocrtscts\n")
	}
	prefix := "pppoe-"
	if u.Mode == "pppoe" {
		if plugin == "rp-pppoe" {
			prefix = "rp_pppoe_"
		} else if plugin != "pppoe" {
			return "", pppUnavailable
		}
		b.WriteString("noaccomp\nnopcomp\n")
	}
	b.WriteString("lcp-echo-interval 10\nlcp-echo-failure 3\n")
	if u.Mode == "pppoe" {
		fmt.Fprintf(&b, "plugin %s.so\nnic-%s\n", plugin, u.Parent)
	}
	fmt.Fprintf(&b, "ifname %s\nuser %q\nmtu %d\nmru %d\n", u.Device, u.User, u.MTU, u.MRU)
	if u.Service != "" {
		fmt.Fprintf(&b, "%sservice %q\n", prefix, u.Service)
	}
	if u.AC != "" {
		fmt.Fprintf(&b, "%sac %q\n", prefix, u.AC)
	}
	if u.Default {
		fmt.Fprintf(&b, "defaultroute\ndefaultroute-metric %d\n", u.Metric)
	}
	if u.Mode == "pptp" {
		b.WriteString("refuse-pap\nrefuse-eap\nrefuse-chap\nrefuse-mschap\nrequire-mppe-128\n")
	}
	if u.Reconnect && u.Mode == "pppoe" {
		b.WriteString("persist\nmaxfail 0\nholdoff 10\n")
	}
	if u.DNS == "" {
		b.WriteString("usepeerdns\n")
	}
	fmt.Fprintf(&b, "password %q\n", password)
	return b.String(), nil
}

func (m *pppManager) read(p uplink) (string, error) {
	if !profileID.MatchString(p.ID) || m.dir == "" {
		return "", stale
	}
	file := filepath.Join(m.dir, p.ID, "options")
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 4096 {
		return "", stale
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return "", stale
	}
	_, value, ok := strings.Cut(strings.TrimSuffix(string(data), "\n"), "\npassword ")
	password, err := strconv.Unquote(value)
	if !ok || err != nil {
		return "", stale
	}
	return password, nil
}
func (m *pppManager) prepare(p uplink, password, psk string) error {
	if !profileID.MatchString(p.ID) || m.dir == "" {
		return stale
	}
	options, err := pppOptions(p.Profile, pppPlugin(), password)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(m.dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(m.dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("PPP state directory must be private")
	}
	dir := filepath.Join(m.dir, p.ID)
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if p.Profile.Mode == "modem" {
		u := p.Profile
		if err = privateText(dir, "modem", u.Serial+" "+u.APN+" "+u.Dial); err != nil {
			return err
		}
	}
	if p.Profile.Mode == "pptp" {
		if err = privateText(dir, "pptp-endpoints", p.Local+" "+p.Profile.Server); err != nil {
			return err
		}
	}
	if p.Profile.Mode == "l2tp" {
		if err = writeL2TP(dir, p, psk); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(filepath.Join(dir, "options"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(options)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	for _, path := range []string{dir, m.dir} {
		if err != nil {
			return err
		}
		d, e := os.Open(path)
		if e != nil {
			return e
		}
		err = d.Sync()
		d.Close()
	}
	return err
}

// Retain both generations until the journal has committed or rolled back.
func (m *pppManager) prune(profiles []uplink) {
	if m.dir == "" {
		return
	}
	info, err := os.Lstat(m.dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return
	}
	dirs, _ := os.ReadDir(m.dir)
	for _, d := range dirs {
		if !d.IsDir() || !profileID.MatchString(d.Name()) || slices.ContainsFunc(profiles, func(p uplink) bool { return p.ID == d.Name() }) {
			continue
		}
		for _, file := range []string{"options", "modem", "sim-pin", "pptp-endpoints", "resolv.conf", "xl2tpd.conf", "transport", "swanctl.conf", "strongswan.conf", ""} {
			_ = os.Remove(filepath.Join(m.dir, d.Name(), file))
		}
	}
}

func (e *Engine) planPPP(q Request, c network.Change, v network.View, old uplink) (Reply, error) {
	ch := *c.Uplink
	u := ch.Profile
	m := &e.uplinks.ppp
	if old.ID != "" && old.Profile.Mode != u.Mode || ch.IP != nil || ch.Action == "disconnect" && ch.ReplaceSecret || !ch.ReplaceSecret && ch.Secret != "" {
		return Reply{}, stale
	}
	if ch.Action != "disconnect" && m.service == nil {
		if u.Mode == "modem" {
			if !modemAvailable() {
				return Reply{}, errors.New("serial PPP unsupported. Install ppp and the Firewall 404 modem unit")
			}
		} else if u.Mode == "pptp" {
			if !pptpAvailable() {
				return Reply{}, errors.New("PPTP unsupported. Check pptp-linux, pppd and the Firewall 404 unit")
			}
		} else if u.Mode == "l2tp" {
			if !l2Available() || u.IPsec && ikeBinary() == "" {
				return Reply{}, errL2
			}
		} else if !pppAvailable() {
			return Reply{}, pppUnavailable
		}
	}
	if !ch.ReplaceSecret && (old.ID == "" || old.Profile.Serial != u.Serial || old.Profile.APN != u.APN || old.Profile.Dial != u.Dial || old.Profile.User != u.User || old.Profile.Parent != u.Parent || old.Profile.Service != u.Service || old.Profile.AC != u.AC || old.Profile.Server != u.Server || old.Profile.IPsec != u.IPsec) {
		return Reply{}, errors.New("enter the ISP password for this connection")
	}
	var parent network.Link
	for _, l := range v.Links {
		if l.Name == u.Parent {
			parent = l
		}
		if l.Name == u.Device && !old.Online {
			return Reply{}, occupied
		}
	}
	next := uplink{Profile: u, VLAN: parent.VLAN, Lower: parent.Parent, MAC: parent.MAC, BaseMTU: parent.MTU, Online: ch.Action != "disconnect"}
	if !next.Online {
		next = old
		next.Online = false
	} else {
		if u.Mode == "modem" {
			if old.Online && old.Profile.Serial != u.Serial {
				return Reply{}, errors.New("disconnect before changing modem port")
			}
			for _, p := range e.current.Managed.Uplinks {
				if p.Online && p.Profile.Device != u.Device && p.Profile.Serial == u.Serial {
					return Reply{}, occupied
				}
			}
		} else if u.TunnelPPP() {
			if !isWAN(e.current.Zones, u.Parent) || (parent.Type != "device" && parent.Type != "veth" && parent.Type != "vlan") || parent.Master != 0 || !parent.Up || parent.MTU < max(u.MTU, u.MRU)+100 {
				return Reply{}, errBase
			}
			if err := l2Path(&next, old); err != nil {
				return Reply{}, err
			}
			for _, p := range e.current.Managed.Uplinks {
				if p.Online && p.Profile.Device != u.Device && p.Profile.TunnelPPP() && (p.Profile.Server == u.Server || p.Profile.IPsec && u.IPsec) {
					return Reply{}, occupied
				}
			}
		} else if !pppParent(parent, u, v, e.current.Managed.Uplinks) {
			return Reply{}, occupied
		}
		for _, g := range e.current.Zones.Groups {
			if g.Name != "WAN" && slices.Contains(g.Interfaces, u.Parent) {
				return Reply{}, occupied
			}
		}
		if !u.TunnelPPP() && parent.Owner == "NetworkManager" {
			all, err := devices(e.uplinks.runner())
			d := all[u.Parent]
			if err != nil || d == nil || d.UUID != "" || d.State != 30 {
				return Reply{}, occupied
			}
		}
		if old.ID != "" && (parent.VLAN != old.VLAN || parent.Parent != old.Lower || parent.MAC != old.MAC && parent.MAC != old.Profile.Clone) && !ch.ReplaceSecret {
			return Reply{}, errors.New("port changed. Re-enter ISP credentials")
		}
		if old.Online && (old.Profile.Parent != u.Parent || old.Profile.Clone != u.Clone) {
			return Reply{}, errors.New("disconnect before changing the PPPoE parent or MAC")
		}
		if old.Online {
			next.MAC = old.MAC
		}
	}
	password, psk := ch.Secret, ch.PSK
	pin := ch.PIN
	ch.PIN = ""
	ch.PSK = ""
	ch.Secret = ""
	c.Uplink = &ch
	proof := (network.Plan{}).Digest(c, []any{q.Base, old, next, parent.Index})
	if q.Op == "preview" {
		if password != "" || psk != "" {
			return Reply{}, stale
		}
		r := e.status()
		r.Proof = proof
		r.Preview = fmt.Sprintf("PPPoE %s %s via %s\nUser %s | Service %s | AC %s\nMTU %d MRU %d MSS %t MAC %s\nDefault route %t metric %d DNS %s reconnect %t\nReplace password %t. Check SSH and dashboard access. Confirm within 120 seconds.", ch.Action, u.Device, u.Parent, u.User, u.Service, u.AC, u.MTU, u.MRU, u.MSS, u.Clone, u.Default, u.Metric, u.DNS, u.Reconnect, ch.ReplaceSecret)
		if u.Mode == "l2tp" {
			r.Preview = fmt.Sprintf("L2TP %s %s via %s (%s) to %s/32. IPsec: %t. Plain L2TP is unencrypted.\nUser %s | MTU %d MRU %d MSS %t | Default route %t metric %d DNS %s reconnect %t | Replace credentials %t. Confirm within 120 seconds.", ch.Action, u.Device, u.Parent, next.Local, u.Server, u.IPsec, u.User, u.MTU, u.MRU, u.MSS, u.Default, u.Metric, u.DNS, u.Reconnect, ch.ReplaceSecret)
		}
		if u.Mode == "pptp" {
			r.Preview = fmt.Sprintf("WARNING: PPTP is insecure even with MPPE. Legacy ISP use only.\nPPTP %s %s via %s (%s) to %s/32. TCP 1723 and GRE.\nUser %s | MTU %d MRU %d MSS %t | Default route %t metric %d DNS %s reconnect %t | Replace credentials %t. Confirm within 120 seconds.", ch.Action, u.Device, u.Parent, next.Local, u.Server, u.User, u.MTU, u.MRU, u.MSS, u.Default, u.Metric, u.DNS, u.Reconnect, ch.ReplaceSecret)
		}
		if u.Mode == "modem" {
			r.Preview = fmt.Sprintf("Serial PPP %s %s via %s | APN %s | Dial %s\nMTU %d MRU %d MSS %t | Default route %t metric %d DNS %s reconnect %t | Replace password %t. A wrong PIN costs a SIM attempt. Confirm within 120 seconds.", ch.Action, u.Device, u.Serial, u.APN, u.Dial, u.MTU, u.MRU, u.MSS, u.Default, u.Metric, u.DNS, u.Reconnect, ch.ReplaceSecret)
		}
		return r, nil
	}
	if c.Proof != proof {
		return Reply{}, stale
	}
	boot, err := e.proc.boot()
	if err != nil {
		return Reply{}, err
	}
	if next.Online {
		if !ch.ReplaceSecret {
			password, err = m.read(old)
			if err != nil {
				return Reply{}, errors.New("re-enter the ISP password")
			}
		}
		b := make([]byte, 16)
		rand.Read(b)
		b[6] = b[6]&15 | 64
		b[8] = b[8]&63 | 128
		next.ID = fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
		if u.IPsec && !ch.ReplaceSecret {
			psk = readPSK(m.dir, old.ID)
		}
		err = m.prepare(next, password, psk)
		if err == nil && pin != "" {
			err = privateText(filepath.Join(m.dir, next.ID), "sim-pin", pin)
		}
		if err != nil {
			m.prune(e.current.Managed.Uplinks)
			return Reply{}, err
		}
	}
	reply, err := e.begin(*q.Config, &trial{Boot: boot, Network: &networkTrial{Uplink: &uplinkTrial{Before: old, After: next}}})
	if e.current.Pending == nil {
		m.prune(e.current.Managed.Uplinks)
	}
	return reply, err
}

func pppParent(l network.Link, u network.Uplink, v network.View, profiles []uplink) bool {
	if l.Name != u.Parent || !l.Up || l.Master != 0 || l.MTU < max(u.MTU, u.MRU)+8 || !(l.Type == "vlan" && l.Owner == "Firewall 404" || (l.Type == "device" || l.Type == "veth") && (l.Owner == "external" || l.Owner == "NetworkManager")) {
		return false
	}
	if mac, err := net.ParseMAC(l.MAC); err != nil || len(mac) != 6 {
		return false
	}
	for _, a := range v.Addresses {
		if a.Step.Name == l.Name && !strings.HasPrefix(a.Step.CIDR, "fe80:") {
			return false
		}
	}
	for _, p := range profiles {
		if p.Online && (p.Profile.Device == l.Name || p.Profile.Parent == l.Name && p.Profile.Device != u.Device) {
			return false
		}
	}
	return true
}

func pppExec(path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out := limited{remaining: 2048}
	cmd.Stdout = &out
	if cmd.Run() != nil {
		return "", pppFailed
	}
	return strings.TrimSpace(out.buf.String()), nil
}
func (m *pppManager) unit(p uplink, start bool) error {
	if m.service != nil {
		return m.service(p, start)
	}
	unit := p.unitName()
	if start {
		_, err := pppExec("/usr/bin/systemctl", "--no-block", "start", unit)
		return err
	}
	_, err := pppExec("/usr/bin/systemctl", "stop", unit)
	return err
}
func (m *pppManager) switchProfile(k *Kernel, from, to uplink) error {
	if from.Online {
		if err := m.unit(from, false); err != nil {
			return err
		}
		delete(m.applied, from.ID)
		delete(m.redial, from.ID)
		if from.Profile.TunnelPPP() {
			if err := l2Pin(k, from, false); err != nil {
				return err
			}
		}
		if err := from.clamp(k, true); err != nil {
			return err
		}
		if err := pppMAC(from, false); err != nil {
			return err
		}
	}
	if !to.Online {
		return nil
	}
	if _, err := m.read(to); err != nil {
		return errors.New("PPP credential file unavailable")
	}
	if _, err := net.InterfaceByName(to.Profile.Device); err == nil {
		if m.owns(to) {
			return to.clamp(k, false)
		}
		return occupied
	}
	// Recheck the live port during replay, including after reboot.
	view, err := network.Read()
	if err != nil {
		return err
	}
	var parent network.Link
	for _, l := range view.Links {
		if l.Name == to.Profile.Parent {
			parent = l
		}
	}
	if to.Profile.Mode != "modem" && !to.Profile.TunnelPPP() && !pppParent(parent, to.Profile, view, nil) || parent.VLAN != to.VLAN || parent.Parent != to.Lower || parent.MAC != to.MAC && parent.MAC != to.Profile.Clone {
		return occupied
	}
	if err := pppMAC(to, true); err != nil {
		return err
	}
	if err := to.clamp(k, false); err != nil {
		return err
	}
	if to.Profile.TunnelPPP() {
		if err := l2Pin(k, to, true); err != nil {
			return errors.Join(err, to.clamp(k, true), l2Pin(k, to, false))
		}
	}
	err = m.unit(to, true)
	if err != nil && to.Profile.TunnelPPP() {
		return errors.Join(err, to.clamp(k, true), l2Pin(k, to, false))
	}
	return err
}
func (m *pppManager) owns(p uplink) bool {
	if m.service != nil {
		return true
	}
	pid, err := pppExec("/usr/bin/systemctl", "show", "--property=MainPID", "--value", p.unitName())
	if err != nil || pid == "" || pid == "0" {
		return false
	}
	return m.pidMatches(p, pid)
}
func (m *pppManager) pidMatches(p uplink, pid string) bool {
	for _, base := range []string{"ppp", ""} {
		b, err := os.ReadFile(filepath.Join("/run/firewall404-pppoe-"+p.ID, base, p.Profile.Device+".pid"))
		if err == nil && p.Profile.Mode == "l2tp" {
			return sameUnit(pid, strings.TrimSpace(string(b)))
		}
		if err == nil && strings.TrimSpace(string(b)) == pid {
			return true
		}
	}
	return false
}
func (m *pppManager) device(p uplink) *nmDevice {
	d := &nmDevice{State: 30}
	if !p.Online {
		return d
	}
	d.UUID = p.ID
	d.State = 40
	d.Reason = "Waiting for PPPoE. Check carrier, VLAN, AC and ISP credentials"
	if p.Profile.Mode == "modem" {
		d.Reason = "Waiting for modem. Check serial port, SIM and APN"
	}
	if p.Profile.Mode == "pptp" {
		d.Reason = "Waiting for PPTP. Check TCP 1723, GRE, MS-CHAPv2 and MPPE support"
	}
	if p.Profile.Mode == "l2tp" {
		d.Reason = "Waiting for L2TP. Check the base WAN, server, IPsec and ISP credentials"
	}
	if !profileID.MatchString(p.ID) || p.Profile.Validate() != nil {
		return d
	}
	ip, peer := pppAddress(p.Profile.Device)
	if ip == "" && m.service == nil {
		if code, err := pppExec("/usr/bin/systemctl", "show", "--property=ExecMainStatus", "--value", p.unitName()); err == nil {
			switch code {
			case "70":
				d.Reason = "Modem unavailable. Check port ownership and device"
			case "71":
				d.Reason = "SIM locked or PIN rejected. Check attempts before retrying"
			case "72":
				d.Reason = "Modem dial failed. Check APN, signal and dial number"
			case "19":
				d.Reason = "ISP authentication failed. Check username and password"
			case "2", "4":
				d.Reason = "Check PPP plugin and kernel support"
			case "10", "11", "16":
				d.Reason = "PPP negotiation failed. Check ISP settings and carrier"
			}
		}
	}
	if ip == "" || !m.owns(p) {
		return d
	}
	d.Reason = ""
	d.State = 100
	d.IP = []string{ip}
	if peer != "" {
		d.Gateway = []string{peer}
	}
	if p.Profile.DNS != "" {
		d.DNS = strings.Split(p.Profile.DNS, ",")
	} else {
		b, err := os.ReadFile("/run/firewall404-pppoe-" + p.ID + "/ppp/resolv.conf")
		if err != nil {
			b, _ = os.ReadFile(filepath.Join(m.dir, p.ID, "resolv.conf"))
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == "nameserver" && len(d.DNS) < 3 {
				if a, err := netip.ParseAddr(f[1]); err == nil && a.Is4() && a.IsGlobalUnicast() {
					if !slices.Contains(d.DNS, a.String()) {
						d.DNS = append(d.DNS, a.String())
					}
				}
			}
		}
	}
	return d
}
func (m *pppManager) verify(p uplink) error {
	if !p.Online {
		if _, err := net.InterfaceByName(p.Profile.Device); err == nil {
			return occupied
		}
		return nil
	}
	d := m.device(p)
	if p.Profile.TunnelPPP() && (d.State != 100 || !l2Pinned(p)) {
		return errBase
	}
	if d.State != 100 {
		if p.Profile.Mode == "modem" {
			return errors.New(d.Reason)
		}
		return pppFailed
	}
	if p.Profile.Default && !pppDefault(p.Profile) {
		return errors.New("PPP default route unavailable. Check the route metric")
	}
	return nil
}

// Apply link-scoped DNS only. Never write resolv.conf or change a global
// resolver. Reapply on a new ifindex after carrier loss.
func (e *Engine) syncPPP() {
	m := &e.uplinks.ppp
	ps := e.current.Managed.Uplinks
	if t := e.current.Trial; t != nil && t.Network != nil && t.Network.Uplink != nil {
		ps = t.Network.Uplink.saved(ps)
	}
	if len(ps) == 0 || e.now().Before(m.poll) {
		return
	}
	for range ps {
		m.cursor = (m.cursor + 1) % len(ps)
		p := ps[m.cursor]
		if !p.Online || !p.Profile.PPP() {
			continue
		}
		m.poll = e.now().Add(4 * time.Second)
		if m.applied == nil {
			m.applied = map[string]string{}
		}
		name := p.Profile.Device
		d := m.device(p)
		state := d.Reason
		if d.State == 100 {
			link, err := net.InterfaceByName(name)
			if err != nil {
				return
			}
			state = strconv.Itoa(link.Index) + " " + strings.Join(d.DNS, ",")
			if m.applied[p.ID] == state {
				return
			}
			e.uplinkEvent(name, map[string]string{"modem": "Modem connected", "pptp": "PPTP connected", "l2tp": "L2TP connected", "pppoe": "PPPoE connected"}[p.Profile.Mode])
			if e.current.Pending == nil {
				for _, shape := range e.current.Zones.Shapers() {
					if shape.Device == name && checkShaper(shape) != nil {
						if err := removeShaper(shape); err != nil {
							e.shapingError = err.Error()
						} else if err = createShaper(shape); err != nil {
							e.shapingError = err.Error()
						} else {
							e.shapingError = ""
						}
					}
				}
			}
			if len(d.DNS) > 0 {
				if _, err := pppExec("/usr/bin/resolvectl", append([]string{"dns", name}, d.DNS...)...); err != nil {
					e.uplinkEvent(name, "Link DNS unavailable. Check systemd-resolved")
				}
			}
		} else if m.applied[p.ID] != state {
			e.uplinkEvent(name, state)
		}
		if (p.Profile.Mode == "pptp" || p.Profile.Mode == "modem") && p.Profile.Reconnect && d.State != 100 && e.current.Pending == nil {
			e.retryPPP(p)
		}
		m.applied[p.ID] = state
		return
	}
}

func (m *pppManager) status(r *uplinkReport) {
	r.Modem = modemAvailable()
	r.PPP = pppAvailable()
	r.PPTP = pptpAvailable()
	r.L2TP = l2Available()
	r.IPsec = ikeBinary() != ""
	for _, p := range r.Profiles {
		if !p.Profile.PPP() {
			continue
		}
		d := m.device(p)
		r.Devices[p.Profile.Device] = d
		if d.State == 100 {
			if link, err := net.InterfaceByName(p.Profile.Device); err == nil {
				if age, ok := network.AddressAges()[strconv.Itoa(link.Index)+"/"+strings.Split(d.IP[0], "/")[0]]; ok {
					r.Since[p.Profile.Device] = time.Now().Add(-time.Duration(age) * time.Second).UnixMilli()
				}
			}
		}
	}
}
