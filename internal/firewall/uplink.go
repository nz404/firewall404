package firewall

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"firewall404/internal/network"
	"firewall404/internal/policy"
)

type uplink struct {
	Local   string `json:",omitempty"`
	Via     string `json:",omitempty"`
	VLAN    int    `json:",omitempty"`
	Lower   string `json:",omitempty"`
	V4, V6  *network.IPConfig
	Profile network.Uplink
	ID, MAC string
	BaseMTU int
	Online  bool
}
type uplinkTrial struct {
	Before, After uplink
	Family        string
}
type uplinkEvent struct {
	At              int64
	Device, Message string
}
type uplinkReport struct {
	Modem             bool
	PPP               bool
	L2TP, IPsec, PPTP bool
	Ages              map[string]uint64
	Neighbors         []network.Neighbor
	Limited           bool
	Profiles          []uplink
	Devices           map[string]*nmDevice
	Events            []uplinkEvent
	Since             map[string]int64
	Error             string
}
type uplinkManager struct {
	ppp       pppManager
	run       nmRunner
	events    []uplinkEvent
	since     map[string]int64
	retry     []string
	nextRetry time.Time
}

func (m *uplinkManager) runner() nmRunner {
	if m.run != nil {
		return m.run
	}
	return nmcli
}
func (e *Engine) uplinkEvent(dev, msg string) {
	m := &e.uplinks
	m.events = append(m.events, uplinkEvent{e.now().UnixMilli(), dev, msg})
	if len(m.events) > 50 {
		m.events = slices.Clone(m.events[1:])
	}
}
func (t uplinkTrial) saved(current []uplink) []uplink {
	out := slices.DeleteFunc(slices.Clone(current), func(p uplink) bool { return p.Profile.Device == t.After.Profile.Device })
	return append(out, t.After)
}
func isWAN(z *policy.ZoneConfig, name string) bool {
	if z != nil && z.Enabled {
		for _, g := range z.Groups {
			if g.Name == "WAN" && slices.Contains(g.Interfaces, name) {
				return true
			}
		}
	}
	return false
}
func (e *Engine) planUplink(q Request, c network.Change) (Reply, error) {
	change := *c.Uplink
	u := change.Profile
	if len(c.Steps) > 0 || c.Override || c.Replace || c.Allow != "" || !isWAN(e.current.Zones, u.Device) {
		return Reply{}, errors.New("select one interface in the enabled WAN zone")
	}
	if change.AcceptPPTP != (u.Mode == "pptp" && change.Action != "disconnect") {
		return Reply{}, errors.New("explicit PPTP risk acknowledgement required for each connection")
	}
	if change.PIN != "" && (u.Mode != "modem" || change.Action == "disconnect" || q.Op == "preview" || !validPIN.MatchString(change.PIN)) {
		return Reply{}, stale
	}
	if change.PSK != "" && (!u.IPsec || !change.ReplaceSecret) {
		return Reply{}, stale
	}
	if !u.PPP() && (change.ReplaceSecret || change.Secret != "") {
		return Reply{}, stale
	}
	if change.IP != nil {
		if change.Action != "family" || u != (network.Uplink{Device: u.Device}) || change.IP.Validate(u.Device) != nil {
			return Reply{}, errors.New("invalid IP family settings")
		}
	} else if err := u.Validate(); err != nil {
		return Reply{}, err
	}
	z := e.current.Zones
	if m := z.WAN(); m != nil {
		for _, l := range m.Links {
			if l.Device == u.Device {
				return Reply{}, errors.New("detach this WAN from Multi-WAN before editing its address")
			}
		}
	}
	if z.FRR().Uses(u.Device) {
		return Reply{}, errors.New("detach this WAN from dynamic routing first")
	}
	if h := z.Cluster(); h != nil && (u.Device == h.Link || u.Device == h.Device) {
		return Reply{}, errors.New("detach this interface from HA first")
	}
	for _, s := range z.Shapers() {
		if u.Device == s.Device || u.Device == s.IFB() {
			return Reply{}, errors.New("detach the shaper before editing this WAN")
		}
	}
	for _, entry := range e.current.Managed.Network {
		if entry.Target.Name == u.Device {
			return Reply{}, errors.New("remove existing managed network changes on this interface first")
		}
	}
	var old uplink
	for _, p := range e.current.Managed.Uplinks {
		if p.Online && p.Profile.Parent == u.Device {
			return Reply{}, occupied
		}
		if p.Profile.Device == u.Device {
			old = p
		}
	}
	if network.PPPDevice.MatchString(u.Device) && !u.PPP() && (old.ID == "" || old.Profile.PPP()) {
		return Reply{}, stale
	}
	if old.ID == "" && len(e.current.Managed.Uplinks) >= 8 {
		return Reply{}, errors.New("at most eight WAN profiles")
	}
	switch change.Action {
	case "family":
		if change.IP == nil || old.ID != "" && !old.Online {
			return Reply{}, stale
		}
		if old.ID == "" {
			u = change.IP.Base(u.Device)
		} else {
			u = old.Profile
		}
	case "connect":
		if old.Online {
			return Reply{}, stale
		}
	case "disconnect":
		if !old.Online || u != old.Profile {
			return Reply{}, stale
		}
	case "reconnect":
		if !old.Online {
			return Reply{}, stale
		}
	default:
		return Reply{}, stale
	}
	v, err := network.Read()
	if err != nil {
		return Reply{}, err
	}
	var link network.Link
	for _, l := range v.Links {
		if l.Name == u.Device {
			link = l
		}
		if l.Name != u.Device && u.Clone != "" && l.MAC == u.Clone && !(old.Online && old.Profile.Clone == u.Clone && old.Profile.Parent == l.Name && u.Parent == l.Name) {
			return Reply{}, errors.New("MAC already in use")
		}
	}
	if u.PPP() {
		return e.planPPP(q, c, v, old)
	}
	if old.Profile.PPP() {
		return Reply{}, stale
	}
	mac, err := net.ParseMAC(link.MAC)
	if err != nil || len(mac) != 6 || link.Master != 0 || (link.Type != "device" && link.Type != "veth") || (link.Owner != "NetworkManager" && link.Owner != "external") || link.MTU < 1280 || link.MTU > 65535 {
		return Reply{}, occupied
	}
	all, err := devices(e.uplinks.runner())
	if err != nil {
		return Reply{}, err
	}
	d := all[u.Device]
	if d == nil || d.UUID != "" && (!old.Online || d.UUID != old.ID) {
		return Reply{}, occupied
	}
	if !old.Online {
		if d.State != 30 || len(d.IP) > 0 {
			return Reply{}, occupied
		}
		for _, a := range v.Addresses {
			if a.Step.Name == u.Device && !strings.HasPrefix(a.Step.CIDR, "fe80:") {
				return Reply{}, occupied
			}
		}
		for _, r := range v.Routes {
			if r.Step.Name == u.Device && r.Origin != "kernel" {
				return Reply{}, occupied
			}
		}
	}
	next := uplink{Profile: u, Online: change.Action != "disconnect", MAC: link.MAC, BaseMTU: link.MTU}
	if old.Online {
		next.MAC = old.MAC
		next.BaseMTU = old.BaseMTU
	}
	family := ""
	if change.IP != nil {
		ip := *change.IP
		if old.Online {
			if d.UUID != old.ID || d.State != 100 {
				return Reply{}, occupied
			}
			family = ip.Family
			if ip.PD != 0 {
				if _, err := e.uplinks.runner()("-g", "ipv6.dhcp-pd-hint", "connection", "show", "uuid", old.ID); err != nil {
					return Reply{}, errors.New("unsupported DHCPv6 prefix hint")
				}
			}
			next = old
		} else if ip.Mode == "disabled" {
			return Reply{}, stale
		}
		next.setFamilies(old.family("ipv4"), old.family("ipv6"))
		if ip.Family == "ipv4" {
			next.V4 = &ip
		} else {
			next.V6 = &ip
		}
		if next.V4.Mode == "disabled" && next.V6.Mode == "disabled" {
			return Reply{}, errors.New("use Disconnect in Overview to stop the entire link")
		}
		if old.Online && ip == old.family(ip.Family) {
			return Reply{}, errors.New("IP settings unchanged")
		}
	} else if old.V4 != nil || old.V6 != nil {
		base := u
		base.MTU, base.Clone, base.MSS, base.Reconnect = old.Profile.MTU, old.Profile.Clone, old.Profile.MSS, old.Profile.Reconnect
		if base != old.Profile {
			return Reply{}, errors.New("use the IPv4 or IPv6 editor")
		}
		next.V4, next.V6 = old.V4, old.V6
	}
	proof := (network.Plan{}).Digest(c, []any{q.Base, old, next, link.Index, link.MAC, d.UUID})
	if q.Op == "preview" {
		res := e.status()
		res.Proof = proof
		raw, _ := json.MarshalIndent(change, "", "  ")
		res.Preview = string(raw) + "\nNetworkManager temporary profile. SSH and dashboard access may change. Confirm within 120 seconds."
		return res, nil
	}
	if proof != c.Proof {
		return Reply{}, errors.New("WAN preview expired")
	}
	boot, err := e.proc.boot()
	if err != nil {
		return Reply{}, err
	}
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	next.ID = fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	if !next.Online || family != "" {
		next.ID = old.ID
	}
	return e.begin(*q.Config, &trial{Boot: boot, Network: &networkTrial{Uplink: &uplinkTrial{Before: old, After: next, Family: family}}})
}

var profileID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

func (p uplink) valid() bool {
	return !p.Online || p.validFamilies() && profileID.MatchString(p.ID) && p.Profile.Validate() == nil && (p.Profile.Mode == "modem" && p.BaseMTU == 0 || p.BaseMTU >= 1280 && p.BaseMTU <= 65535)
}
func (e *Engine) switchUplink(t *uplinkTrial, undo bool) (err error) {
	from, to := t.Before, t.After
	dev := to.Profile.Device
	msg := "WAN change requested"
	if undo {
		from, to = to, from
		msg = "Restoring previous WAN profile"
	}
	if !from.valid() || !to.valid() {
		return stale
	}
	e.uplinkEvent(dev, msg)
	defer func() {
		if err != nil {
			e.uplinkEvent(dev, err.Error())
		}
	}()
	k, ok := e.kernel.(*Kernel)
	if !ok {
		return stale
	}
	if from.Profile.PPP() || to.Profile.PPP() {
		return e.uplinks.ppp.switchProfile(k, from, to)
	}
	nm := e.uplinks.runner()
	if t.Family != "" {
		return editFamily(nm, from, to, t.Family)
	}
	if from.Online {
		delete(e.uplinks.since, from.ID)
		if err = from.stop(nm); err != nil {
			return err
		}
		if err = from.clamp(k, true); err != nil {
			return err
		}
	}
	if to.Online {
		if err = to.start(nm); err != nil {
			return err
		}
		if err = to.clamp(k, false); err != nil {
			return err
		}
		e.uplinkEvent(dev, "Waiting for address configuration")
	} else {
		e.uplinkEvent(dev, "WAN profile disconnected")
	}
	return nil
}
func (e *Engine) replayUplinks() {
	e.uplinks.retry = nil
	e.uplinks.since = nil
	e.uplinks.nextRetry = e.now().Add(30 * time.Second)
	for _, p := range e.current.Managed.Uplinks {
		if p.Online && isWAN(e.current.Zones, p.Profile.Device) {
			// A missing optional manager must not prevent the base firewall starting.
			if err := e.switchUplink(&uplinkTrial{After: p}, false); err != nil && (p.Profile.Reconnect || p.Profile.TunnelPPP()) {
				e.uplinks.retry = append(e.uplinks.retry, p.ID)
			}
		}
	}
}

// Only retry profiles that could not be submitted during boot. After
// activation NetworkManager itself handles carrier loss and DHCP renewal.
func (e *Engine) retryUplink() {
	m := &e.uplinks
	if len(m.retry) == 0 || e.current.Pending != nil || e.now().Before(m.nextRetry) {
		return
	}
	id := m.retry[0]
	m.retry = m.retry[1:]
	m.nextRetry = e.now().Add(30 * time.Second)
	for _, p := range e.current.Managed.Uplinks {
		if p.ID == id && p.Online && isWAN(e.current.Zones, p.Profile.Device) {
			if err := e.switchUplink(&uplinkTrial{After: p}, false); err != nil {
				m.retry = append(m.retry, id)
			}
			return
		}
	}
}

func (e *Engine) verifyUplink(p uplink) (err error) {
	defer func() {
		if err != nil {
			e.uplinkEvent(p.Profile.Device, err.Error())
		} else {
			e.uplinkEvent(p.Profile.Device, "WAN configuration verified")
		}
	}()
	if !p.valid() {
		return stale
	}
	if p.Profile.PPP() {
		if err = e.uplinks.ppp.verify(p); err != nil {
			return err
		}
		return e.kernel.(*Kernel).checkExclusions(e.current.Zones, true)
	}
	nm := e.uplinks.runner()
	found, err := p.exists(nm)
	if err != nil {
		return err
	}
	if !p.Online {
		if found {
			return errors.New("WAN profile still active")
		}
		return nil
	}
	all, err := devices(nm)
	if err != nil {
		return err
	}
	d := all[p.Profile.Device]
	if !found || d == nil || d.UUID != p.ID || d.State != 100 || len(d.IP) == 0 {
		return errors.New("WAN not connected. Check carrier, DHCP and addressing")
	}
	u := p.Profile
	for _, f := range []string{"ipv4", "ipv6"} {
		ip := p.family(f)
		present := slices.ContainsFunc(d.IP, func(a string) bool {
			return strings.Contains(a, ":") == (f == "ipv6") && (ip.Mode == "disabled" || network.ReadyAddress(p.Profile.Device, a))
		})
		if present != (ip.Mode != "disabled") || ip.Mode == "static" && !slices.Contains(d.IP, ip.Address) {
			return errors.New("WAN missing requested address family")
		}
		if ip.Default && (ip.Mode == "static" && !slices.Contains(d.Gateway, ip.Gateway) || ip.Mode == "dhcp" && !slices.ContainsFunc(d.Gateway, func(a string) bool { return strings.Contains(a, ":") == (f == "ipv6") })) {
			return errors.New("WAN missing requested gateway")
		}
	}
	if u.Clone != "" && d.MAC != u.Clone {
		return errors.New("WAN MAC clone not active")
	}
	return e.kernel.(*Kernel).checkExclusions(e.current.Zones, true)
}
func (e *Engine) uplinkStatus(details bool) *uplinkReport {
	r := &uplinkReport{Profiles: e.current.Managed.Uplinks, Devices: map[string]*nmDevice{}, Since: map[string]int64{}}
	if t := e.current.Trial; t != nil && t.Network != nil && t.Network.Uplink != nil {
		r.Profiles = t.Network.Uplink.saved(r.Profiles)
	}
	r.Profiles = slices.Clone(r.Profiles)
	for i, p := range r.Profiles {
		r.Profiles[i].setFamilies(p.family("ipv4"), p.family("ipv6"))
	}
	if details {
		r.Ages = network.AddressAges()
		r.Neighbors, r.Limited = network.Neighbors()
	}
	nm := e.uplinks.runner()
	all, err := devices(nm)
	if err != nil {
		r.Error = err.Error()
	} else {
		for name, d := range all {
			if details || isWAN(e.current.Zones, name) {
				r.Devices[name] = d
			}
		}
		if details {
			readLeases(nm, r.Devices)
		}
		if len(r.Profiles) > 0 && !details {
			data, _ := nm("-f", "UUID,TIMESTAMP", "connection", "show")
			for _, line := range strings.Split(data, "\n") {
				id, stamp, _ := strings.Cut(line, ":")
				for _, p := range r.Profiles {
					if p.ID == id && p.Online {
						if d := r.Devices[p.Profile.Device]; d == nil || d.UUID != id || d.State != 100 {
							delete(e.uplinks.since, id)
							continue
						}
						var ts int64
						if _, err := fmt.Sscan(stamp, &ts); err == nil && ts > 0 {
							if e.uplinks.since == nil {
								e.uplinks.since = map[string]int64{}
							}
							if e.uplinks.since[id] == 0 {
								e.uplinks.since[id] = time.Unix(ts, 0).UnixMilli()
							}
							r.Since[p.Profile.Device] = e.uplinks.since[id]
						}
					}
				}
			}
		}
	}
	e.uplinks.ppp.status(r)
	r.Events = slices.Clone(e.uplinks.events)
	return r
}
