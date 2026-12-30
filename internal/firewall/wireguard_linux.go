package firewall

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"

	"firewall404/internal/policy"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func privateKeyOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func wgLink(name string) (netlink.Link, error) {
	l, err := netlink.LinkByName(name)
	var absent netlink.LinkNotFoundError
	if errors.As(err, &absent) {
		return nil, nil
	}
	return l, err
}
func wgDevice(c *wgctrl.Client, l netlink.Link, s policy.WGServer) (*wgtypes.Device, error) {
	if l != nil && l.Type() == "wireguard" && l.Attrs().Alias == "firewall404:"+s.Key {
		d, err := c.Device(s.Name)
		if err == nil && d.Type == wgtypes.LinuxKernel && d.PublicKey.String() == s.Key {
			return d, nil
		}
	}
	return nil, fmt.Errorf("missing or unmanaged WireGuard interface %s", s.Name)
}
func wgStats(z *policy.ZoneConfig) (map[string]WGStat, error) {
	out := map[string]WGStat{}
	for _, s := range z.Tunnels() {
		if !s.Enabled {
			continue
		}
		c, err := wgctrl.New()
		if err != nil {
			return nil, err
		}
		defer c.Close()
		l, err := wgLink(s.Name)
		if err != nil {
			return nil, err
		}
		d, err := wgDevice(c, l, s)
		if err != nil {
			return nil, err
		}
		if err = wgRoutes(s); err != nil {
			return nil, err
		}
		if d.ListenPort != s.Port || l.Attrs().Flags&net.FlagUp == 0 {
			return nil, errors.New("WireGuard server changed")
		}
		for _, peer := range d.Peers {
			stat := WGStat{RX: peer.ReceiveBytes, TX: peer.TransmitBytes}
			if !peer.LastHandshakeTime.IsZero() {
				stat.Handshake = peer.LastHandshakeTime.UnixMilli()
			}
			out[peer.PublicKey.String()] = stat
		}
		for _, p := range s.Peers {
			if _, ok := out[p.Key]; ok != p.Enabled {
				return nil, errors.New("WireGuard peer changed")
			}
		}
	}
	return out, nil
}

func (e *Engine) checkWG(z *policy.ZoneConfig) error {
	if len(z.Tunnels()) == 0 {
		return nil
	}
	v, err := loadKeys(e.keyPath)
	if err != nil {
		return err
	}
	if _, err = v.subset(z); err != nil {
		return err
	}
	for _, s := range z.Tunnels() {
		l, err := wgLink(s.Name)
		if err != nil {
			return err
		}
		if l != nil {
			if !slices.ContainsFunc(e.current.Zones.Tunnels(), func(old policy.WGServer) bool { return old.Enabled && old.Name == s.Name && old.Key == s.Key }) {
				return fmt.Errorf("interface %s already exists", s.Name)
			}
			c, err := wgctrl.New()
			if err != nil {
				return err
			}
			_, err = wgDevice(c, l, s)
			c.Close()
			if err != nil {
				return err
			}
		}
		if s.Enabled {
			if err = wgRoutes(s); err != nil {
				return err
			}
		}
	}
	return nil
}

func wgRoutes(s policy.WGServer) error {
	for _, cidr := range []string{s.IPv4, s.IPv6} {
		if cidr == "" {
			continue
		}
		p := netip.MustParsePrefix(cidr)
		family := netlink.FAMILY_V4
		if p.Addr().Is6() {
			family = netlink.FAMILY_V6
		}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, r := range routes {
			if r.Dst == nil {
				continue
			}
			bits, _ := r.Dst.Mask.Size()
			if bits == 0 {
				continue
			}
			dst, err := netip.ParsePrefix(r.Dst.String())
			if err != nil {
				return err
			}
			if !p.Overlaps(dst) {
				continue
			}
			l, err := netlink.LinkByIndex(r.LinkIndex)
			if err != nil || l.Attrs().Name != s.Name {
				return fmt.Errorf("%s conflicts with an existing route", cidr)
			}
		}
	}
	return nil
}

// Remove only links recorded in the old transaction. Never adopt an interface
// by name. Keep unchanged links up across unrelated firewall updates.
func (e *Engine) stopWG(z *policy.ZoneConfig) error {
	for _, old := range e.wgActive {
		if !old.Enabled || slices.ContainsFunc(z.Tunnels(), old.Equal) {
			continue
		}
		l, err := wgLink(old.Name)
		if err != nil {
			return err
		}
		if l == nil {
			continue
		}
		if l.Type() != "wireguard" || l.Attrs().Alias != "firewall404:"+old.Key {
			continue
		}
		c, err := wgctrl.New()
		if err != nil {
			return err
		}
		_, err = wgDevice(c, l, old)
		c.Close()
		if err != nil {
			return err
		}
		if err = netlink.LinkDel(l); err != nil {
			return err
		}
	}
	return nil
}
func (e *Engine) startWG(z *policy.ZoneConfig) error {
	e.wgActive = z.Tunnels()
	for _, s := range e.wgActive {
		if !s.Enabled {
			continue
		}
		l, err := wgLink(s.Name)
		if err != nil {
			return err
		}
		if l != nil {
			c, err := wgctrl.New()
			if err != nil {
				return err
			}
			_, err = wgDevice(c, l, s)
			c.Close()
			if err != nil {
				return err
			}
			continue
		}
		if err = wgRoutes(s); err != nil {
			return err
		}
		v, err := loadKeys(e.keyPath)
		if err != nil {
			return err
		}
		if err = createWG(s, v); err != nil {
			return err
		}
	}
	return nil
}
func createWG(s policy.WGServer, v keyring) (err error) {
	secret, err := v.get(s.Key, "")
	if err != nil {
		return err
	}
	cfg := wgtypes.Config{PrivateKey: &secret, ListenPort: &s.Port, ReplacePeers: true}
	for _, p := range s.Peers {
		if !p.Enabled {
			continue
		}
		if _, err = v.get(p.Key, s.Key); err != nil {
			return err
		}
		pub, _ := wgtypes.ParseKey(p.Key)
		peer := wgtypes.PeerConfig{PublicKey: pub, ReplaceAllowedIPs: true}
		for _, ip := range []string{p.IPv4, p.IPv6} {
			if ip == "" {
				continue
			}
			a := netip.MustParseAddr(ip)
			peer.AllowedIPs = append(peer.AllowedIPs, net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())})
		}
		cfg.Peers = append(cfg.Peers, peer)
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = s.Name
	attrs.Alias = "firewall404:" + s.Key
	attrs.MTU = 1280
	l := &netlink.GenericLink{LinkAttrs: attrs, LinkType: "wireguard"}
	if err = netlink.LinkAdd(l); err != nil {
		return fmt.Errorf("cannot create WireGuard interface %s: %w", s.Name, err)
	}
	defer func() {
		if err != nil && l.Index > 0 {
			err = errors.Join(err, netlink.LinkDel(l))
		}
	}()
	c, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer c.Close()
	if err = netlink.LinkSetAlias(l, "firewall404:"+s.Key); err != nil {
		return err
	}
	if err = c.ConfigureDevice(s.Name, cfg); err != nil {
		return errors.New("WireGuard configuration failed. Check UDP port and kernel support")
	}
	for _, cidr := range []string{s.IPv4, s.IPv6} {
		if cidr == "" {
			continue
		}
		a, parseErr := netlink.ParseAddr(cidr)
		if parseErr != nil {
			return parseErr
		}
		if a.IP.To4() == nil {
			a.Flags = unix.IFA_F_NODAD
		}
		if err = netlink.AddrAdd(l, a); err != nil {
			return err
		}
	}
	return netlink.LinkSetUp(l)
}
