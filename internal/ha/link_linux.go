package ha

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
)

// Each remote address maps to a different WireGuard key, with no
// additional allowed IPs. Bind the sockets too, including accepted peers.
func Check(link, local, a, b string) error {
	if local == a || local == b || a == b {
		return errors.New("HA addresses must differ")
	}
	for _, s := range []string{local, a, b} {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			return errors.New("use private IPv4 tunnel addresses")
		}
	}
	l, err := nl.LinkByName(link)
	if err != nil || l.Type() != "wireguard" || l.Attrs().Flags&net.FlagUp == 0 {
		return errors.New("HA requires an active kernel WireGuard link")
	}
	addresses, err := nl.AddrList(l, nl.FAMILY_V4)
	if err != nil || len(addresses) != 1 || addresses[0].IP.String() != local {
		return errors.New("unexpected local WireGuard address")
	}
	c, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer c.Close()
	d, err := c.Device(link)
	if err != nil {
		return err
	}
	want := map[string]bool{a + "/32": true, b + "/32": true}
	for _, p := range d.Peers {
		if len(p.AllowedIPs) != 1 || !want[p.AllowedIPs[0].String()] {
			return errors.New("dedicated HA WireGuard peers require one unique /32 each")
		}
		delete(want, p.AllowedIPs[0].String())
	}
	if len(want) > 0 {
		return errors.New("missing WireGuard peer or witness")
	}
	for _, s := range []string{a, b} {
		routes, err := nl.RouteGet(net.ParseIP(s))
		if err != nil || len(routes) != 1 || routes[0].LinkIndex != l.Attrs().Index {
			return errors.New("HA endpoint route must use the sync link")
		}
	}
	return nil
}

func bind(dev string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var inner error
		err := c.Control(func(fd uintptr) { inner = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev) })
		return errors.Join(err, inner)
	}
}
func Listen(dev, local, port string) (net.Listener, error) {
	c := net.ListenConfig{Control: bind(dev)}
	return c.Listen(context.Background(), "tcp4", net.JoinHostPort(local, port))
}
func Dial(dev, local, target, port string) (net.Conn, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}, Control: bind(dev), Timeout: 750 * time.Millisecond}
	return d.Dial("tcp4", net.JoinHostPort(target, port))
}
