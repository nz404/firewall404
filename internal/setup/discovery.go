// Package setup plans panel access without changing the running firewall.
package setup

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"firewall404/internal/policy"
)

type Address struct {
	Device string
	Prefix netip.Prefix
}

func (a Address) IP() string { return a.Prefix.Addr().String() }

type Inventory struct {
	Devices   []string
	Addresses []Address
	SSH, Busy []int
	Client    string
}

func Discover(connection string) (Inventory, error) {
	var result Inventory
	links, err := net.Interfaces()
	if err != nil {
		return result, err
	}
	for _, l := range links {
		if l.Flags&net.FlagLoopback != 0 {
			continue
		}
		// Use the same naming rules as the daemon before printing or exporting a name.
		z := policy.ZoneConfig{Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{l.Name}}}}
		if z.Validate() != nil {
			continue
		}
		result.Devices = append(result.Devices, l.Name)
		if l.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := l.Addrs()
		if err != nil {
			return result, err
		}
		for _, raw := range addresses {
			p, e := netip.ParsePrefix(raw.String())
			if e == nil && p.Addr().IsGlobalUnicast() && !p.Addr().Is4In6() {
				result.Addresses = append(result.Addresses, Address{l.Name, p})
			}
		}
	}
	if f := strings.Fields(connection); len(f) == 4 && policy.Port(f[1]) && policy.Port(f[3]) {
		if a, e := netip.ParseAddr(f[0]); e == nil && a.Unmap().IsGlobalUnicast() && a.Zone() == "" {
			result.Client = a.Unmap().String()
		}
	}
	slices.SortStableFunc(result.Addresses, func(a, b Address) int { return a.Prefix.Addr().BitLen() - b.Prefix.Addr().BitLen() })
	return result, nil
}

// Conservative candidates. An assigned address alone cannot prove reachability.
func Public(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Is4In6() || a.Zone() != "" {
		return false
	}
	if a.Is6() && !netip.MustParsePrefix("2000::/3").Contains(a) {
		return false
	}
	for _, cidr := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		if netip.MustParsePrefix(cidr).Contains(a) {
			return false
		}
	}
	return true
}

// Called only after the operator explicitly selects the external check.
func LookupIPv4() (string, error) {
	c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Get("https://api.ipify.org/")
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 65))
	a, e := netip.ParseAddr(strings.TrimSpace(string(raw)))
	if err != nil || r.StatusCode != 200 || len(raw) > 64 || e != nil || !a.Is4() || !Public(a) {
		return "", errors.New("no public IPv4 response")
	}
	return a.String(), nil
}
