// Package panel validates the access policy shared by the daemon and web.
package panel

import (
	"errors"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"firewall404/internal/policy"
)

const Open = "0.0.0.0/0,::/0"

type Config struct {
	Host, Proxy       netip.Addr
	Port              int
	Allow, Generation string
}

func Parse(raw string) ([]netip.Prefix, error) {
	parts := strings.Split(raw, ",")
	if len(parts) > 128 {
		return nil, errors.New("maximum 128 panel networks")
	}
	var list []netip.Prefix
	for _, part := range parts {
		part = strings.TrimSpace(part)
		p, err := netip.ParsePrefix(part)
		if err != nil {
			a, e := netip.ParseAddr(part)
			if e != nil || a.Zone() != "" {
				return nil, errors.New("invalid IP or CIDR")
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() || p.Masked() != p {
			return nil, errors.New("use canonical IPv4 or IPv6 networks")
		}
		list = append(list, p)
	}
	return list, nil
}

func Allows(raw, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	list, err := Parse(raw)
	if err != nil {
		return false
	}
	for _, p := range list {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// PrivateNetwork checks that the entire subnet is private. A private
// interface can have a mask extending well beyond its private range.
func PrivateNetwork(prefix netip.Prefix) bool {
	for _, block := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		network := netip.MustParsePrefix(block)
		if prefix.Bits() >= network.Bits() && network.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// ExpandsPublicNetworks checks for new broad grants. Individual client
// addresses are allowed for initial setup. Never impede a narrower grant.
func ExpandsPublicNetworks(previous, proposed string) bool {
	old, _ := Parse(previous)
	list, err := Parse(proposed)
	if err != nil {
		return true
	}
	for _, prefix := range list {
		if prefix.Bits() == prefix.Addr().BitLen() || PrivateNetwork(prefix) {
			continue
		}
		covered := false
		for _, prior := range old {
			if prior.Bits() <= prefix.Bits() && prior.Contains(prefix.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return true
		}
	}
	return false
}

func Unrestricted(raw string) bool {
	list, _ := Parse(raw)
	for _, p := range list {
		if p.Bits() == 0 {
			return true
		}
	}
	return false
}

func Environment() (Config, error) {
	get := func(key, def string) string {
		if v, ok := os.LookupEnv("FIREWALL404_" + key); ok {
			return v
		}
		return def
	}
	c := Config{Allow: get("ALLOWLIST", Open), Generation: get("ACCESS_ID", "")}
	var err error
	c.Host, err = netip.ParseAddr(get("HOST", "127.0.0.1"))
	if err != nil || c.Host.Zone() != "" || c.Host.Is4In6() || c.Host.IsMulticast() {
		return c, errors.New("invalid bind address")
	}
	port := get("PORT", "8080")
	if !policy.Port(port) {
		return c, errors.New("invalid panel port")
	}
	c.Port, _ = strconv.Atoi(port)
	if proxy := get("TRUSTED_PROXY", ""); proxy != "" {
		c.Proxy, err = netip.ParseAddr(proxy)
		if err != nil || c.Proxy.Zone() != "" || c.Proxy.Is4In6() || c.Proxy.IsUnspecified() || c.Proxy.IsMulticast() {
			return c, errors.New("invalid trusted proxy")
		}
	}
	_, err = Parse(c.Allow)
	return c, err
}
