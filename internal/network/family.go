package network

import (
	"errors"
	"strings"
)

type Neighbor struct {
	Index               int
	Address, MAC, State string
}

// IPConfig has no link-wide settings. Family is explicit even for disabled
// and automatic modes, where there may be no address to infer it from.
type IPConfig struct {
	SuppressDNS bool   `json:"suppressDNS,omitempty"`
	Family      string `json:"family"`
	Mode        string `json:"mode"`
	Address     string `json:"address,omitempty"`
	Gateway     string `json:"gateway,omitempty"`
	DNS         string `json:"dns,omitempty"`
	Default     bool   `json:"default,omitempty"`
	Metric      int    `json:"metric,omitempty"`
	PD          int    `json:"pd,omitempty"`
}

func (ip IPConfig) Base(device string) Uplink {
	return Uplink{Device: device, Mode: ip.Mode, Address: ip.Address, Gateway: ip.Gateway, DNS: ip.DNS, Default: ip.Default, Metric: ip.Metric, PD: ip.PD, IPv6: ip.Family == "ipv6" && ip.Mode == "dhcp"}
}

func (ip IPConfig) Validate(device string) error {
	if !validName(device) || ip.Family != "ipv4" && ip.Family != "ipv6" {
		return invalid
	}
	if ip.Mode == "disabled" {
		if ip != (IPConfig{Family: ip.Family, Mode: "disabled"}) {
			return invalid
		}
		return nil
	}
	if ip.SuppressDNS && (ip.Mode != "dhcp" || ip.DNS != "") {
		return invalid
	}
	for _, a := range strings.Split(ip.Address+","+ip.Gateway+","+ip.DNS, ",") {
		if a != "" && strings.Contains(a, ":") != (ip.Family == "ipv6") {
			return errors.New("address family mismatch")
		}
	}
	return ip.Base(device).Validate()
}

// Family projects a legacy profile without changing it on disk.
func (u Uplink) Family(f string) IPConfig {
	v6 := f == "ipv6"
	if u.PPP() && v6 || u.Mode == "" || u.Mode == "static" && strings.Contains(u.Address, ":") != v6 || u.Mode == "dhcp" && v6 && !u.IPv6 {
		return IPConfig{Family: f, Mode: "disabled"}
	}
	ip := IPConfig{Family: f, Mode: u.Mode, Address: u.Address, Gateway: u.Gateway, Default: u.Default, Metric: u.Metric}
	if v6 {
		ip.PD = u.PD
	}
	var dns []string
	for _, s := range strings.Split(u.DNS, ",") {
		if s != "" && strings.Contains(s, ":") == v6 {
			dns = append(dns, s)
		}
	}
	ip.DNS = strings.Join(dns, ",")
	ip.SuppressDNS = ip.Mode == "dhcp" && u.DNS != "" && ip.DNS == ""
	return ip
}
