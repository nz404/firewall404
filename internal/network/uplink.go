package network

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// Uplink contains desired settings only. Identity and ownership are assigned
// by the daemon and never accepted from the web client.
type Uplink struct {
	Serial    string `json:"serial,omitempty"`
	APN       string `json:"apn,omitempty"`
	Dial      string `json:"dial,omitempty"`
	Server    string `json:"server,omitempty"`
	IPsec     bool   `json:"ipsec,omitempty"`
	Parent    string `json:"parent,omitempty"`
	User      string `json:"user,omitempty"`
	Service   string `json:"service,omitempty"`
	AC        string `json:"ac,omitempty"`
	MRU       int    `json:"mru,omitempty"`
	Device    string `json:"device"`
	Mode      string `json:"mode"`
	Address   string `json:"address,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
	DNS       string `json:"dns,omitempty"`
	IPv6      bool   `json:"ipv6,omitempty"`
	PD        int    `json:"pd,omitempty"`
	MTU       int    `json:"mtu,omitempty"`
	MSS       bool   `json:"mss,omitempty"`
	Default   bool   `json:"default,omitempty"`
	Metric    int    `json:"metric,omitempty"`
	Reconnect bool   `json:"reconnect,omitempty"`
	Clone     string `json:"clone,omitempty"`
}

type UplinkChange struct {
	PIN        string `json:"pin,omitempty"`
	AcceptPPTP bool   `json:"acceptPPTP,omitempty"`
	PSK        string `json:"psk,omitempty"`
	// Write-only input. Never part of the persisted Uplink or its preview.
	Secret        string    `json:"secret,omitempty"`
	ReplaceSecret bool      `json:"replaceSecret,omitempty"`
	IP            *IPConfig `json:"ip,omitempty"`
	Action        string    `json:"action"`
	Profile       Uplink    `json:"profile"`
}

func usableHost(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && (!ip.Is4() || ip.As4()[0] > 0 && ip.As4()[0] < 224)
}

func subnetEdge(prefix netip.Prefix, ip netip.Addr) bool {
	if !ip.Is4() || prefix.Bits() >= 31 {
		return false
	}
	return ip == prefix.Masked().Addr() || !prefix.Contains(ip.Next())
}

var PPPDevice = regexp.MustCompile("^fwppp[0-7]$")
var ispName = regexp.MustCompile("^[a-zA-Z0-9_@][a-zA-Z0-9_.@:+/-]{0,126}$")

func (u Uplink) TunnelPPP() bool { return u.Mode == "l2tp" || u.Mode == "pptp" }
func (u Uplink) PPP() bool       { return u.Mode == "modem" || u.Mode == "pppoe" || u.TunnelPPP() }

var serialPort = regexp.MustCompile(`^/dev/tty(USB|ACM|S)(0|[1-9][0-9]{0,2})$`)
var apnLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var dialNumber = regexp.MustCompile(`^(\*99(\*\*\*[1-9][0-9]?)?#|#777)$`)

func ValidModem(port, apn, dial string) bool {
	if !serialPort.MatchString(port) || !dialNumber.MatchString(dial) || len(apn) > 100 {
		return false
	}
	for _, label := range strings.Split(apn, ".") {
		if !apnLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (u Uplink) Validate() error {
	if !validName(u.Device) || u.MTU != 0 && (u.MTU < 1280 || u.MTU > 9216) || u.Metric < 1 || u.Metric > 65535 {
		return errors.New("invalid WAN interface, MTU or metric")
	}
	if u.Clone != "" {
		mac, err := net.ParseMAC(u.Clone)
		if err != nil || len(mac) != 6 || mac.String() != u.Clone || mac[0]&1 != 0 || u.Clone == "00:00:00:00:00:00" {
			return errors.New("expected a unicast MAC address")
		}
	}
	if u.DNS != "" {
		servers := strings.Split(u.DNS, ",")
		if len(servers) > 3 {
			return errors.New("use at most three DNS servers")
		}
		for _, s := range servers {
			a, e := netip.ParseAddr(s)
			if e != nil || !usableHost(a) || a.Is4In6() || a.Zone() != "" || a.String() != s || a.Is6() && !u.IPv6 && !strings.Contains(u.Address, ":") || a.Is4() && strings.Contains(u.Address, ":") {
				return errors.New("invalid DNS address or disabled IP family")
			}
		}
	}
	if u.Mode != "modem" && (u.Serial != "" || u.APN != "" || u.Dial != "") {
		return invalid
	}
	if !u.TunnelPPP() && u.Server != "" || u.Mode != "l2tp" && u.IPsec {
		return invalid
	}
	if !u.PPP() && (u.Parent != "" || u.User != "" || u.Service != "" || u.AC != "" || u.MRU != 0) {
		return invalid
	}
	switch u.Mode {
	case "modem":
		if !ValidModem(u.Serial, u.APN, u.Dial) || !PPPDevice.MatchString(u.Device) || u.Parent != "" || u.Clone != "" || u.AC != "" || u.Service != "" || u.Address != "" || u.Gateway != "" || u.IPv6 || u.PD != 0 || u.User != "" && !ispName.MatchString(u.User) || u.MTU < 1280 || u.MTU > 1500 || u.MRU < 1280 || u.MRU > 1500 {
			return errors.New("invalid PPP serial port, APN, dial number or modem settings")
		}
	case "l2tp", "pptp":
		server, err := netip.ParseAddr(u.Server)
		if err != nil || !server.Is4() || !usableHost(server) || server.String() != u.Server || u.AC != "" || u.Service != "" || u.Clone != "" || u.MTU > 1400 || u.MRU > 1400 {
			return errors.New("invalid PPP tunnel IPv4 server, MTU or MRU")
		}
		fallthrough
	case "pppoe":
		if !PPPDevice.MatchString(u.Device) || !validName(u.Parent) || PPPDevice.MatchString(u.Parent) || !ispName.MatchString(u.User) || u.Service != "" && !ispName.MatchString(u.Service) || u.AC != "" && !ispName.MatchString(u.AC) || u.Address != "" || u.Gateway != "" || u.IPv6 || u.PD != 0 || u.MTU < 1280 || u.MTU > 1492 || u.MRU < 1280 || u.MRU > 1492 {
			return errors.New("invalid PPP interface, credentials, service, MTU or MRU")
		}
	case "dhcp":
		if u.Address != "" || u.Gateway != "" || u.PD != 0 && (!u.IPv6 || u.PD < 1 || u.PD > 64) {
			return errors.New("invalid DHCP settings or prefix hint")
		}
	case "static":
		p, err := netip.ParsePrefix(u.Address)
		if err != nil || p.Bits() == 0 || p.Addr().Is4In6() || !usableHost(p.Addr()) || subnetEdge(p, p.Addr()) || p.String() != u.Address || u.IPv6 || u.PD != 0 {
			return errors.New("expected a static address with prefix")
		}
		if u.Default || u.Gateway != "" {
			g, e := netip.ParseAddr(u.Gateway)
			if !u.Default || e != nil || g.String() != u.Gateway || g.Zone() != "" || g.Is4In6() || g == p.Addr() || !(p.Contains(g) && usableHost(g) && !subnetEdge(p, g) || p.Addr().Is6() && g.Is6() && g.IsLinkLocalUnicast()) {
				return errors.New("default route requires a different on-link gateway")
			}
		}
	default:
		return errors.New("unknown WAN mode")
	}
	return nil
}
