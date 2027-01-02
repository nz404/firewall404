package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

var nmUnavailable = errors.New("NetworkManager unavailable. Check nmcli and the NetworkManager service")
var occupied = errors.New("WAN interface is unmanaged, unavailable or in use by another connection")

type nmRunner func(...string) (string, error)

func nmcli(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/nmcli", append([]string{"--colors", "no", "--terse", "--escape", "no"}, args...)...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out := limited{remaining: 128 << 10}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", nmUnavailable
	}
	return out.buf.String(), nil
}

func (p uplink) name() string { return "fw404-" + p.ID }
func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
func (p uplink) arguments() []string {
	u := p.Profile
	a := []string{"connection", "add", "save", "no", "type", "ethernet", "ifname", u.Device, "con-name", p.name(), "connection.uuid", p.ID, "connection.autoconnect", "no"}
	if u.MTU != 0 {
		a = append(a, "802-3-ethernet.mtu", strconv.Itoa(u.MTU))
	}
	if u.Clone != "" {
		a = append(a, "802-3-ethernet.cloned-mac-address", u.Clone)
	}
	if p.V4 != nil && p.V6 != nil {
		a = append(a, ipArgs(*p.V4, false, false)...)
		return append(a, ipArgs(*p.V6, false, false)...)
	}
	for _, f := range []string{"ipv4", "ipv6"} {
		v6 := f == "ipv6"
		if u.Mode == "static" && strings.Contains(u.Address, ":") != v6 || u.Mode == "dhcp" && v6 && !u.IPv6 {
			a = append(a, f+".method", "disabled")
			continue
		}
		if u.Mode == "static" {
			a = append(a, f+".method", "manual", f+".addresses", u.Address)
			if u.Default {
				a = append(a, f+".gateway", u.Gateway)
			}
		} else {
			// Keep router advertisements enabled. DHCPv6 alone carries no gateway.
			if v6 && u.PD > 0 {
				a = append(a, "ipv6.dhcp-pd-hint", "::/"+strconv.Itoa(u.PD))
			}
			a = append(a, f+".method", "auto", f+".ignore-auto-dns", yes(u.DNS != ""))
		}
		a = append(a, f+".never-default", yes(!u.Default), f+".route-metric", strconv.Itoa(u.Metric), f+".may-fail", "no")
		var servers []string
		for _, s := range strings.Split(u.DNS, ",") {
			if s != "" && strings.Contains(s, ":") == v6 {
				servers = append(servers, s)
			}
		}
		if len(servers) > 0 {
			a = append(a, f+".dns", strings.Join(servers, ","))
		}
	}
	return a
}

type nmDevice struct {
	Lease4, Lease6       int64
	Duration4, Duration6 int64
	DelegatedPrefix      string
	State                int
	UUID, MAC, Reason    string
	IP, Gateway, DNS     []string
}

// Lease options may be supplied by a remote server. Keep them out of the
// control path and expose only validated, explicitly recognized facts.
func readLeases(nm nmRunner, all map[string]*nmDevice) {
	raw, err := nm("-f", "GENERAL.DEVICE,DHCP4,DHCP6", "device", "show")
	if err != nil {
		return
	}
	var d *nmDevice
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if k == "GENERAL.DEVICE" {
			d = all[v]
			continue
		}
		if d == nil || !(strings.HasPrefix(k, "DHCP4.OPTION[") || strings.HasPrefix(k, "DHCP6.OPTION[")) {
			continue
		}
		key, x, ok := strings.Cut(v, " = ")
		if !ok {
			continue
		}
		if k[4] == '6' && key == "ip6_prefix" {
			if p, e := netip.ParsePrefix(x); e == nil && p.Masked() == p && p.Addr().Is6() && p.Addr().IsGlobalUnicast() {
				d.DelegatedPrefix = p.String()
			}
			continue
		}
		n, err := strconv.ParseInt(x, 10, 64)
		if err != nil || n <= 0 || n >= 1<<34 {
			continue
		}
		switch key {
		case "expiry":
			if k[4] == '4' {
				d.Lease4 = n
			} else {
				d.Lease6 = n
			}
		case "dhcp_lease_time":
			if k[4] == '4' {
				d.Duration4 = n
			} else {
				d.Duration6 = n
			}
		}
	}
}

func devices(nm nmRunner) (map[string]*nmDevice, error) {
	raw, err := nm("-f", "GENERAL,IP4,IP6", "device", "show")
	if err != nil {
		return nil, err
	}
	result := map[string]*nmDevice{}
	var d *nmDevice
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if k == "GENERAL.DEVICE" {
			d = &nmDevice{}
			result[v] = d
			continue
		}
		if d == nil {
			continue
		}
		switch k {
		case "GENERAL.STATE":
			n, _, _ := strings.Cut(v, " ")
			d.State, _ = strconv.Atoi(n)
		case "GENERAL.CON-UUID":
			if v != "--" {
				d.UUID = v
			}
		case "GENERAL.HWADDR":
			d.MAC = strings.ToLower(v)
		case "GENERAL.REASON":
			switch n, _, _ := strings.Cut(v, " "); n {
			case "5", "15", "16", "17":
				d.Reason = "DHCP failed. Check the upstream server and VLAN"
			case "40":
				d.Reason = "Check the Ethernet cable and carrier"
			case "6":
				d.Reason = "Address configuration expired"
			}
		default:
			if strings.HasPrefix(k, "IP4.ADDRESS[") || strings.HasPrefix(k, "IP6.ADDRESS[") {
				if ip, e := netip.ParsePrefix(v); e == nil && ip.Addr().IsGlobalUnicast() {
					d.IP = append(d.IP, v)
				}
			} else if _, e := netip.ParseAddr(v); e == nil {
				if strings.HasPrefix(k, "IP4.DNS[") || strings.HasPrefix(k, "IP6.DNS[") {
					d.DNS = append(d.DNS, v)
				}
				if k == "IP4.GATEWAY" || k == "IP6.GATEWAY" {
					d.Gateway = append(d.Gateway, v)
				}
			}
		}
	}
	return result, nil
}

// Never select by a user-visible name or delete an arbitrary active profile.
func (p uplink) exists(nm nmRunner) (bool, error) {
	list, err := nm("-f", "UUID,NAME", "connection", "show")
	if err != nil {
		return false, err
	}
	for _, row := range strings.Split(list, "\n") {
		id, name, _ := strings.Cut(row, ":")
		if id == p.ID {
			if name != p.name() {
				return false, occupied
			}
			return true, nil
		}
	}
	return false, nil
}

func (p uplink) start(nm nmRunner) error {
	found, err := p.exists(nm)
	if err != nil {
		return err
	}
	all, err := devices(nm)
	if err != nil {
		return err
	}
	d := all[p.Profile.Device]
	if d == nil {
		return occupied
	}
	if found && d.UUID == p.ID {
		if d.MAC != p.MAC && d.MAC != p.Profile.Clone {
			return occupied
		}
		return nil
	}
	if d.State != 30 || d.UUID != "" || len(d.IP) > 0 || d.MAC != p.MAC {
		return occupied
	}
	if !found {
		if _, err = nm(p.arguments()...); err != nil {
			if p.Profile.PD > 0 {
				return errors.New("NetworkManager rejected the profile. Check DHCPv6 PD support")
			}
			return errors.New("NetworkManager rejected the WAN profile. Check IP and MTU settings")
		}
	}
	if _, err = nm("--wait", "0", "connection", "up", "uuid", p.ID, "ifname", p.Profile.Device); err != nil {
		return errors.New("WAN activation failed. Check carrier and NetworkManager")
	}
	if p.Profile.Reconnect {
		_, err = nm("connection", "modify", "--temporary", "uuid", p.ID, "connection.autoconnect", "yes", "connection.autoconnect-retries", "0")
	}
	return err
}

func (p uplink) stop(nm nmRunner) error {
	found, err := p.exists(nm)
	if err != nil || !found {
		return err
	}
	_, err = nm("--wait", "2", "connection", "delete", "uuid", p.ID)
	return err
}

func (p uplink) clamp(k *Kernel, remove bool) error {
	if !p.Profile.MSS {
		return nil
	}
	table := "fw404_mss_" + strings.ReplaceAll(p.ID, "-", "")
	b, err := k.Run("", "list", "tables")
	if err != nil {
		return err
	}
	exists := false
	for _, line := range strings.Split(string(b), "\n") {
		if line == "table inet "+table {
			exists = true
		}
	}
	if exists {
		out, err := k.Run("", "list", "table", "inet", table)
		if err != nil || !strings.Contains(string(out), `comment "`+p.name()+`"`) {
			return errors.New("MSS table ownership mismatch")
		}
		if !remove {
			return nil
		}
		_, err = k.Run("delete table inet "+table+"\n", "-f", "-")
		return err
	}
	if remove {
		return nil
	}
	// Cap SYN and SYN/ACK in both directions. Never increase a smaller MSS.
	mtu := p.Profile.MTU
	if mtu == 0 {
		mtu = p.BaseMTU
	}
	var s strings.Builder
	fmt.Fprintf(&s, "create table inet %s { comment %q; }\n", table, p.name())
	fmt.Fprintf(&s, "add chain inet %s adjust { type filter hook forward priority mangle; policy accept; }\n", table)
	for _, dir := range []string{"iifname", "oifname"} {
		for _, family := range []string{"ipv4", "ipv6"} {
			size := mtu - 40
			if family == "ipv6" {
				size -= 20
			}
			fmt.Fprintf(&s, "add rule inet %s adjust %s %q meta nfproto %s tcp flags & syn == syn tcp option maxseg size > %d tcp option maxseg size set %d\n", table, dir, p.Profile.Device, family, size, size)
		}
	}
	_, err = k.Run(s.String(), "-f", "-")
	return err
}
