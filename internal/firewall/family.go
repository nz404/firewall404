package firewall

import (
	"errors"
	"strconv"

	"firewall404/internal/network"
)

func (p uplink) family(f string) network.IPConfig {
	if f == "ipv4" && p.V4 != nil {
		return *p.V4
	}
	if f == "ipv6" && p.V6 != nil {
		return *p.V6
	}
	return p.Profile.Family(f)
}
func (p *uplink) setFamilies(v4, v6 network.IPConfig) { p.V4 = &v4; p.V6 = &v6 }
func (p uplink) validFamilies() bool {
	if p.V4 == nil && p.V6 == nil {
		return true
	}
	return p.V4 != nil && p.V6 != nil && p.V4.Family == "ipv4" && p.V6.Family == "ipv6" && p.V4.Validate(p.Profile.Device) == nil && p.V6.Validate(p.Profile.Device) == nil
}

// Explicitly clear old addresses, gateways and DNS on a live mode change.
// Optional PD properties are not sent to older clients unless needed.
func ipArgs(ip network.IPConfig, live, clearPD bool) []string {
	f := ip.Family + "."
	method := ip.Mode
	if method == "dhcp" {
		method = "auto"
	}
	a := []string{f + "method", method}
	if live || ip.Address != "" {
		a = append(a, f+"addresses", ip.Address)
	}
	if live || ip.Gateway != "" {
		a = append(a, f+"gateway", ip.Gateway)
	}
	if live || ip.DNS != "" {
		a = append(a, f+"dns", ip.DNS)
	}
	if ip.PD != 0 {
		a = append(a, f+"dhcp-pd-hint", "::/"+strconv.Itoa(ip.PD))
	} else if clearPD {
		a = append(a, f+"dhcp-pd-hint", "")
	}
	if method != "disabled" || live {
		a = append(a, f+"ignore-auto-dns", yes(ip.SuppressDNS || ip.DNS != "" && method == "auto"), f+"never-default", yes(!ip.Default), f+"route-metric", strconv.Itoa(ip.Metric), f+"may-fail", yes(method == "disabled"))
	}
	return a
}

// This path is also used to undo a live edit. Never cycle the link or
// reapply an entire NetworkManager connection as a fallback.
func editFamily(nm nmRunner, from, to uplink, f string) error {
	if (f != "ipv4" && f != "ipv6") || from.ID != to.ID || !to.Online || !from.Online || from.Profile != to.Profile {
		return stale
	}
	ok, err := from.exists(nm)
	if err != nil {
		return err
	}
	if !ok {
		return occupied
	}
	all, err := devices(nm)
	if err != nil {
		return err
	}
	name := from.Profile.Device
	if d := all[name]; d == nil || d.UUID != from.ID {
		return occupied
	}
	ip := to.family(f)
	props := ipArgs(ip, true, from.family(f).PD != 0)
	if _, err = nm(append([]string{"device", "modify", name}, props...)...); err != nil {
		return errors.New("unsupported live IP change. The interface will not be restarted")
	}
	if _, err = nm(append([]string{"connection", "modify", "--temporary", "uuid", to.ID}, props...)...); err != nil {
		return errors.New("cannot update the temporary IP profile")
	}
	return nil
}
