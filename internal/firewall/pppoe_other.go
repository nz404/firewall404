//go:build !linux

package firewall

import "firewall404/internal/network"

func l2Path(*uplink, uplink) error       { return errL2 }
func l2Pinned(uplink) bool               { return false }
func l2Pin(*Kernel, uplink, bool) error  { return errL2 }
func pppAddress(string) (string, string) { return "", "" }
func pppDefault(network.Uplink) bool     { return false }
func pppMAC(uplink, bool) error          { return pppUnavailable }
