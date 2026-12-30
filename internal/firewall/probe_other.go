//go:build !linux

package firewall

import (
	"errors"
	"firewall404/internal/policy"
)

func probeDHCP(*policy.Services) error { return errors.New("DHCP requires Linux") }
