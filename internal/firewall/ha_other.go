//go:build !linux

package firewall

import (
	"errors"
	"firewall404/internal/policy"
)

type pairState struct{}

func (*pairState) status() HAStatus       { return HAStatus{Error: "HA requires Linux"} }
func (*pairState) check(*policy.HA) error { return errors.New("HA requires Linux") }
func (*pairState) set(s policy.Snapshot) error {
	if s.Zones.Cluster() != nil {
		return errors.New("HA requires Linux")
	}
	return nil
}
func (*pairState) commit(policy.Snapshot) {}
func (*pairState) trial()                 {}
func (*pairState) close()                 {}
