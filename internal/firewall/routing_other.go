//go:build !linux

package firewall

import (
	"errors"
	"firewall404/internal/policy"
)

type routerState struct {
	failure string
	managed bool
}

var errNoFRR = errors.New("FRR requires Linux")

func (*routerState) review(*policy.Routing) (string, error) { return "", errNoFRR }
func (*routerState) status() RoutingStatus                  { return RoutingStatus{Error: errNoFRR.Error()} }
func (*routerState) stop() error                            { return nil }
func (*routerState) health() error                          { return errNoFRR }
func (*routerState) set(r *policy.Routing) error {
	if r != nil {
		return errNoFRR
	}
	return nil
}
