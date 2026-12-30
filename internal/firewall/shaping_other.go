//go:build !linux

package firewall

import (
	"errors"
	"firewall404/internal/policy"
)

var errNoCake = errors.New("CAKE requires Linux")

func shaperSupport() ShapingReport                      { return ShapingReport{Error: errNoCake.Error()} }
func previewShaper(policy.Shaper, bool) (string, error) { return "", errNoCake }
func checkShaper(policy.Shaper) error                   { return errNoCake }
func createShaper(policy.Shaper) error                  { return errNoCake }
func removeShaper(policy.Shaper) error                  { return errNoCake }
