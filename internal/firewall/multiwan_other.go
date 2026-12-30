//go:build !linux

package firewall

import (
	"errors"
	"firewall404/internal/policy"
)

func syncWAN(c *policy.MultiWAN, _ map[int]string, _ []*policy.MultiWAN, _, _ bool) error {
	if c != nil {
		return errors.New("Multi-WAN requires Linux")
	}
	return nil
}
func probeWAN(c *policy.MultiWAN, ch chan []int) { ch <- make([]int, len(c.Links)) }
