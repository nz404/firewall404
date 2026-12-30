//go:build !linux

package firewall

import (
	"errors"
	"firewall404/internal/policy"
	"os"
)

func privateKeyOwner(os.FileInfo) bool { return false }
func (e *Engine) checkWG(z *policy.ZoneConfig) error {
	if len(z.Tunnels()) > 0 {
		return errors.New("WireGuard requires Linux")
	}
	return nil
}
func (e *Engine) stopWG(z *policy.ZoneConfig) error  { return nil }
func (e *Engine) startWG(z *policy.ZoneConfig) error { return e.checkWG(z) }
func wgStats(z *policy.ZoneConfig) (map[string]WGStat, error) {
	return nil, errors.New("WireGuard requires Linux")
}
