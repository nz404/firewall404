package policy

import (
	"errors"
	"fmt"
	"hash/crc32"
	"slices"
)

// Both rates are decimal kilobits per second.
type Shaper struct {
	Device   string `json:"device"`
	Upload   int    `json:"upload"`
	Download int    `json:"download"`
	Fair     bool   `json:"fair"`
}

func (s Shaper) IFB() string { return fmt.Sprintf("f404i%08x", crc32.ChecksumIEEE([]byte(s.Device))) }
func (z *ZoneConfig) Shapers() []Shaper {
	if z == nil {
		return nil
	}
	return z.Shaping
}
func (z *ZoneConfig) validateShaping() error {
	if len(z.Shaping) == 0 {
		return nil
	}
	if !z.Enabled || len(z.Shaping) > 8 {
		return errors.New("CAKE requires active zones and up to eight WAN interfaces")
	}
	var wan []string
	reserved := map[string]bool{}
	for _, g := range z.Groups {
		if g.Name == "WAN" {
			wan = g.Interfaces
		}
		for _, d := range g.Interfaces {
			reserved[d] = true
		}
	}
	used := map[string]bool{}
	for _, s := range z.Shaping {
		if !slices.Contains(wan, s.Device) || used[s.Device] || reserved[s.IFB()] {
			return errors.New("select a unique WAN interface per shaper and leave the managed IFB unassigned")
		}
		if s.Upload < 64 || s.Download < 64 || s.Upload > 10000000 || s.Download > 10000000 {
			return errors.New("CAKE rates must be 64–10000000 kbit/s")
		}
		used[s.Device] = true
		reserved[s.IFB()] = true
	}
	return nil
}
