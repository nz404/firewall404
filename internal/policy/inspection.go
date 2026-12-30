package policy

import (
	"errors"
	"slices"
)

type Sensor struct {
	Device string `json:"device"`
	Mode   string `json:"mode"`
}

type Inspection struct {
	Sensors    []Sensor `json:"sensors"`
	Failure    string   `json:"failure,omitempty"`
	Disabled   []int    `json:"disabled,omitempty"`
	Suppressed []int    `json:"suppressed,omitempty"`
}

func (z *ZoneConfig) IDS() *Inspection {
	if z == nil {
		return nil
	}
	return z.Inspection
}

func (c *Inspection) Equal(d *Inspection) bool {
	if c == nil || d == nil {
		return c == d
	}
	return c.Failure == d.Failure && slices.Equal(c.Sensors, d.Sensors) && slices.Equal(c.Disabled, d.Disabled) && slices.Equal(c.Suppressed, d.Suppressed)
}

func (c *Inspection) Validate(z *ZoneConfig) error {
	if c == nil {
		return nil
	}
	if !z.Enabled || len(c.Sensors) < 1 || len(c.Sensors) > 8 {
		return errors.New("select 1 to 8 active zone interfaces for Suricata")
	}
	seen := map[string]bool{}
	inline := false
	for _, s := range c.Sensors {
		if seen[s.Device] || (s.Mode != "ids" && s.Mode != "ips") || !slices.ContainsFunc(z.Groups, func(g Zone) bool { return slices.Contains(g.Interfaces, s.Device) }) {
			return errors.New("invalid sensor mode, duplicate or unassigned interface")
		}
		seen[s.Device] = true
		inline = inline || s.Mode == "ips"
	}
	if inline && c.Failure != "open" && c.Failure != "closed" || !inline && c.Failure != "" {
		return errors.New("select fail-open or fail-closed for IPS only")
	}
	if len(c.Disabled)+len(c.Suppressed) > 256 {
		return errors.New("too many ET exceptions")
	}
	ids := map[int]bool{}
	for _, list := range [][]int{c.Disabled, c.Suppressed} {
		for _, id := range list {
			if id < 2000000 || id > 2799999 || ids[id] {
				return errors.New("invalid or duplicate ET Open SID")
			}
			ids[id] = true
		}
	}
	return nil
}
