package policy

import (
	"errors"
	"fmt"

	"regexp"
	"slices"
	"strings"
)

// A missing config is the v2.0 firewall. Disabled configs keep the user's draft.
type ZoneConfig struct {
	HA          *HA          `json:"ha,omitempty"`
	Routing     *Routing     `json:"routing,omitempty"`
	Inspection  *Inspection  `json:"inspection,omitempty"`
	Shaping     []Shaper     `json:"shaping,omitempty"`
	MultiWAN    *MultiWAN    `json:"multiwan,omitempty"`
	GeoIP       *GeoIP       `json:"geoip,omitempty"`
	WireGuard   []WGServer   `json:"wireguard,omitempty"`
	Protection  *Protection  `json:"protection,omitempty"`
	Services    *Services    `json:"services,omitempty"`
	LogDefaults bool         `json:"logDefaults,omitempty"`
	Enabled     bool         `json:"enabled"`
	Groups      []Zone       `json:"groups"`
	Policies    []ZonePolicy `json:"policies,omitempty"`
	Rules       []ZoneRule   `json:"rules,omitempty"`
}

type Zone struct {
	Name       string   `json:"name"`
	Interfaces []string `json:"interfaces"`
}

type ZonePolicy struct {
	Logging bool   `json:"logging,omitempty"`
	From    string `json:"from"`
	To      string `json:"to"`
	Action  string `json:"action"`
}

// HOST selects INPUT. Every other destination is a named egress zone.
type ZoneRule struct {
	Logging bool   `json:"logging,omitempty"`
	From    string `json:"from"`
	To      string `json:"to"`
	Action  string `json:"action"`
	Family  string `json:"family"`
	Proto   string `json:"proto"`
	DPort   string `json:"dport,omitempty"`
	Source  string `json:"source,omitempty"`
}

var zoneName = regexp.MustCompile("^[A-Z][A-Z0-9_-]{0,23}$")

// Empty optional arrays are omitted on the wire.
func (z *ZoneConfig) Equal(other *ZoneConfig) bool {
	if z == nil || other == nil {
		return z == other
	}
	a, b := z.Protection, other.Protection
	if (a == nil) != (b == nil) || a != nil && (a.IP != b.IP || a.LAN != b.LAN || a.DMZ != b.DMZ || a.Force != b.Force || a.DoT != b.DoT || a.DoH != b.DoH || !slices.Equal(a.Feeds, b.Feeds) || !slices.Equal(a.Allow, b.Allow) || !slices.Equal(a.Apps, b.Apps)) {
		return false
	}
	return z.HA.Equal(other.HA) && z.Routing.Equal(other.Routing) && z.Inspection.Equal(other.Inspection) && slices.Equal(z.Shaping, other.Shaping) && z.MultiWAN.Equal(other.MultiWAN) && z.GeoIP.Equal(other.GeoIP) && slices.EqualFunc(z.WireGuard, other.WireGuard, WGServer.Equal) && z.Services.Equal(other.Services) && z.Enabled == other.Enabled && z.LogDefaults == other.LogDefaults && slices.Equal(z.Policies, other.Policies) && slices.Equal(z.Rules, other.Rules) &&
		slices.EqualFunc(z.Groups, other.Groups, func(a, b Zone) bool { return a.Name == b.Name && slices.Equal(a.Interfaces, b.Interfaces) })
}

func (z *ZoneConfig) Validate() error {
	if z == nil {
		return nil
	}
	if len(z.Groups) == 0 && (z.Enabled || z.Protection == nil) || len(z.Groups) > 16 || len(z.Policies) > 272 || len(z.Rules) > 128 {
		return errors.New("use 1–16 zones, up to 272 policies and 128 zone rules")
	}
	names, devices := map[string]bool{}, map[string]bool{}
	for _, g := range z.Groups {
		if !zoneName.MatchString(g.Name) || g.Name == "HOST" || names[g.Name] || len(g.Interfaces) == 0 {
			return errors.New("use unique uppercase zone names with at least one interface. HOST is reserved")
		}
		names[g.Name] = true
		for _, dev := range g.Interfaces {
			if !ifacePattern.MatchString(dev) || dev == "lo" || devices[dev] || len(devices) >= 128 {
				return errors.New("Gunakan hingga 128 interface unik selain loopback")
			}
			devices[dev] = true
		}
	}
	valid := func(from, to, action string) bool {
		return names[from] && (to == "HOST" || names[to]) && slices.Contains([]string{"accept", "drop", "reject"}, action)
	}
	seen := map[[2]string]bool{}
	for _, p := range z.Policies {
		pair := [2]string{p.From, p.To}
		if !valid(p.From, p.To, p.Action) || seen[pair] {
			return errors.New("Kebijakan zona tidak valid atau duplikat")
		}
		seen[pair] = true
	}
	for i, r := range z.Rules {
		// Reuse the same family, address, protocol and port checks as ordinary filters.
		f := Rule{ID: 1, Type: "filter", Chain: "forward", Family: r.Family, Proto: r.Proto, DPort: r.DPort, Action: r.Action}
		if r.Family == "ipv6" {
			f.Sources6 = r.Source
		} else {
			f.Sources = r.Source
		}
		if !valid(r.From, r.To, r.Action) || r.Family == "both" && r.Source != "" || strings.Contains(r.Source, ",") || len(r.Source) > 64 || strings.Contains(r.DPort, ",") || f.Validate() != nil {
			return fmt.Errorf("invalid zone rule %d", i+1)
		}
	}
	if err := z.validateServices(); err != nil {
		return err
	}
	if err := z.HA.Validate(z); err != nil {
		return err
	}
	if err := z.Routing.Validate(z); err != nil {
		return err
	}
	if err := z.Inspection.Validate(z); err != nil {
		return err
	}
	if err := z.validateShaping(); err != nil {
		return err
	}
	if err := z.MultiWAN.Validate(z); err != nil {
		return err
	}
	if err := z.GeoIP.Validate(z); err != nil {
		return err
	}
	if err := z.validateWG(); err != nil {
		return err
	}
	return z.validateProtection()
}

// DefaultAction returns an empty string to continue to the ordinary firewall.
func DefaultAction(from, to string) string {
	switch {
	case from == "WAN":
		return "drop"
	case to == "HOST" || from == to:
		return ""
	case from == "LAN" && to == "WAN":
		return "accept"
	default:
		return "drop"
	}
}
