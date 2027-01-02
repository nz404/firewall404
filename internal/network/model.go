// Package network plans reversible changes to a small subset of rtnetlink.
// Only the daemon constructs Baseline and Undo. Backups contain desired values.
package network

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

type Step struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Parent  string `json:"parent,omitempty"`
	VLAN    int    `json:"vlan,omitempty"`
	MTU     int    `json:"mtu,omitempty"`
	Up      bool   `json:"up,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Metric  int    `json:"metric,omitempty"`
	Boot    bool   `json:"boot,omitempty"`
	Remove  bool   `json:"remove,omitempty"`
}
type Change struct {
	Uplink   *UplinkChange `json:"uplink,omitempty"`
	Steps    []Step        `json:"steps,omitempty"`
	Replace  bool          `json:"replace,omitempty"`
	Override bool          `json:"override,omitempty"`
	Allow    string        `json:"allow,omitempty"`
	Client   string        `json:"client,omitempty"`
	Proof    string        `json:"proof,omitempty"`
}
type Link struct {
	Name, Type, MAC, Status, Owner, Parent string
	MTU, VLAN, Index, Master               int
	Up                                     bool
	RX, TX, RXPackets, TXPackets           uint64
}
type Item struct {
	Step   Step
	Origin string
	Table  int
	Locked bool
}
type View struct {
	Links             []Link
	Addresses, Routes []Item
	Managers          []string
}
type Entry struct {
	Target, Baseline Step
	Override         bool
	MAC              string
}
type Plan struct {
	Apply, Undo []Step
	Saved       []Entry
	Warnings    []string
}

func (p Plan) Digest(c Change, snapshot any) string {
	c.Proof = ""
	b, _ := json.Marshal([]any{p, c, snapshot})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

var name = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$")
var invalid = errors.New("invalid network operation")

func validName(s string) bool { return name.MatchString(s) && s != "lo" }

func (s Step) Validate() error {
	if !validName(s.Name) {
		return invalid
	}
	want := Step{Kind: s.Kind, Name: s.Name}
	switch s.Kind {
	case "link":
		want.Up = s.Up
	case "mtu":
		if s.MTU < 1280 || s.MTU > 65535 {
			return invalid
		}
		want.MTU = s.MTU
	case "bridge", "vlan":
		want.Remove = s.Remove
		if s.Kind == "vlan" {
			if s.VLAN < 1 || s.VLAN > 4094 || !validName(s.Parent) || s.Parent == s.Name {
				return invalid
			}
			want.Parent = s.Parent
			want.VLAN = s.VLAN
		}
	case "address", "route":
		p, err := netip.ParsePrefix(s.CIDR)
		if err != nil || p.String() != s.CIDR || p.Addr().Is4In6() || p.Addr().IsMulticast() || p.Addr().IsLoopback() {
			return invalid
		}
		want.CIDR = s.CIDR
		want.Remove = s.Remove
		if s.Kind == "address" {
			if !p.Addr().IsGlobalUnicast() || p.Bits() == 0 {
				return invalid
			}
		} else {
			if p.Masked() != p || s.Metric < 0 || s.Metric > 2147483647 || p.Addr().Is6() && s.Metric == 0 {
				return invalid
			}
			if s.Gateway != "" {
				a, e := netip.ParseAddr(s.Gateway)
				if e != nil || a.Zone() != "" || a.Is4In6() || a.BitLen() != p.Addr().BitLen() || a.String() != s.Gateway || !(a.IsGlobalUnicast() || a.IsLinkLocalUnicast()) {
					return invalid
				}
			}
			want.Gateway = s.Gateway
			want.Metric = s.Metric
			want.Boot = s.Boot
		}
	default:
		return invalid
	}
	if want != s {
		return invalid
	}
	return nil
}
func (s Step) inverse() Step { s.Remove = !s.Remove; return s }
func (s Step) key() string {
	switch s.Kind {
	case "route":
		return fmt.Sprintf("%s/%s/%s/%s/%d", s.Kind, s.Name, s.CIDR, s.Gateway, s.Metric)
	case "address":
		return s.Kind + "/" + s.Name + "/" + s.CIDR
	case "bridge", "vlan":
		return "create/" + s.Name
	}
	return s.Kind + "/" + s.Name
}
func virtual(l Link) Step {
	return Step{Kind: l.Type, Name: l.Name, VLAN: l.VLAN, Parent: l.Parent}
}
func (v View) link(n string) (Link, bool) {
	for _, l := range v.Links {
		if l.Name == n {
			return l, true
		}
	}
	return Link{}, false
}
func (v View) items(s Step) []Item {
	if s.Kind == "route" {
		return v.Routes
	}
	return v.Addresses
}
func (v View) before(s Step) (Step, error) {
	l, exists := v.link(s.Name)
	switch s.Kind {
	case "vlan", "bridge":
		if !exists {
			s.Remove = true
			return s, nil
		}
		if virtual(l).key() != s.key() || virtual(l) != (Step{Kind: s.Kind, Name: s.Name, Parent: s.Parent, VLAN: s.VLAN}) {
			return Step{}, errors.New("interface name or VLAN conflict")
		}
		return virtual(l), nil
	case "link":
		s.Up = l.Up
	case "mtu":
		s.MTU = l.MTU
	default:
		s.Remove = true
		for _, i := range v.items(s) {
			if i.Step.key() == s.key() && (i.Table == 0 || i.Table == 254) {
				if i.Locked || i.Step.Boot != s.Boot {
					return Step{}, errors.New("dynamic or complex object is read-only")
				}
				s.Remove = false
			}
		}
	}
	return s, nil
}
func rank(s Step) int {
	n := map[string]int{"bridge": 1, "vlan": 2, "mtu": 3, "link": 4, "address": 5, "route": 6}[s.Kind]
	if s.Remove {
		return -n
	}
	return n
}
func order(steps []Step) {
	slices.SortStableFunc(steps, func(a, b Step) int { return rank(a) - rank(b) })
}

func Desired(saved []Entry) []Step {
	out := []Step{}
	for _, e := range saved {
		out = append(out, e.Target)
	}
	order(out)
	return out
}

func Prepare(v View, saved []Entry, c Change) (Plan, error) {
	var plan Plan
	if len(c.Steps) > 128 || !c.Replace && len(c.Steps) > 2 {
		return plan, invalid
	}
	steps := slices.Clone(c.Steps)
	seen := map[string]bool{}
	for _, s := range steps {
		if s.Validate() != nil || seen[s.key()] {
			return plan, invalid
		}
		seen[s.key()] = true
	}
	if !c.Replace && len(steps) == 2 && !(steps[0].Kind == "route" && steps[0].Remove && steps[1].Kind == "route" && !steps[1].Remove) {
		return plan, invalid
	}
	// A restore relinquishes omitted objects by returning them to their captured baseline.
	for _, e := range saved {
		if c.Replace && !seen[e.Target.key()] {
			steps = append(steps, e.Baseline)
		} else {
			plan.Saved = append(plan.Saved, e)
		}
	}
	order(steps)
	created := map[string]bool{}
	removed := map[string]bool{}
	for _, s := range steps {
		if s.Validate() != nil {
			return plan, invalid
		}
		l, exists := v.link(s.Name)
		idx := slices.IndexFunc(plan.Saved, func(e Entry) bool { return e.Target.key() == s.key() })
		isDev := s.Kind == "bridge" || s.Kind == "vlan"
		owner := l.Owner
		if isDev && s.Parent != "" {
			parent, ok := v.link(s.Parent)
			if (!ok && !created[s.Parent]) || removed[s.Parent] || parent.Type == "vlan" {
				return plan, invalid
			}
			if parent.Owner != "" && parent.Owner != "Firewall 404" {
				owner = parent.Owner
			}
		}
		if !isDev && !exists && !created[s.Name] {
			return plan, errors.New("interface not found")
		}
		if removed[s.Name] && !s.Remove {
			if seen[s.key()] {
				return plan, invalid
			}
			continue
		}
		if owner != "" && owner != "Firewall 404" {
			if !c.Override {
				return plan, fmt.Errorf("%s is managed by %s. Explicit override required", s.Name, owner)
			}
			plan.Warnings = append(plan.Warnings, s.Name+" · "+owner)
		}
		before, err := v.before(s)
		if err != nil {
			return plan, err
		}
		if created[s.Name] && s.Kind == "mtu" {
			before.MTU = 1500
		}
		if !c.Replace && before == s {
			return plan, errors.New("object unchanged or absent")
		}
		if isDev {
			if s.Remove {
				if exists && l.Owner != "Firewall 404" {
					return plan, errors.New("only Firewall 404 VLANs and bridges can be deleted")
				}
				for _, child := range v.Links {
					if child.Parent == s.Name && !removed[child.Name] || l.Index != 0 && child.Master == l.Index {
						return plan, errors.New("detach dependent links first")
					}
				}
				for _, a := range v.Addresses {
					if a.Step.Name == s.Name && !strings.HasPrefix(a.Step.CIDR, "fe80:") && !slices.Contains(steps, a.Step.inverse()) {
						return plan, errors.New("remove addresses first")
					}
				}
				for _, r := range v.Routes {
					if r.Step.Name == s.Name && r.Table == 254 && r.Origin != "kernel" && !slices.Contains(steps, r.Step.inverse()) {
						return plan, errors.New("remove static routes first")
					}
				}
				removed[s.Name] = true
			} else {
				if exists && l.Owner != "Firewall 404" {
					return plan, errors.New("device already exists")
				}
				created[s.Name] = !exists
			}
		}
		if s != before {
			plan.Apply = append(plan.Apply, s)
			if !created[s.Name] || isDev {
				if before.Validate() != nil {
					return plan, errors.New("cannot safely restore previous value")
				}
				plan.Undo = append(plan.Undo, before)
			}
			if isDev && s.Remove && exists {
				plan.Undo = append(plan.Undo, Step{Kind: "mtu", Name: l.Name, MTU: l.MTU}, Step{Kind: "link", Name: l.Name, Up: l.Up})
			}
			if s.Kind == "link" && !s.Up || s.Kind == "address" && s.Remove {
				// Link-down and address deletion may also evict routes or secondary addresses.
				for _, group := range [][]Item{v.Addresses, v.Routes} {
					for _, i := range group {
						if i.Step.Name == s.Name && !i.Locked && i.Step.Validate() == nil && !slices.Contains(plan.Undo, i.Step) {
							plan.Undo = append(plan.Undo, i.Step)
						}
					}
				}
			}
		}
		if c.Replace && !seen[s.key()] {
			continue
		}
		if idx >= 0 {
			if plan.Saved[idx].Baseline == s && !c.Replace {
				plan.Saved = slices.Delete(plan.Saved, idx, idx+1)
			} else {
				plan.Saved[idx].Target = s
			}
		} else if s != before || c.Replace {
			mac := l.MAC
			if l.Owner == "Firewall 404" || isDev {
				mac = ""
			}
			plan.Saved = append(plan.Saved, Entry{s, before, c.Override, mac})
		}
	}
	plan.Saved = slices.DeleteFunc(plan.Saved, func(e Entry) bool { return removed[e.Target.Name] })
	if len(plan.Saved) > 128 || len(plan.Undo) > 512 {
		return plan, errors.New("network plan too large")
	}
	order(plan.Undo)
	return plan, nil
}
