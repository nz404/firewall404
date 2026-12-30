package firewall

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"firewall404/internal/policy"
)

type ShapingReport struct {
	Modules []string
	Missing []string
	Active  []string
	Error   string
}

func (e *Engine) shapingStatus(q Request) (Reply, error) {
	if q != (Request{Op: "shaping"}) {
		return Reply{}, errors.New("unexpected shaping arguments")
	}
	z := e.current.Zones
	if e.current.Pending != nil {
		z = e.current.Pending.Zones
	}
	r := shaperSupport()
	for _, s := range z.Shapers() {
		if err := checkShaper(s); err != nil {
			r.Error = err.Error()
			continue
		}
		r.Active = append(r.Active, s.Device)
	}
	if r.Error == "" {
		r.Error = e.shapingError
	}
	return Reply{Shaping: &r}, nil
}

func (e *Engine) shapingReview(z *policy.ZoneConfig) (string, error) {
	old, next := e.current.Zones.Shapers(), z.Shapers()
	if slices.Equal(old, next) {
		return "", nil
	}
	var b strings.Builder
	for _, s := range old {
		if slices.Contains(next, s) {
			continue
		}
		if err := checkShaper(s); err != nil {
			if _, conflict := previewShaper(s, false); conflict != nil || slices.ContainsFunc(next, func(t policy.Shaper) bool { return t.Device == s.Device }) {
				return "", err
			}
		}
		fmt.Fprintf(&b, "\nRemove managed CAKE and redirect on %s, release %s and restore kernel defaults.\n", s.Device, s.IFB())
	}
	for _, s := range next {
		if slices.Contains(old, s) {
			continue
		}
		root, err := previewShaper(s, slices.ContainsFunc(old, func(t policy.Shaper) bool { return t.Device == s.Device }))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "\nCAKE %s (current root %s): upload %d kbit/s, download %d kbit/s via %s, NAT-aware per-host fairness %t.\n", s.Device, root, s.Upload, s.Download, s.IFB(), s.Fair)
	}
	if len(next) > 0 {
		if missing := shaperSupport().Missing; len(missing) > 0 {
			fmt.Fprintf(&b, "Kernel modules not visible: %s. Apply checks kernel support before redirecting traffic.\n", strings.Join(missing, ", "))
		}
	}
	return b.String(), nil
}

func (e *Engine) applyShaping(z *policy.ZoneConfig, boot bool) error {
	old, next := e.current.Zones.Shapers(), z.Shapers()
	var trial []policy.Shaper
	if p := e.current.Pending; p != nil {
		trial = p.Zones.Shapers()
	}
	if !boot && slices.Equal(old, next) && (!e.recovering || slices.Equal(old, trial)) {
		return nil
	}
	// The durable journal identifies both possible owners after an interrupted
	// apply. Inspect the live link and redirect again before touching either.
	known := append(slices.Clone(old), trial...)
	var problems []error
	for _, s := range known {
		if slices.Contains(next, s) || slices.ContainsFunc(next, func(t policy.Shaper) bool { return t.Device == s.Device && checkShaper(t) == nil }) {
			continue
		}
		if err := removeShaper(s); err != nil {
			problems = append(problems, err)
		}
	}
	for _, s := range next {
		if !boot && !e.recovering && slices.Contains(old, s) {
			continue
		}
		if err := checkShaper(s); err == nil {
			continue
		}
		// A crash can leave only part of a committed installation.
		if (boot || e.recovering) && slices.Contains(old, s) {
			if err := removeShaper(s); err != nil {
				problems = append(problems, err)
				continue
			}
		}
		if err := createShaper(s); err != nil {
			problems = append(problems, fmt.Errorf("CAKE %s: %w", s.Device, err))
		}
	}
	err := errors.Join(problems...)
	e.shapingError = ""
	if err != nil {
		e.shapingError = err.Error()
		if boot {
			return nil
		}
	}
	return err
}
