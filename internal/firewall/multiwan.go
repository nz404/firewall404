package firewall

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"firewall404/internal/policy"
)

type WANEvent struct {
	Time             int64
	Family           int
	From, To, Reason string
}
type WANLink struct {
	Device                                                  string
	Family, Priority, Reachable, Total, Failures, Successes int
	Checked                                                 int64
	Active, Down                                            bool
	since                                                   time.Time
}
type WANReport struct {
	Links   []WANLink
	History []WANEvent
	Error   string
}

type wanSaved struct {
	Digest   [32]byte
	Selected map[int]string
	History  []WANEvent
}

func wanDigest(c *policy.MultiWAN) [32]byte {
	raw, _ := json.Marshal(c)
	return sha256.Sum256(raw)
}

type wanState struct {
	saved    wanSaved
	path     string
	config   *policy.MultiWAN
	selected map[int]string
	report   WANReport
	next     time.Time
	result   chan []int
}

func (w *wanState) load(path string) {

	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() < 65536 {
		var saved wanSaved
		if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &saved) == nil && len(saved.History) <= 128 {
			w.saved = saved
			w.report.History = saved.History
		}
	}
}
func (w *wanState) save(confirmed bool) {
	if confirmed {
		w.saved.Digest = wanDigest(w.config)
		w.saved.Selected = w.selected
	}
	w.saved.History = w.report.History
	if w.path != "" {
		if err := saveJSON(w.path, w.saved); err != nil {
			w.report.Error = "cannot save WAN history"
		}
	}
}

func (w *wanState) setConfig(c *policy.MultiWAN) {
	if w.config.Equal(c) {
		return
	}
	w.config = c
	w.result = nil
	w.next = time.Time{}
	w.report.Links = nil
	w.report.Error = ""
	w.selected = map[int]string{}
	if c == nil {
		return
	}
	for _, l := range c.Links {
		w.report.Links = append(w.report.Links, WANLink{Device: l.Device, Family: l.Family(), Priority: l.Priority, Total: len(strings.Split(l.Targets, ","))})
	}
	w.selected = w.choose()
	// After a restart or a canceled change, keep the last confirmed path
	// until a higher-priority uplink has passed the recovery threshold.
	if w.saved.Digest == wanDigest(c) {
		for f, dev := range w.saved.Selected {
			for _, candidate := range w.report.Links {
				if candidate.Family != f || candidate.Device != dev {
					continue
				}
				w.selected[f] = dev
				for i, l := range w.report.Links {
					if l.Family == f && l.Priority < candidate.Priority {
						w.report.Links[i].Down = true
					}
				}
			}
		}
	}
	w.updateFlags()
}
func (w *wanState) updateFlags() {
	for i, l := range w.report.Links {
		w.report.Links[i].Active = w.selected[l.Family] == l.Device
	}
}

// A single positive response keeps the link eligible. Require both elapsed
// time and consecutive rounds before changing state in either direction.
func (w *wanState) observe(counts []int, now time.Time) {
	for i, count := range counts {
		l := &w.report.Links[i]
		l.Reachable = count
		l.Checked = now.UnixMilli()
		if count > 0 {
			l.Failures = 0
			l.Successes = min(1000, l.Successes+1)
		} else {
			l.Successes = 0
			l.Failures = min(1000, l.Failures+1)
		}
		if l.Down == (count == 0) {
			l.since = time.Time{}
			continue
		}
		if l.since.IsZero() {
			l.since = now
		}
		if now.Sub(l.since) < time.Duration(w.config.Delay)*time.Second {
			continue
		}
		if l.Down && l.Successes >= w.config.Up || !l.Down && l.Failures >= w.config.Down {
			l.Down = !l.Down
			l.since = time.Time{}
		}
	}
}
func (w *wanState) choose() map[int]string {
	out := map[int]string{}
	for _, f := range []int{4, 6} {
		best := 1000
		for _, l := range w.report.Links {
			if l.Family != f || l.Down || l.Priority >= best {
				continue
			}
			// Do not switch to an unproven backup when its own probes failed.
			if l.Checked != 0 && l.Reachable == 0 && l.Device != w.selected[f] {
				continue
			}
			best = l.Priority
			out[f] = l.Device
		}
		if out[f] == "" && w.selected[f] != "" {
			out[f] = w.selected[f]
		}
	}
	return out
}

func (w *wanState) tick(now time.Time, confirmed bool) {
	if w.config == nil {
		return
	}
	if w.result != nil {
		select {
		case counts := <-w.result:
			w.result = nil
			w.observe(counts, now)
			next := w.choose()
			if err := syncWAN(w.config, next, []*policy.MultiWAN{w.config}, false, false); err != nil {
				w.report.Error = err.Error()
			} else {
				w.report.Error = ""
				changed := false
				for _, f := range []int{4, 6} {
					old := w.selected[f]
					if old == next[f] {
						continue
					}
					reason := "failover"
					for _, l := range w.report.Links {
						if l.Family == f && l.Device == old && !l.Down {
							reason = "failback"
						}
					}
					w.report.History = append([]WANEvent{{now.UnixMilli(), f, old, next[f], reason}}, w.report.History...)
					w.report.History = w.report.History[:min(128, len(w.report.History))]
					changed = true
				}
				w.selected = next
				w.updateFlags()
				if changed {
					w.save(confirmed)
				}
			}
		default:
			return
		}
	}
	if now.Before(w.next) {
		return
	}
	w.next = now.Add(time.Duration(w.config.Interval) * time.Second)
	w.result = make(chan []int, 1)
	go probeWAN(w.config, w.result)
}

func (e *Engine) wanReview(z *policy.ZoneConfig) (string, error) {
	old, c := e.current.Zones.WAN(), z.WAN()
	if c.Equal(old) {
		return "", nil
	}
	if err := syncWAN(c, nil, []*policy.MultiWAN{old}, true, true); err != nil {
		return "", err
	}
	if c == nil {
		return "\nRemove managed Multi-WAN rules and routing tables. Keep the system routes.\n", nil
	}
	var b strings.Builder
	b.WriteString("\nMulti-WAN · TCP 443 · policy routing before main default\n")
	for i, l := range c.Links {
		fmt.Fprintf(&b, "IPv%d %s via %s src %s priority %d table %d mark 0x%x\n", l.Family(), l.Device, l.Gateway, l.Source, l.Priority, 40400+i, wanMark(l.Device))
	}
	return b.String(), nil
}
func (e *Engine) wanApply(z *policy.ZoneConfig, boot bool) error {
	c := z.WAN()
	if !boot && c.Equal(e.wan.config) && !e.recovering {
		return nil
	}
	known := []*policy.MultiWAN{e.current.Zones.WAN(), e.wan.config}
	if p := e.current.Pending; p != nil {
		known = append(known, p.Zones.WAN())
	}
	e.wan.setConfig(c)
	err := syncWAN(c, e.wan.selected, known, false, !boot && !e.recovering)
	if err != nil && boot && c != nil {
		// Keep the panel reachable if DHCP or a physical WAN is late at boot.
		e.wan.report.Error = err.Error()
		return nil
	}
	return err
}
func (e *Engine) wanStatus(q Request) (Reply, error) {
	if q != (Request{Op: "multiwan"}) {
		return Reply{}, errors.New("unexpected WAN arguments")
	}
	r := e.wan.report
	r.Links = slices.Clone(r.Links)
	r.History = slices.Clone(r.History)
	out := Reply{WAN: &r}
	if z := e.current.Zones; z != nil && z.Enabled {
		for _, g := range z.Groups {
			if g.Name == "WAN" {
				out.WANDevices = slices.Clone(g.Interfaces)
			}
		}
	}
	return out, nil
}
