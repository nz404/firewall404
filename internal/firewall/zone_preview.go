package firewall

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"firewall404/internal/network"
	"firewall404/internal/policy"
)

type zoneReview struct {
	token  string
	digest [32]byte
	until  time.Time
}

// Only a successful dry run can issue a one-use token. Rebuild on apply to
// catch schedule boundaries, backend selection and changes to network plans.
func (e *Engine) reviewZones(q Request) (Reply, error) {
	if q.Action != nil || q.Next != "" || (q.Op != "preview" && q.Op != "apply") || q.Base != e.current.Revision || e.current.Pending != nil {
		return Reply{}, errors.New("invalid zone transaction")
	}
	if err := q.Config.Validate(); err != nil {
		return Reply{}, err
	}
	if q.Op == "apply" && (q.ZoneProof == "" || q.ZoneProof != e.review.token || !e.now().Before(e.review.until)) {
		return Reply{}, errors.New("zone preview required or expired")
	}
	if err := e.checkWG(q.Config.Zones); err != nil {
		return Reply{}, err
	}
	haText, err := e.reviewHA(q.Config.Zones)
	if err != nil {
		return Reply{}, err
	}
	routingText, err := e.reviewRouting(q.Config.Zones)
	if err != nil {
		return Reply{}, err
	}
	sensorText, err := e.reviewInspection(q.Config.Zones)
	if err != nil {
		return Reply{}, err
	}
	shapeText, err := e.shapingReview(q.Config.Zones)
	if err != nil {
		return Reply{}, err
	}
	wanText, err := e.wanReview(q.Config.Zones)
	if err != nil {
		return Reply{}, err
	}
	preview := q
	preview.Op = "preview"
	preview.ZoneProof = ""
	res, err := e.dispatch(preview)
	if err != nil {
		return Reply{}, err
	}
	if sc := q.Config.Zones.ServiceConfig(); sc != nil {
		if len(sc.Forwarders) > 0 && slices.Contains(e.ports, 53) {
			return Reply{}, errors.New("TCP 53 is reserved for management")
		}
		text, err := e.services.preview(sc)
		if err != nil {
			return Reply{}, err
		}
		res.Preview += text
	}
	res.Preview += wanText + shapeText + sensorText + routingText + haText
	snap := *q.Config
	snap.Revision = q.Base
	raw, _ := json.Marshal([]any{snap, res.Proof, res.Preview})
	sum := sha256.Sum256(raw)
	if q.Op == "preview" {
		if q.ZoneProof != "" {
			return Reply{}, errors.New("unexpected zone proof")
		}
		e.review = zoneReview{rand.Text(), sum, e.now().Add(5 * time.Minute)}
		res.ZoneProof = e.review.token
		summary := snap.Zones
		if g := summary.Geo(); g != nil {
			copyZones, meta := *summary, *g
			meta.Data = ""
			copyZones.GeoIP = &meta
			summary = &copyZones
		}
		data, _ := json.MarshalIndent(summary, "", "  ")
		res.Preview = "Zones\n" + string(data) + "\n" + res.Preview
		return res, nil
	}
	if sum != e.review.digest || !e.now().Before(e.review.until) {
		return Reply{}, errors.New("zone preview required or expired")
	}
	e.review = zoneReview{}
	q.ZoneProof = ""
	return e.dispatch(q)
}

// Check proposed memberships against the live namespace. Replays use stable
// names because links can appear after startup. A restore can create a link.
func checkZoneLinks(z *policy.ZoneConfig, steps []network.Step) error {
	if z == nil || !z.Enabled {
		return nil
	}
	links, err := net.Interfaces()
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, l := range links {
		present[l.Name] = l.Flags&net.FlagLoopback == 0
	}
	for _, step := range steps {
		if step.Kind == "vlan" || step.Kind == "bridge" {
			present[step.Name] = !step.Remove
		}
	}
	for _, s := range z.Tunnels() {
		present[s.Name] = true
	}
	for _, group := range z.Groups {
		for _, dev := range group.Interfaces {
			if !present[dev] && !(group.Name == "WAN" && network.PPPDevice.MatchString(dev)) {
				return fmt.Errorf("zone interface %s is unavailable or loopback", dev)
			}
		}
	}
	return nil
}

func (e *Engine) zonesChanged(s *policy.Snapshot) bool {
	return s != nil && !e.current.Zones.Equal(s.Zones)
}
