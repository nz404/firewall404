package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/ha"
	"firewall404/internal/policy"
)

// The wire schema deliberately excludes accounts, keys, addresses,
// management access, topology and node-local service settings.
type sharedPolicy struct {
	Format      int                 `json:"format"`
	VIP         string              `json:"vip"`
	VRID        int                 `json:"vrid"`
	Groups      []policy.Zone       `json:"groups"`
	Rules       []row               `json:"rules"`
	Aliases     []alias             `json:"aliases"`
	Policies    []policy.ZonePolicy `json:"policies"`
	ZoneRules   []policy.ZoneRule   `json:"zoneRules"`
	LogDefaults bool                `json:"logDefaults"`
}

func share(c configuration) sharedPolicy {
	z := c.Zones
	return sharedPolicy{1, z.HA.VIP, z.HA.VRID, z.Groups, c.Rules, c.Aliases, z.Policies, z.Rules, z.LogDefaults}
}
func mergeShared(c configuration, remote sharedPolicy) (configuration, error) {
	h := c.Zones.Cluster()
	if h == nil || remote.Format != 1 || remote.VIP != h.VIP || remote.VRID != h.VRID || !reflect.DeepEqual(remote.Groups, c.Zones.Groups) {
		return c, bad("Peer HA identity or zone mapping does not match")
	}
	z := *c.Zones
	z.Policies, z.Rules, z.LogDefaults = remote.Policies, remote.ZoneRules, remote.LogDefaults
	c.Zones = &z
	c.Rules, c.Aliases = remote.Rules, remote.Aliases
	_, err := c.project(token(16))
	return c, err
}

type haReview struct {
	sid, base string
	until     time.Time
	policy    sharedPolicy
}

// The listener is read-only, bound both to the tunnel device and IP.
// Re-check committed state and peer identity on every connection.
func (s *Server) ServeHA(ctx context.Context) {
	timer := time.NewTicker(3 * time.Second)
	defer timer.Stop()
	var l net.Listener
	defer func() {
		if l != nil {
			l.Close()
		}
	}()
	var bound policy.HA
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		var h *policy.HA
		var raw string
		if err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='firewall404_zones' AND instr(value, '\"ha\":')>0").Scan(&raw); err == nil {
			var z struct {
				HA *policy.HA `json:"ha"`
			}
			if json.Unmarshal([]byte(raw), &z) == nil {
				h = z.HA
			}
		}
		if l != nil && (h == nil || bound != *h) {
			l.Close()
			l = nil
		}
		if l == nil && h != nil {
			reply, err := s.fw.Call(firewall.Request{Op: "ha"})
			if err != nil || reply.HA == nil || !reply.HA.Running || !reply.HA.WitnessOnline {
				continue
			}
			listener, err := ha.Listen(h.Link, h.Local, ha.ConfigPort)
			if err != nil {
				continue
			}
			bound = *h
			l = listener
			go s.sendShared(listener, bound)
		}
	}
}
func (s *Server) sendShared(l net.Listener, bound policy.HA) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		if ip == bound.Peer {
			if cfg, ok := s.published(bound); ok {
				_ = json.NewEncoder(conn).Encode(cfg)
			}
		}
		conn.Close()
	}
}
func (s *Server) published(bound policy.HA) (sharedPolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.fw.Call(firewall.Request{Op: "ha"})
	if err != nil || r.HA == nil || !r.HA.Active || !r.HA.WitnessOnline {
		return sharedPolicy{}, false
	}
	st, p, err := s.current()
	if err != nil || st.Pending != "" || !p.Config.Zones.Cluster().Equal(&bound) {
		return sharedPolicy{}, false
	}
	return share(p.Config), true
}
func fetchShared(h *policy.HA) (sharedPolicy, error) {
	var remote sharedPolicy
	c, err := ha.Dial(h.Link, h.Local, h.Peer, ha.ConfigPort)
	if err != nil {
		return remote, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	d := json.NewDecoder(io.LimitReader(c, 8<<20))
	d.DisallowUnknownFields()
	if err = d.Decode(&remote); err != nil {
		return remote, err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return remote, errors.New("unexpected policy data")
	}
	return remote, nil
}
func (s *Server) syncHA(a actor, c configuration, base string, preview bool) (configuration, error) {
	h := c.Zones.Cluster()
	if h == nil {
		return c, bad("HA is off")
	}
	st, err := s.fw.Call(firewall.Request{Op: "ha"})
	if err != nil || st.HA == nil || !st.HA.Running || !st.HA.WitnessOnline || st.HA.Owner != h.Peer || st.HA.Active {
		return c, bad("Pull from the standby while the peer holds the lease")
	}
	if preview {
		remote, err := s.pullHA(h)
		if err != nil {
			return c, bad("Cannot read the active gateway policy on the sync link")
		}
		next, err := mergeShared(c, remote)
		if err == nil {
			s.haDraft = haReview{a.SID, base, s.now().Add(5 * time.Minute), remote}
		}
		return next, err
	}
	d := s.haDraft
	if d.sid != a.SID || d.base != base || !s.now().Before(d.until) {
		return c, bad("Review HA policy again")
	}
	s.haDraft = haReview{}
	return mergeShared(c, d.policy)
}
