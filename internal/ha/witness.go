// Package ha handles lease arbitration. The witness has no firewall API.
package ha

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const LeasePort = "44044"
const ConfigPort = "44045"
const LeaseTime = 20 * time.Second
const MaxLocal = 6 * time.Second

type Beat struct {
	Peer, VIP, Digest  string
	VRID               int
	Ready, Maintenance bool
}
type Grant struct {
	Owner                           string
	PeerSeen, PeerReady, SamePolicy bool
}
type seen struct {
	Beat
	at time.Time
}
type arbiter struct {
	mu            sync.Mutex
	until         time.Time
	owner, digest string
	nodes         map[string]seen
}

func (a *arbiter) decide(now time.Time, ip string, h Beat) Grant {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nodes[ip] = seen{h, now}
	p, ok := a.nodes[h.Peer]
	live := ok && now.Sub(p.at) < 5*time.Second
	match := live && p.VIP == h.VIP && p.VRID == h.VRID && p.Digest == h.Digest
	if !now.Before(a.until) {
		a.owner = ""
	}
	// A standby must never take over with a stale policy. Only the
	// current holder may advance the expected configuration.
	eligible := a.digest == h.Digest || a.digest == "" && (!live || match || !p.Ready)
	if h.Ready && !h.Maintenance && (a.owner == ip || a.owner == "" && !now.Before(a.until) && eligible) {
		a.owner = ip
		a.digest = h.Digest
		a.until = now.Add(LeaseTime)
	}
	return Grant{a.owner, live, match && p.Ready && !p.Maintenance, match}
}

// One independent witness per pair. Never grant immediately on restart:
// a grant from the previous process could still be in use.
func Serve(link, local, first, second string) error {
	if err := Check(link, local, first, second); err != nil {
		return err
	}
	l, err := Listen(link, local, LeasePort)
	if err != nil {
		return err
	}
	defer l.Close()
	a := arbiter{until: time.Now().Add(LeaseTime), nodes: make(map[string]seen)}
	slots := make(chan struct{}, 8)
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-slots; c.Close() }()
			c.SetDeadline(time.Now().Add(time.Second))
			ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			if ip != first && ip != second {
				return
			}
			var h Beat
			dec := json.NewDecoder(io.LimitReader(c, 1024))
			dec.DisallowUnknownFields()
			if dec.Decode(&h) != nil || h.Peer == ip || h.Peer != first && h.Peer != second || len(h.Digest) != 64 || h.VRID < 1 || h.VRID > 255 {
				return
			}
			addr, err := netip.ParseAddr(h.VIP)
			if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() {
				return
			}
			if Check(link, local, first, second) != nil {
				return
			}
			json.NewEncoder(c).Encode(a.decide(time.Now(), ip, h))
		}()
	}
}
func Renew(dev, local, witness string, h Beat) (Grant, error) {
	c, err := Dial(dev, local, witness, LeasePort)
	if err != nil {
		return Grant{}, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if err = json.NewEncoder(c).Encode(h); err != nil {
		return Grant{}, err
	}
	var grant Grant
	err = json.NewDecoder(io.LimitReader(c, 1024)).Decode(&grant)
	if err == nil && grant.Owner != "" && grant.Owner != local && grant.Owner != h.Peer {
		return Grant{}, errors.New("unexpected HA owner")
	}
	return grant, err
}
