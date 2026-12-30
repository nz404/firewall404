// Package packetlog retains only bounded, structured metadata from managed NFLOG rules.
package packetlog

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	Group     = 404
	Snaplen   = 96
	capacity  = 256
	retention = 5 * time.Minute
	perSecond = 64
)

type Event struct {
	Time        int64  `json:"time"`
	Rule        string `json:"rule"`
	Action      string `json:"action"`
	Chain       string `json:"chain"`
	In          string `json:"in,omitempty"`
	Out         string `json:"out,omitempty"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Proto       string `json:"proto"`
	SPort       uint16 `json:"sport,omitempty"`
	DPort       uint16 `json:"dport,omitempty"`
}

type Report struct {
	Available bool    `json:"available"`
	Events    []Event `json:"events"`
	Skipped   uint64  `json:"skipped"`
}

type Feed struct {
	ready       atomic.Bool
	protection  []Event
	mu          sync.Mutex
	events      [capacity]Event
	first, size int
	second      int64
	counts      map[string]int
	accepted    int
	skipped     uint64
}

func (f *Feed) Ready() bool { return f != nil && f.ready.Load() }

func (f *Feed) expire(now time.Time) {
	for f.size > 0 && f.events[f.first].Time <= now.Add(-retention).UnixMilli() {
		f.events[f.first] = Event{}
		f.first = (f.first + 1) % capacity
		f.size--
	}
}

func (f *Feed) add(e Event, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.second != now.Unix() || f.counts == nil {
		f.counts = make(map[string]int)
		f.second = now.Unix()
		f.accepted = 0
	}
	// One logical rule may expand to many kernel matches across both families.
	if f.accepted >= perSecond || f.counts[e.Rule] >= 5 {
		f.skipped++
		return
	}
	f.counts[e.Rule]++
	f.accepted++
	e.Time = now.UnixMilli()
	f.expire(now)
	if len(e.Rule) > 2 && e.Rule[0] == 'G' {
		if len(f.protection) >= capacity {
			f.protection = f.protection[1:]
		}
		f.protection = append(f.protection, e)
		return
	}
	f.events[(f.first+f.size)%capacity] = e
	if f.size == capacity {
		f.first = (f.first + 1) % capacity
	} else {
		f.size++
	}
}

func (f *Feed) Snapshot(now time.Time) Report {
	r := Report{Available: f.Ready(), Events: []Event{}}
	if f == nil {
		return r
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expire(now)
	r.Skipped = f.skipped
	r.Events = make([]Event, f.size)
	for i := range r.Events {
		r.Events[i] = f.events[(f.first+f.size-1-i)%capacity]
	}
	return r
}

func (f *Feed) ProtectionEvents(now time.Time) []Event {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(f.protection) > 0 && f.protection[0].Time <= now.Add(-retention).UnixMilli() {
		f.protection = f.protection[1:]
	}
	return append([]Event(nil), f.protection...)
}

var prefix = regexp.MustCompile(`^FW404-([ZP]?[1-9][0-9]{0,15}|DEFAULT|G[SD](?:[0-9a-f]{12}|dot|force))-(accept|monitor|drop|reject|dnat|redirect|masquerade|snat)$`)

// The capture is truncated. Never keep raw bytes or use application data.
func parse(label string, hook byte, data []byte) (Event, bool) {
	var e Event
	parts := prefix.FindStringSubmatch(label)
	if len(parts) != 3 || len(data) < 20 {
		return e, false
	}
	e.Rule, e.Action = parts[1], parts[2]
	switch hook {
	case 0:
		e.Chain = "prerouting"
	case 1:
		e.Chain = "input"
	case 2:
		e.Chain = "forward"
	case 4:
		e.Chain = "postrouting"
	default:
		return e, false
	}
	var proto byte
	var pos int
	fragment := false
	switch data[0] >> 4 {
	case 4:
		pos = int(data[0]&15) * 4
		if pos < 20 || pos > len(data) {
			return e, false
		}
		total := int(binary.BigEndian.Uint16(data[2:]))
		if total < pos {
			return e, false
		}
		data = data[:min(len(data), total)]
		proto = data[9]
		fragment = binary.BigEndian.Uint16(data[6:])&0x1fff != 0
		e.Source = netip.AddrFrom4([4]byte(data[12:16])).String()
		e.Destination = netip.AddrFrom4([4]byte(data[16:20])).String()
	case 6:
		if len(data) < 40 {
			return e, false
		}
		e.Source = netip.AddrFrom16([16]byte(data[8:24])).String()
		e.Destination = netip.AddrFrom16([16]byte(data[24:40])).String()
		proto, pos = data[6], 40
		data = data[:min(len(data), 40+int(binary.BigEndian.Uint16(data[4:])))]
		for pos+8 <= len(data) && (proto == 0 || proto == 43 || proto == 44 || proto == 60 || proto == 51) {
			size := (int(data[pos+1]) + 1) * 8
			if proto == 44 {
				fragment = binary.BigEndian.Uint16(data[pos+2:])&0xfff8 != 0
				size = 8
			}
			if proto == 51 {
				size = (int(data[pos+1]) + 2) * 4
			}
			proto, pos = data[pos], pos+size
			if fragment {
				break
			}
		}
	default:
		return e, false
	}
	switch proto {
	case 6:
		e.Proto = "tcp"
	case 17:
		e.Proto = "udp"
	case 1:
		e.Proto = "icmp"
	case 58:
		e.Proto = "icmpv6"
	default:
		e.Proto = strconv.Itoa(int(proto))
	}
	if !fragment && (proto == 6 || proto == 17) && pos+4 <= len(data) {
		e.SPort = binary.BigEndian.Uint16(data[pos:])
		e.DPort = binary.BigEndian.Uint16(data[pos+2:])
	}
	return e, true
}
