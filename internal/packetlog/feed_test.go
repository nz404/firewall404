package packetlog

import (
	"encoding/binary"
	"strconv"
	"testing"
	"time"
)

func TestFeedBounds(t *testing.T) {
	now := time.Unix(100, 0)
	var f *Feed
	if report := f.Snapshot(now); report.Available || report.Events == nil {
		t.Fatal(report)
	}
	f = &Feed{}
	f.ready.Store(true)
	for i := 0; i < 6; i++ {
		f.add(Event{Rule: "Z1"}, now)
	}
	if r := f.Snapshot(now); !r.Available || len(r.Events) != 5 || r.Skipped != 1 {
		t.Fatal(r)
	}
	for i := 0; i < 60; i++ {
		f.add(Event{Rule: strconv.Itoa(i + 1)}, now)
	}
	if r := f.Snapshot(now); len(r.Events) != 64 || r.Skipped != 2 {
		t.Fatal(r)
	}
	for i := 1; i <= 256; i++ {
		f.add(Event{Rule: "DEFAULT"}, now.Add(time.Duration(i)*time.Second))
	}
	r := f.Snapshot(now.Add(256 * time.Second))
	if len(r.Events) != 256 || r.Events[0].Time != 356000 || r.Events[255].Time != 101000 {
		t.Fatal("wrong ring order")
	}
	r.Events[0].Rule = "modified"
	if r = f.Snapshot(now.Add(555 * time.Second)); len(r.Events) != 1 || r.Events[0].Rule != "DEFAULT" {
		t.Fatal(r)
	}
	if len(f.Snapshot(now.Add(556*time.Second)).Events) > 0 || f.events != [capacity]Event{} {
		t.Fatal("expired data retained")
	}
}

func TestDecodeHeaders(t *testing.T) {
	v4 := []byte{0x46, 0, 0, 28, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 0, 0, 0, 4, 0, 1, 187}
	const label = "FW404-12-accept"
	event, ok := parse(label, 1, v4)
	if !ok || event.Chain != "input" || event.Proto != "tcp" || event.Source != "192.0.2.1" || event.Destination != "192.0.2.2" || event.DPort != 443 || event.SPort != 1024 {
		t.Fatal(event)
	}
	for _, name := range []string{"FW404-0-accept", "FW404-1-unknown", "FW404-12-accept\n", "foreign"} {
		if _, ok = parse(name, 1, v4); ok {
			t.Fatal(name)
		}
	}
	for i := range v4 {
		if e, ok := parse(label, 1, v4[:i]); ok && (i < 24 || e.DPort != 0) {
			t.Fatal(i, e)
		}
	}
	v4[7] = 1
	if e, ok := parse(label, 2, v4); !ok || e.DPort != 0 {
		t.Fatal(e)
	}
	v6 := make([]byte, 56)
	v6[0], v6[5], v6[6], v6[40] = 0x60, 16, 44, 17
	binary.BigEndian.PutUint16(v6[50:], 53)
	if e, ok := parse("FW404-P2-reject", 2, v6); !ok || e.Action != "reject" || e.Rule != "P2" || e.Proto != "udp" || e.DPort != 53 {
		t.Fatal(e)
	}
	v6[43] = 8
	if e, ok := parse(label, 2, v6); !ok || e.DPort != 0 {
		t.Fatal(e)
	}
	v6[6], v6[41] = 0, 255
	if e, ok := parse(label, 2, v6); !ok || e.SPort != 0 || e.DPort != 0 {
		t.Fatal(e)
	}
}
