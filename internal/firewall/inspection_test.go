package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"firewall404/internal/policy"
)

func TestSensorIsolation(t *testing.T) {
	e := Engine{}
	if _, err := e.sensorRequest(Request{Op: "inspection/update", Base: "unexpected"}); err == nil {
		t.Fatal("accepted extra arguments")
	}
	c := &policy.Inspection{Failure: "open", Sensors: []policy.Sensor{{Device: "lan0", Mode: "ids"}, {Device: "wan0", Mode: "ips"}}}
	script, err := sensorScript(nil, c)
	if err != nil || strings.Contains(script, "lan0") || strings.Contains(script, "hook input") || strings.Count(script, "queue num 4040 bypass") != 2 {
		t.Fatal(script, err)
	}
	c.Failure = "closed"
	script, err = sensorScript(nil, c)
	if err != nil || strings.Contains(script, "bypass") {
		t.Fatal(script, err)
	}
	foreign := inventory{sensorTable: []entry{{kind: "table", object: object{Handle: 2}}, {kind: "rule", object: object{Comment: "administrator"}}}}
	if _, err = sensorScript(foreign, c); err == nil {
		t.Fatal("overwrote foreign table")
	}
	if s, err := sensorScript(foreign, nil); s != "" || err != nil {
		t.Fatal("off changed unrelated rules")
	}
}

func TestInspectionFeedFailure(t *testing.T) {
	e := Engine{}
	m := &e.ids
	m.dir = t.TempDir()
	if err := os.WriteFile(m.file(), []byte("stable"), 0600); err != nil {
		t.Fatal(err)
	}
	m.pending = make(chan error, 1)
	m.pending <- errors.New("validation failed")
	if err := e.tickInspection(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(m.file()); err != nil || string(data) != "stable" || m.updateFailure == "" {
		t.Fatal("lost last working profile")
	}
	if _, err := extractET(strings.NewReader("not an archive")); err == nil {
		t.Fatal("accepted malformed feed")
	}
}

func TestSensorActions(t *testing.T) {
	data := []byte("alert tcp any any -> any any (msg:\"confidence High\"; sid:2000001;)\nalert udp any any -> any any (msg:\"test\"; sid:2000002; metadata:confidence High;)\nalert icmp any any -> any any (msg:\"disabled\"; sid:2000003;)\n")
	dir := t.TempDir()
	c := &policy.Inspection{Disabled: []int{2000003}, Suppressed: []int{2000002}}
	for _, ips := range []bool{false, true} {
		if err := writeSensor(dir, data, c, ips); err != nil {
			t.Fatal(err)
		}
		rules, err := os.ReadFile(filepath.Join(dir, "active.rules"))
		if err != nil || strings.Contains(string(rules), "disabled") || strings.Contains(string(rules), "drop tcp") || strings.Contains(string(rules), "drop udp") != ips {
			t.Fatal(string(rules), err)
		}
		threshold, err := os.ReadFile(filepath.Join(dir, "exceptions.config"))
		if err != nil || string(threshold) != "suppress gen_id 1, sig_id 2000002\n" {
			t.Fatal(string(threshold), err)
		}
	}
}
