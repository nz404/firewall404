package policy

import "testing"

func TestInspectionValidation(t *testing.T) {
	z := ZoneConfig{Enabled: true, Groups: []Zone{{Name: "LAN", Interfaces: []string{"eth0", "eth1"}}}}
	a, b := Sensor{"eth0", "ids"}, Sensor{"eth1", "ips"}
	for _, bad := range []Inspection{
		{}, {Sensors: []Sensor{a, a}}, {Sensors: []Sensor{{"eth0", "custom"}}}, {Sensors: []Sensor{{"eth9", "ids"}}},
		{Sensors: []Sensor{b}}, {Sensors: []Sensor{b}, Failure: "accept"}, {Sensors: []Sensor{a}, Failure: "closed"},
		{Sensors: []Sensor{a}, Disabled: []int{1}}, {Sensors: []Sensor{a}, Disabled: []int{2000001}, Suppressed: []int{2000001}},
	} {
		z.Inspection = &bad
		if z.Validate() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	z.Inspection = &Inspection{Sensors: []Sensor{a, b}, Failure: "closed"}
	if err := z.Validate(); err != nil {
		t.Fatal(err)
	}
	other := z
	other.Inspection = &Inspection{Sensors: []Sensor{a, b}, Failure: "open"}
	if z.Equal(&other) {
		t.Fatal("policy changed without preview")
	}
	z.Enabled = false
	if z.Validate() == nil {
		t.Fatal("inactive zones")
	}
}
