package control

import "testing"

func TestStrictWire(t *testing.T) {
	for _, raw := range []string{
		`{"op":"diagnostic","diagnostic":{"tool":"ping","argv":["-f"]}}`,
		`{"op":"diagnostic","diagnostic":{"tool":"log","unit":"web","unit":"sshd"}}`,
		`{"op":"protection/update","feed":{"source":{"kind":"ip","url":"a","url":"b"}}}`,
		`{"op":"protection/update","feed":{"data":"192.0.2.1","path":"/etc/hosts"}}`,
		`{"op":"apply","config":{"zones":{"protection":{"lan":"off","lan":"block"}}}}`,
		`{"op":"status","script":"accept"}`, `{"op":"status","Op":"apply"}`,
		`{"op":"status","op":"apply"}`, `{"op":null}`, `{"op":"status"} {}`,
		`{"op":"apply","config":{"rules":[{"type":"dnat","type":"filter"}]}}`,
		`{"op":"apply","config":{"rules":[{"command":"anything"}]}}`,
		`{"op":"apply","config":{"zones":{"groups":[{"name":"WAN","name":"LAN"}]}}}`,
		`{"op":"apply","config":{"zones":{"rules":[{"script":"accept"}]}}}`,
		`{"op":"apply","config":{"zones":{"enabled":null}}}`,
	} {
		if _, err := Decode([]byte(raw)); err == nil {
			t.Fatal("invalid frame accepted", raw)
		}
	}
	if q, err := Decode([]byte(`{"op":"protection/update","feed":{"source":{"kind":"ip","url":"https://example.org/list"},"data":"192.0.2.1"}}`)); err != nil || q.Feed.Source.Kind != "ip" {
		t.Fatal(err)
	}
	if q, err := Decode([]byte(`{"op":"status"}`)); err != nil || q.Op != "status" {
		t.Fatal(err)
	}
}
