package web

import (
	"testing"

	"firewall404/internal/diagnostic"
	"firewall404/internal/firewall"
)

type diagFake struct {
	*fake
	called int
}

func (f *diagFake) Call(q firewall.Request) (firewall.Reply, error) {
	if q.Op == "diagnostic" {
		f.called++
		return firewall.Reply{Diagnostic: &diagnostic.Result{Status: "ok"}}, nil
	}
	return f.fake.Call(q)
}

func TestDiagnosticAccess(t *testing.T) {
	for _, raw := range []string{`{"tool":"ping","host":"-f","host":"example.org"}`, `{"tool":"log","Unit":"web"}`, `{"tool":"rules","unit":null}`} {
		if diagnosticFields([]byte(raw)) {
			t.Fatal("ambiguous input accepted", raw)
		}
	}
	admin := fixture(t)
	f := &diagFake{fake: admin.s.fw.(*fake)}
	admin.s.fw = f
	admin.login("admin", "", 200)
	admin.call("users/create", object{"username": "reader", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	viewer := browser{T: t, s: admin.s}
	viewer.login("reader", "", 200)
	for _, op := range []string{"ping", "trace", "dns", "tcp", "log", "restart", "report", "rules", "why", "services", "health", "listen", "connections", "routes", "neighbors"} {
		viewer.call("diagnostic", object{"tool": op}, 403)
	}
	admin.call("diagnostic", object{"tool": "ping", "family": "4", "host": "--help"}, 400)
	admin.call("diagnostic", object{"tool": "rules", "command": "something"}, 400)
	admin.call("diagnostic", object{"tool": "restart", "unit": "sshd", "password": pass}, 400)
	admin.call("diagnostic", object{"tool": "restart", "unit": "web"}, 403)
	admin.call("diagnostic", object{"tool": "restart", "unit": "web", "password": "invalid"}, 403)
	if f.called != 0 {
		t.Fatal("unauthorized action")
	}
	admin.call("diagnostic", object{"tool": "restart", "unit": "web", "password": pass}, 200)
	admin.call("diagnostic", object{"tool": "restart", "unit": "web", "password": pass}, 429)
	admin.call("diagnostic", object{"tool": "rules"}, 429)
	var n int
	err := admin.s.db.QueryRow("SELECT count(*) FROM audit_logs WHERE action='diagnostic/restart' AND detail='web'").Scan(&n)
	if err != nil || n != 1 || f.called != 1 {
		t.Fatal(n, f.called, err)
	}
}
