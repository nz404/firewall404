package firewall

import (
	"testing"

	"firewall404/internal/diagnostic"
	"firewall404/internal/policy"
)

func TestDiagnosticBoundary(t *testing.T) {
	e := new(Engine)
	for _, q := range []Request{
		{Op: "diagnostic"},
		{Op: "status", Diagnostic: &diagnostic.Query{Tool: "rules"}},
		{Op: "diagnostic", Base: "other", Diagnostic: &diagnostic.Query{Tool: "rules"}},
		{Op: "diagnostic", Diagnostic: &diagnostic.Query{Tool: "restart", Unit: "sshd"}},
		{Op: "diagnostic", Diagnostic: &diagnostic.Query{Tool: "trace", Host: "-n", Family: "4"}},
		{Op: "diagnostic", Diagnostic: &diagnostic.Query{Tool: "tcp", Host: "example.org", Port: "80", Family: "4"}},
	} {
		if _, err := e.Handle(q); err == nil {
			t.Fatal("accepted", q)
		}
	}
	e.current.Pending = &policy.Snapshot{}
	r, err := e.Handle(Request{Op: "diagnostic", Diagnostic: &diagnostic.Query{Tool: "restart", Unit: "web"}})
	if err != nil || r.Diagnostic.Status != "blocked" {
		t.Fatal(r, err)
	}
}
