package firewall

import (
	"context"
	"fmt"
	"strings"
	"time"

	"firewall404/internal/diagnostic"
)

// Probes and read-only subprocesses must never hold the transaction lock.
func (e *Engine) diagnose(req Request) (Reply, error) {
	if req.Diagnostic == nil || req != (Request{Op: "diagnostic", Diagnostic: req.Diagnostic}) || !req.Diagnostic.Valid() {
		return Reply{}, stale
	}
	q := *req.Diagnostic
	if q.Tool == "dns" || q.Tool == "tcp" {
		return Reply{}, stale
	}
	if !e.diagnostics.Begin(time.Now(), q.Tool == "restart") {
		return diagReply("busy"), nil
	}
	defer e.diagnostics.Done()
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()
	var r diagnostic.Result
	switch q.Tool {
	case "services", "health", "report", "why", "restart":
		if !e.mu.TryLock() {
			return diagReply("busy"), nil
		}
		r = e.diagnosticState(ctx, q)
		e.mu.Unlock()
		if r.Checks != nil {
			r = diagnostic.Services(ctx, q, r.Checks)
		}
	case "connections":
		t := e.tracker.Read()
		if !t.Available {
			return diagReply("unsupported"), nil
		}
		var b strings.Builder
		for _, f := range t.Rows {
			fmt.Fprintf(&b, "%s  %s → %s  %s\n", f.Proto, f.Source, f.Destination, f.State)
		}
		r = diagnostic.Result{Status: "ok", Text: b.String()}
		if t.Limited {
			r.Status = "limited"
		}
	default:
		r = diagnostic.Read(ctx, q)
	}
	return Reply{Diagnostic: &r}, nil
}
func diagReply(status string) Reply { return Reply{Diagnostic: &diagnostic.Result{Status: status}} }

func (e *Engine) diagnosticState(ctx context.Context, q diagnostic.Query) diagnostic.Result {
	snapshot := e.current.Snapshot
	if e.current.Pending != nil {
		snapshot = *e.current.Pending
	}
	z := snapshot.Zones
	if q.Tool == "why" {
		if e.pauseID != "" || e.recovering {
			return diagnostic.Result{Status: "blocked"}
		}
		return diagnostic.Explain(q, snapshot, e.now())
	}
	if q.Tool != "restart" {
		state := func(enabled, alive bool) string {
			if !enabled {
				return "off"
			}
			if !alive {
				return "failed"
			}
			return "ok"
		}
		ready, _ := e.ids.health()
		return diagnostic.Result{Checks: map[string]string{
			"dns":        state(z.ServiceConfig() != nil, e.services.alive()),
			"routing":    state(z.FRR() != nil, e.routing.health() == nil),
			"inspection": state(z.IDS() != nil, ready),
			"ha":         state(z.Cluster() != nil, e.pair.status().Running),
		}}
	}
	if e.current.Pending != nil || e.current.Trial != nil || e.recovering || e.pauseID != "" || e.ids.switching || e.ids.pending != nil {
		return diagnostic.Result{Status: "blocked"}
	}
	var err error
	switch q.Unit {
	case "web", "daemon":
		return diagnostic.Restart(ctx, q.Unit)
	case "dns":
		if z.ServiceConfig() == nil {
			return diagnostic.Result{Status: "off"}
		}
		if err = e.services.stop(); err == nil {
			err = e.services.start(z.ServiceConfig())
		}
	case "routing":
		if z.FRR() == nil {
			return diagnostic.Result{Status: "off"}
		}
		err = e.routing.set(z.FRR())
	case "inspection":
		if z.IDS() == nil {
			return diagnostic.Result{Status: "off"}
		}
		err = e.setInspection(z.IDS())
	case "ha":
		if z.Cluster() == nil {
			return diagnostic.Result{Status: "off"}
		}
		err = e.pair.set(snapshot)
	default:
		return diagnostic.Result{Status: "invalid"}
	}
	if err != nil {
		return diagnostic.Result{Status: "failed"}
	}
	return diagnostic.Result{Status: "ok"}
}
