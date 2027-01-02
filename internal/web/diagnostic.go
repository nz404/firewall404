package web

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"firewall404/internal/diagnostic"
	"firewall404/internal/firewall"
)

// The diagnostic request is flat. Reject ambiguous keys and nulls instead of
// letting encoding/json silently replace an earlier value with a later one.
func diagnosticFields(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if v, err := d.Token(); err != nil || v != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		name, ok := k.(string)
		if err != nil || !ok || name != strings.ToLower(name) || seen[name] {
			return false
		}
		seen[name] = true
		v, err := d.Token()
		if err != nil || v == nil {
			return false
		}
		if _, nested := v.(json.Delim); nested {
			return false
		}
	}
	return true
}

func (s *Server) diagnose(ctx context.Context, tx *sql.Tx, a actor, raw []byte, now time.Time) (any, error) {
	var input struct {
		diagnostic.Query
		Password string `json:"password"`
	}
	if !diagnosticFields(raw) {
		return nil, bad("Parameter diagnostik tidak valid")
	}
	if err := decode(raw, &input); err != nil {
		return nil, err
	}
	q := input.Query
	restart := q.Tool == "restart"
	if !q.Valid() || !restart && input.Password != "" {
		return nil, bad("Parameter diagnostik tidak valid")
	}
	if restart {
		if input.Password == "" {
			return nil, fault{403, "Password required"}
		}
		if err := checkPassword(tx, a, input.Password, now); err != nil {
			return nil, err
		}
		var recent bool
		// Survive restarts of the two services that own the in-memory rate limits.
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit_logs WHERE at >= datetime('now','-60 seconds') AND action='diagnostic/restart')").Scan(&recent); err != nil {
			return nil, err
		}
		if recent {
			return nil, fault{429, "Tunggu satu menit sebelum restart berikutnya"}
		}
	}
	if !s.diagnostics.Begin(time.Now(), restart) {
		return nil, fault{429, "Diagnostik sibuk. Tunggu sebentar."}
	}
	defer s.diagnostics.Done()
	// Audit the request before a possible self-restart. Never store probe output,
	// credentials, free-form log filters or target hostnames in audit records.
	if err := a.audit(tx, "diagnostic/"+q.Tool, q.Unit); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	// Probes should not serialize unrelated logins or delay rollback confirmation.
	s.mu.Unlock()
	defer s.mu.Lock()
	switch q.Tool {
	case "dns", "tcp", "ping", "trace":
		lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		resolved, result := diagnostic.Resolve(lookup, q)
		if result.Status != "" {
			return result, nil
		}
		q = resolved
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	res, err := s.fw.Call(firewall.Request{Op: "diagnostic", Diagnostic: &q})
	if err != nil || res.Diagnostic == nil {
		return nil, fault{503, "Diagnostik tidak tersedia"}
	}
	return res.Diagnostic, nil
}
