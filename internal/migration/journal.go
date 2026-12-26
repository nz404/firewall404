package migration

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"firewall404/internal/policy"
)

type snapshot = policy.Snapshot

var revisionPattern = regexp.MustCompile("^[0-9a-f]{32}$")

func uniqueCSV(s string) string {
	var out []string
	seen := make(map[string]bool)
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item != "" && !seen[item] {
			out = append(out, item)
			seen[item] = true
		}
	}
	return strings.Join(out, ",")
}

// Mirror the old helper's projection. Keep the original rule and alias references
// in the database, including disabled rows and their editable fields.
func canonical(r *policy.Rule) {
	r.Sources = uniqueCSV(r.Sources)
	r.Sources6 = uniqueCSV(r.Sources6)
	if r.Type == "dnat" && r.Family == "ipv4" && r.Destination == "" && r.DestPort != "" {
		r.Type = "redirect"
	}
	if r.Type != "dnat" {
		r.Destination = ""
		r.Destination6 = ""
	}
	if r.Type != "snat" {
		r.ToSource = ""
		r.ToSource6 = ""
	}
	switch r.Type {
	case "dnat", "redirect":
		r.Out = ""
	case "filter":
		r.DestPort = ""
	case "snat", "masquerade":
		r.In = ""
		r.DPort = ""
		r.DestPort = ""
	}
}

func fromDB(tx *sql.Tx) ([]policy.Rule, error) {
	rows, err := tx.Query(`SELECT r.id,r.family,r.type,r.proto,coalesce(r.in_if,''),coalesce(r.out_if,''),
 coalesce(r.sources,''),r.sources6,coalesce(r.dport,''),coalesce(r.dest_ip,''),r.dest_ip6,
 coalesce(r.dest_port,''),coalesce(r.to_source,''),r.to_source6,r.chain,r.action,r.priority,
 r.starts,r.expires,r.rate,r.connections,r.logging,r.source_alias,r.port_alias,
 coalesce(s.sources,''),coalesce(s.sources6,''),coalesce(p.ports,'')
 FROM rules r LEFT JOIN aliases s ON s.name=r.source_alias LEFT JOIN aliases p ON p.name=r.port_alias
 WHERE r.enabled=1 ORDER BY r.priority,r.grp,r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.Rule{}
	for rows.Next() {
		var r policy.Rule
		var src, ports, ipv4, ipv6, dports string
		if err := rows.Scan(&r.ID, &r.Family, &r.Type, &r.Proto, &r.In, &r.Out, &r.Sources, &r.Sources6, &r.DPort,
			&r.Destination, &r.Destination6, &r.DestPort, &r.ToSource, &r.ToSource6, &r.Chain, &r.Action,
			&r.Priority, &r.Starts, &r.Expires, &r.Rate, &r.Connections, &r.Logging, &src, &ports, &ipv4, &ipv6, &dports); err != nil {
			return nil, err
		}
		if src != "" {
			if r.Sources != "" || r.Sources6 != "" || (r.Family != "ipv6" && ipv4 == "") || (r.Family != "ipv4" && ipv6 == "") {
				return nil, fmt.Errorf("alias sumber rule %d tidak cocok", r.ID)
			}
			if r.Family != "ipv6" {
				r.Sources = ipv4
			}
			if r.Family != "ipv4" {
				r.Sources6 = ipv6
			}
		}
		if ports != "" {
			if r.DPort != "" || dports == "" {
				return nil, fmt.Errorf("alias port rule %d tidak cocok", r.ID)
			}
			r.DPort = dports
		}
		canonical(&r)
		out = append(out, r)
	}
	return out, rows.Err()
}

type journal struct {
	Revision  string            `json:"revision"`
	Backend   string            `json:"backend"`
	Rules     []json.RawMessage `json:"rules"`
	NextEvent int64             `json:"nextEvent"`
	Previous  json.RawMessage   `json:"previous"`
	Deadline  int64             `json:"deadline"`
}

func parseJournal(raw []byte) (journal, error) {
	j := journal{Revision: "legacy", Backend: "auto", Rules: []json.RawMessage{}}
	if raw == nil {
		return j, nil
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return j, errors.New("jurnal kosong")
	}
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &j.Rules); err != nil {
			return j, errors.New("array jurnal rusak")
		}
	} else {
		j = journal{}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if !json.Valid(raw) || dec.Decode(&j) != nil || j.Rules == nil {
			return j, errors.New("jurnal tidak dikenal atau transaksi tertunda")
		}
		if len(j.Previous) != 0 || j.Deadline != 0 {
			return j, errors.New("selesaikan transaksi firewall tertunda")
		}
		if j.Backend != "nft" && j.Backend != "iptables" {
			return j, errors.New("backend jurnal tidak valid")
		}
	}
	return j, nil
}

func matchRule(raw []byte, want policy.Rule) bool {
	// Initial IPv4 installations wrote a list of sources, with no IDs or family.
	var row struct {
		policy.Rule
		Sources json.RawMessage `json:"sources"`
		Enabled *int            `json:"enabled"`
	}
	row.Family = "ipv4"
	row.Priority = 1000
	row.ID = want.ID
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&row) != nil || (row.Enabled != nil && *row.Enabled != 1) {
		return false
	}
	if len(row.Sources) > 0 {
		if row.Sources[0] == '[' {
			var src []string
			if json.Unmarshal(row.Sources, &src) != nil {
				return false
			}
			row.Rule.Sources = strings.Join(src, ",")
		} else if json.Unmarshal(row.Sources, &row.Rule.Sources) != nil {
			return false
		}
	}
	canonical(&row.Rule)
	return row.Rule == want
}

func reconcile(tx *sql.Tx, raw []byte) (snapshot, error) {
	var state snapshot
	rules, err := fromDB(tx)
	if err != nil {
		return state, err
	}
	rev, err := scalar[string](tx, "SELECT coalesce((SELECT value FROM meta WHERE key='fw_revision'),'legacy')")
	if err != nil {
		return state, err
	}
	if rev != "legacy" && !revisionPattern.MatchString(rev) {
		return state, errors.New("revisi SQLite tidak valid")
	}
	j, err := parseJournal(raw)
	if err != nil {
		return state, err
	}
	if j.Revision != rev || len(j.Rules) != len(rules) {
		return state, errors.New("revisi atau jumlah rule SQLite dan jurnal tidak cocok")
	}
	for i, r := range rules {
		if r.ID <= 0 || !slices.Contains([]string{"filter", "dnat", "redirect", "masquerade", "snat"}, r.Type) ||
			!matchRule(j.Rules[i], r) {
			return state, fmt.Errorf("rule %d tidak sesuai dengan jurnal", r.ID)
		}
	}
	if rev == "legacy" {
		encoded, err := json.Marshal(rules)
		if err != nil {
			return state, err
		}
		sum := sha256.Sum256(encoded)
		rev = fmt.Sprintf("%x", sum[:16])
	}
	return snapshot{Format: 1, Revision: rev, Backend: j.Backend, Rules: rules}, nil
}
