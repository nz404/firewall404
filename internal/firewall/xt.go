package firewall

import (
	"encoding/json"
	"strings"

	"firewall404/internal/migration/legacy"
)

// Some iptables-nft versions encode -m comment as an opaque xt match.
// Use the read-only nft variant of xtables-save only for these legacy rules.
// No token from its output is ever executed or interpolated in an nft batch.
func (inv inventory) resolveLegacyComments(read func(string, string) ([]byte, error)) error {
	for _, f := range []string{"ip", "ip6"} {
		known := legacyChains(f)
		for _, table := range []string{"filter", "nat"} {
			key := f + " " + table
			indexes := map[string][]int{}
			wanted := map[int]int{}
			for i, e := range inv[key] {
				if e.kind != "rule" {
					continue
				}
				indexes[e.Chain] = append(indexes[e.Chain], i)
				if e.Comment != "" {
					continue
				}
				relevant := known[key][e.Chain]
				if !relevant {
					for target := range known[key] {
						if targets(e.object, target) {
							relevant = true
							break
						}
					}
				}
				if !relevant {
					continue
				}
				for n, expr := range e.Expr {
					var xt struct{ Type, Name string }
					if json.Unmarshal(expr["xt"], &xt) == nil && xt.Type == "match" && xt.Name == "comment" {
						if _, exists := wanted[i]; exists || len(expr) != 1 {
							return foreign(key)
						}
						wanted[i] = n
					}
				}
			}
			if len(wanted) == 0 {
				continue
			}
			dump, err := read(f, table)
			if err != nil {
				return err
			}
			rows := map[string][]string{}
			for _, line := range strings.Split(string(dump), "\n") {
				if chain, body, ok := strings.Cut(strings.TrimPrefix(line, "-A "), " "); ok && strings.HasPrefix(line, "-A ") {
					rows[chain] = append(rows[chain], body)
				}
			}
			for chain, ids := range indexes {
				for ordinal, i := range ids {
					n, ok := wanted[i]
					if !ok {
						continue
					}
					if len(rows[chain]) != len(ids) {
						return foreign(key + " " + chain)
					}
					body := " " + rows[chain][ordinal] + " "
					pre, rest, ok := strings.Cut(body, " -m comment --comment ")
					if !ok || strings.ContainsAny(pre, "\"'\\") || strings.Contains(rest, " --comment ") {
						return foreign(key + " " + chain)
					}
					tag, _, ok := strings.Cut(rest, " ")
					if len(tag) > 1 && tag[0] == '"' && tag[len(tag)-1] == '"' {
						tag = tag[1 : len(tag)-1]
					}
					if !ok || !owned(tag, legacy.Marker) {
						return foreign(key + " " + chain)
					}
					e := &inv[key][i]
					e.Comment = tag
					e.Expr = append(e.Expr[:n], e.Expr[n+1:]...)
				}
			}
		}
	}
	return nil
}
