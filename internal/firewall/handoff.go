package firewall

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"firewall404/internal/identity"
	"firewall404/internal/migration/legacy"
)

// During a cutover, put a single temporary return before each verified legacy
// chain. Keep its rules intact until a human confirms from the root console.
const gate = "firewall404-handoff-v1"

func legacyChains(family string) map[string]map[string]bool {
	out := map[string]map[string]bool{family + " " + legacy.Table: {}, family + " filter": {}, family + " nat": {}}
	for i, h := range hooks {
		out[family+" "+legacy.Table][strings.ToLower(h.parent)] = true
		for _, suffix := range []string{"", "_A", "_B"} {
			out[family+" "+h.table][legacy.Chains[i]+suffix] = true
		}
	}
	return out
}

// Only constant identifiers from the allow-list below may enter a batch.
func (inv inventory) handoff(mode string) (string, error) {
	var script strings.Builder
	count, gated := 0, 0
	haveNew := false
	for _, f := range []string{"ip", "ip6"} {
		known := legacyChains(f)
		cleaned := inventory{}
		for _, key := range []string{f + " " + legacy.Table, f + " filter", f + " nat"} {
			for _, e := range inv[key] {
				if e.kind == "chain" && known[key][e.Name] {
					count++
					if mode == "begin" {
						fmt.Fprintf(&script, "insert rule %s %s return comment %q\n", key, e.Name, gate)
					}
				}
				if e.kind == "rule" && known[key][e.Chain] && e.Comment == gate {
					if e.Handle == 0 || len(e.Expr) != 1 || len(e.Expr[0]) != 1 || string(e.Expr[0]["return"]) != "null" {
						return "", foreign(key)
					}
					gated++
					fmt.Fprintf(&script, "delete rule %s %s handle %d\n", key, e.Chain, e.Handle)
					continue
				}
				cleaned[key] = append(cleaned[key], e)
			}
		}
		old, err := cleaned.remove(f, true)
		if err != nil {
			return "", err
		}
		current, err := inv.remove(f, false)
		if err != nil {
			return "", err
		}
		if current != "" {
			haveNew = true
		}
		switch mode {
		case "begin":
			if current != "" {
				return "", errors.New("objek baru sudah ada")
			}
		case "confirm":
			script.WriteString(old)
		case "undo":
			script.WriteString(current)
		default:
			return "", errors.New("fase tidak valid")
		}
	}
	if mode == "confirm" && !haveNew {
		return "", errors.New("rule baru tidak ditemukan")
	}
	if mode == "begin" {
		if count == 0 || gated != 0 {
			return "", errors.New("tidak ada objek lama stabil untuk dialihkan")
		}
	} else if gated == 0 && mode == "undo" {
		return "", nil
	} else if count == 0 || count != gated {
		return "", errors.New("penanda peralihan tidak lengkap")
	}
	return script.String(), nil
}

func (k *Kernel) handoffBatch(mode string, r record, now int64) (string, error) {
	inv, err := k.read()
	if err != nil {
		return "", err
	}
	b, err := inv.handoff(mode)
	if err != nil || mode != "begin" {
		return b, err
	}
	// The old chains are retained. Compile the new rules separately. Refuse
	// any use of dynamic names supplied by rules or the control socket.
	clean := inventory{}
	for key, rows := range inv {
		fields := strings.Fields(key)
		if len(fields) != 2 || fields[1] == legacy.Table {
			continue
		}
		clean[key] = rows
	}
	for _, f := range []string{"ip", "ip6"} {
		for _, table := range []string{"filter", "nat"} {
			key := f + " " + table
			if rows := clean[key]; len(rows) > 0 {
				var parents []entry
				for _, e := range rows {
					if e.kind == "table" || e.kind == "chain" && e.Hook != "" {
						parents = append(parents, e)
					}
				}
				clean[key] = parents
			}
		}
	}
	script, err := k.logging().build(clean, r.Snapshot, k.Ports, now, k.Panel)
	if err != nil {
		return "", err
	}
	if !strings.Contains(script, identity.Marker) {
		return "", errors.New("snapshot migrasi tidak memiliki rule aktif")
	}
	return b + script, nil
}

func (k *Kernel) handoffStep(mode string, r record) error {
	now := time.Now().UnixMilli()
	b, err := k.handoffBatch(mode, r, now)
	if err != nil || b == "" {
		return err
	}
	if _, err = k.Run(b, "-c", "-f", "-"); err != nil {
		return err
	}
	again, err := k.handoffBatch(mode, r, now)
	if err != nil {
		return err
	}
	if again != b {
		return errors.New("objek berubah saat peralihan")
	}
	_, err = k.Run(b, "-f", "-")
	return err
}

// RecoverHandoff is also called on daemon startup after an interrupted cutover.
func (k *Kernel) RecoverHandoff() error { return k.handoffStep("undo", record{}) }

func (k *Kernel) Cutover(path string, confirm func(time.Time) bool) error {
	r, err := disk(path).Load()
	if err != nil {
		return err
	}
	if err = r.Snapshot.Validate(); err != nil {
		return err
	}
	if r.Pending != nil || r.Deadline != 0 {
		return errors.New("jurnal belum stabil")
	}
	if err = k.handoffStep("begin", r); err != nil {
		return errors.Join(err, k.RecoverHandoff())
	}
	until := time.Now().Add(Timeout)
	if confirm(until) && time.Now().Before(until) {
		if err = k.handoffStep("confirm", r); err == nil {
			return nil
		}
	} else {
		err = errors.New("peralihan tidak dikonfirmasi")
	}
	return errors.Join(err, k.RecoverHandoff())
}
