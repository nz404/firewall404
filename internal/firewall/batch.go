package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"firewall404/internal/identity"
	"firewall404/internal/migration/legacy"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

type Counter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}
type object struct {
	Family  string
	Table   string
	Chain   string
	Name    string
	Handle  uint64
	Comment string
	Expr    []map[string]json.RawMessage
	Type    string
	Hook    string
	Prio    *int
	Policy  string
}
type inventory map[string][]entry
type entry struct {
	kind string
	object
}

func inspect(raw []byte) (inventory, error) {
	var data struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &data); err != nil || data.NFTables == nil {
		return nil, errors.New("inventaris nft tidak valid")
	}
	inv := inventory{}
	for _, item := range data.NFTables {
		if len(item) != 1 {
			return nil, errors.New("objek nft ambigu")
		}
		for kind, b := range item {
			if kind == "metainfo" {
				continue
			}
			var o object
			// Sets and maps in unrelated tables may have compound data types.
			// Only decode expressions on actual rules, never borrow them as input.
			if kind == "chain" || kind == "rule" || kind == "table" {
				if err := json.Unmarshal(b, &o); err != nil {
					return nil, err
				}
			} else {
				var id struct{ Family, Table, Name string }
				if err := json.Unmarshal(b, &id); err != nil {
					return nil, err
				}
				o.Family, o.Table, o.Name = id.Family, id.Table, id.Name
			}
			if !slices.Contains([]string{"ip", "ip6", "inet", "bridge", "arp", "netdev"}, o.Family) {
				continue
			}
			if kind == "table" {
				o.Table = o.Name
			}
			if o.Table == "" {
				return nil, errors.New("objek nft tanpa tabel")
			}
			key := o.Family + " " + o.Table
			inv[key] = append(inv[key], entry{kind, o})
		}
	}
	return inv, nil
}

func owned(comment, mark string) bool {
	if comment == mark {
		return true
	}
	tail, ok := strings.CutPrefix(comment, mark+"-")
	n, err := strconv.ParseInt(tail, 10, 64)
	return ok && err == nil && n > 0 && strconv.FormatInt(n, 10) == tail
}
func counter(o object) (Counter, bool) {
	for _, expr := range o.Expr {
		if b, ok := expr["counter"]; ok {
			var c Counter
			if json.Unmarshal(b, &c) == nil {
				return c, true
			}
		}
	}
	return Counter{}, false
}

func foreign(key string) error {
	return fmt.Errorf("objek atau referensi asing di %s, perubahan ditolak", key)
}
func isJump(o object, name string) bool {
	if len(o.Expr) != 2 || len(o.Expr[0]) != 1 || len(o.Expr[1]) != 1 {
		return false
	}
	if _, ok := o.Expr[0]["counter"]; !ok {
		return false
	}
	var j struct{ Target string }
	return json.Unmarshal(o.Expr[1]["jump"], &j) == nil && j.Target == name
}
func targets(o object, name string) bool {
	for _, expr := range o.Expr {
		for _, key := range []string{"jump", "goto"} {
			var ref struct{ Target string }
			if json.Unmarshal(expr[key], &ref) == nil && ref.Target == name {
				return true
			}
		}
	}
	return false
}

// Owned objects are verified on every transaction. Unknown chains, sets,
// comments and external jumps make a table ineligible for replacement.
func (inv inventory) native(family, table, mark string) (string, error) {
	key := family + " " + table
	objects := inv[key]
	if len(objects) == 0 {
		return "", nil
	}
	found := map[string]bool{}
	marker := map[string]bool{}
	var handle uint64
	for _, e := range objects {
		switch e.kind {
		case "table":
			if handle != 0 || e.Comment != "" {
				return "", foreign(key)
			}
			handle = e.Handle
		case "chain":
			known := table == identity.Table && overChain(e.Name) && e.Hook == "" && e.Comment == ""
			for _, h := range hooks {
				if e.Name == strings.ToLower(h.parent) && e.Type == h.table && e.Hook == e.Name && e.Policy == "accept" && e.Comment == "" {
					known = true
				}
			}
			if table == zoneTable && (e.Name != "input" && e.Name != "forward" || e.Prio == nil || *e.Prio != -5) {
				return "", foreign(key)
			}
			if !known || found[e.Name] {
				return "", foreign(key)
			}
			found[e.Name] = true
		case "rule":
			if !owned(e.Comment, mark) || !found[e.Chain] {
				return "", foreign(key)
			}
			if e.Comment == mark && len(e.Expr) == 1 {
				if _, ok := counter(e.object); ok {
					marker[e.Chain] = true
				}
			}
		default:
			return "", foreign(key)
		}
	}
	if handle == 0 || !found["forward"] || (table == zoneTable && !found["input"]) ||
		(table != zoneTable && (!found["prerouting"] || !found["postrouting"])) {
		return "", foreign(key)
	}
	for name := range found {
		if !marker[name] {
			return "", foreign(key + " " + name)
		}
	}
	return fmt.Sprintf("delete table %s handle %d\n", family, handle), nil
}

func (inv inventory) detach(family string, h hook, name, mark string, allowDetached bool) (string, error) {
	key := family + " " + h.table
	exists, marked := false, false
	var jump uint64
	var lines strings.Builder
	for _, e := range inv[key] {
		if e.kind == "chain" && e.Name == name {
			if e.Hook != "" || e.Comment != "" || exists {
				return "", foreign(key + " " + name)
			}
			exists = true
		}
		if e.kind != "rule" {
			continue
		}
		if e.Chain == name {
			if !owned(e.Comment, mark) || e.Handle == 0 {
				return "", foreign(key + " " + name)
			}
			marked = true
			fmt.Fprintf(&lines, "delete rule %s %s handle %d\n", key, name, e.Handle)
		}
		if targets(e.object, name) {
			if e.Chain != h.parent || e.Comment != mark || jump != 0 || e.Handle == 0 || !isJump(e.object, name) {
				return "", foreign(key + " " + name)
			}
			jump = e.Handle
		}
	}
	if !exists && !marked && jump == 0 {
		return "", nil
	}
	if !exists || !marked || (!allowDetached && jump == 0) {
		return "", foreign(key + " " + name)
	}
	if jump != 0 {
		fmt.Fprintf(&lines, "delete rule %s %s handle %d\n", key, h.parent, jump)
	}
	fmt.Fprintf(&lines, "delete chain %s %s\n", key, name)
	return lines.String(), nil
}

func (inv inventory) markedZones(family string) bool {
	return slices.ContainsFunc(inv[family+" "+zoneTable], func(e entry) bool {
		return e.kind == "rule" && e.Comment == identity.Marker
	})
}

func (inv inventory) remove(family string, old bool) (string, error) {
	table, mark := identity.Table, identity.Marker
	if old {
		table, mark = legacy.Table, legacy.Marker
	}
	native, err := inv.native(family, table, mark)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(native)
	if !old && inv.markedZones(family) {
		zones, err := inv.native(family, zoneTable, mark)
		if err != nil {
			return "", err
		}
		b.WriteString(zones)
	}
	for i, h := range hooks {
		names := []string{h.name}
		if old {
			base := legacy.Chains[i]
			names = []string{base, base + "_A", base + "_B"}
		}
		for _, name := range names {
			s, err := inv.detach(family, h, name, mark, old)
			if err != nil {
				return "", err
			}
			b.WriteString(s)
		}
	}
	if !old {
		helpers, err := inv.removeLimitChains(family)
		if err != nil {
			return "", err
		}
		b.WriteString(helpers)
	}
	return b.String(), nil
}

func render(b *strings.Builder, key, chain string, rows []line) {
	for _, r := range rows {
		tag := identity.Marker
		if r.id != 0 {
			tag += "-" + strconv.FormatInt(r.id, 10)
		}
		fmt.Fprintf(b, "add rule %s %s %s comment %q\n", key, chain, r.match, tag)
	}
}
func (inv inventory) parent(b *strings.Builder, f string, h hook, added map[string]bool) error {
	key := f + " " + h.table
	if len(inv[key]) == 0 && !added[key] {
		fmt.Fprintf(b, "create table %s\n", key)
		added[key] = true
	}
	hookName := strings.ToLower(h.parent)
	for _, e := range inv[key] {
		if e.kind == "chain" && e.Name == h.parent {
			if e.Type != h.table || e.Hook != hookName {
				return foreign(key + " " + h.parent)
			}
			return nil
		}
	}
	fmt.Fprintf(b, "create chain %s %s { type %s hook %s priority %s; policy accept; }\n", key, h.parent, h.table, hookName, h.priority)
	return nil
}

func (inv inventory) resolve(mode string) string {
	if mode != "auto" {
		return mode
	}
	for _, key := range []string{"ip filter", "ip6 filter"} {
		for _, e := range inv[key] {
			if e.kind == "chain" && e.Name == "FORWARD" && e.Policy == "drop" {
				return "iptables"
			}
		}
	}
	return "nft"
}

func (mode logMode) build(inv inventory, s policy.Snapshot, ports []int, now int64, access ...panel.Config) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	if !slices.Contains(ports, 22) || len(ports) > 128 {
		return "", errors.New("port manajemen tidak lengkap")
	}
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			return "", errors.New("port manajemen tidak valid")
		}
	}
	var cfg panel.Config
	if len(access) > 0 {
		cfg = access[0]
	}
	if cfg.Port != 0 {
		if !slices.Contains(ports, cfg.Port) || cfg.Port == 22 {
			return "", errors.New("panel port is not protected")
		}
		if _, err := panel.Parse(cfg.Allow); err != nil {
			return "", err
		}
	}
	var b strings.Builder
	added := map[string]bool{}
	for _, f := range []string{"ip", "ip6"} {
		prior, err := inv.remove(f, true)
		if err != nil {
			return "", err
		}
		if prior != "" {
			return "", errors.New("objek versi lama masih aktif, perlu peralihan eksplisit")
		}
		drop, err := inv.remove(f, false)
		if err != nil {
			return "", err
		}
		b.WriteString(drop)
		c := mode.compile(s, f, ports, now, cfg)
		if s.Zones != nil && s.Zones.Enabled {
			if key := f + " " + zoneTable; len(inv[key]) != 0 && !inv.markedZones(f) {
				return "", foreign(key)
			}
			mode.renderZones(&b, f, s.Zones, ports, cfg, inv.resolve(s.Backend) == "iptables", &c)
		}
		if c.empty() {
			continue
		}
		if inv.resolve(s.Backend) == "nft" {
			key := f + " " + identity.Table
			fmt.Fprintf(&b, "create table %s\n", key)
			mode.limitChains(&b, key, f, s, now)
			for i, h := range hooks {
				name := strings.ToLower(h.parent)
				fmt.Fprintf(&b, "create chain %s %s { type %s hook %s priority %s; policy accept; }\n", key, name, h.table, name, h.priority)
				fmt.Fprintf(&b, "add rule %s %s counter comment %q\n", key, name, identity.Marker)
				render(&b, key, name, c[i])
			}
		} else {
			helpersCreated := false
			for i, h := range hooks {
				if len(c[i]) == 0 {
					continue
				}
				if err := inv.parent(&b, f, h, added); err != nil {
					return "", err
				}
				key := f + " " + h.table
				if h.table == "filter" && !helpersCreated {
					mode.limitChains(&b, key, f, s, now)
					helpersCreated = true
				}
				fmt.Fprintf(&b, "create chain %s %s\n", key, h.name)
				render(&b, key, h.name, c[i])
				fmt.Fprintf(&b, "add rule %s %s counter jump %s comment %q\n", key, h.parent, h.name, identity.Marker)
			}
		}
	}
	if b.Len() > 16<<20 {
		return "", errors.New("batch terlalu besar")
	}
	return b.String(), nil
}
