package web

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"firewall404/internal/policy"
	"firewall404/internal/transition"
)

// Backups and SQLite use 0/1. The form uses JSON booleans.
type flag bool

func (f *flag) UnmarshalJSON(b []byte) error {
	switch string(b) {
	case "1", "true":
		*f = true
	case "0", "false":
		*f = false
	default:
		return bad("Status rule tidak valid")
	}
	return nil
}

type row struct {
	policy.Rule
	Name        string `json:"name"`
	Group       string `json:"grp"`
	Note        string `json:"note"`
	Enabled     *flag  `json:"enabled"`
	SourceAlias string `json:"source_alias"`
	PortAlias   string `json:"port_alias"`
}
type alias struct {
	Name     string `json:"name"`
	Sources  string `json:"sources"`
	Sources6 string `json:"sources6"`
	Ports    string `json:"ports"`
}
type configuration struct {
	Zones   *policy.ZoneConfig `json:"zones,omitempty"`
	Rules   []row              `json:"rules"`
	Aliases []alias            `json:"aliases"`
	Backend string             `json:"backend"`
}
type proposal struct {
	Policy                       *accessPolicy
	Config                       configuration
	SID, Username, IP, Operation string
}

func loadConfig(tx *sql.Tx) (configuration, error) {
	var c configuration
	var zones string
	if err := tx.QueryRow("SELECT value FROM meta WHERE key='firewall404_zones'").Scan(&zones); err == nil {
		if err = json.Unmarshal([]byte(zones), &c.Zones); err != nil {
			return c, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return c, err
	}
	if err := tx.QueryRow("SELECT backend FROM settings WHERE id=1").Scan(&c.Backend); err != nil {
		return c, err
	}
	// The schema column names are the backup format. Do not expose other tables.
	for _, item := range []struct {
		q      string
		target any
	}{
		{"SELECT * FROM rules ORDER BY priority,grp,id", &c.Rules},
		{"SELECT name,sources,sources6,ports FROM aliases ORDER BY name", &c.Aliases},
	} {
		values, err := query(tx, item.q)
		if err != nil {
			return c, err
		}
		data, err := json.Marshal(values)
		if err != nil {
			return c, err
		}
		if err = json.Unmarshal(data, item.target); err != nil {
			return c, err
		}
	}
	return c, nil
}

func csv(s string) string {
	if s == "" {
		return ""
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.Join(parts, ",")
}
func (r *row) normalize() error {
	r.Sources = csv(r.Sources)
	r.Sources6 = csv(r.Sources6)
	r.DPort = csv(r.DPort)
	if strings.HasPrefix(r.Destination6, "[") {
		endpoint, e := netip.ParseAddrPort(r.Destination6)
		if e != nil || !endpoint.Addr().Is6() || endpoint.Port() == 0 {
			return bad("Tujuan IPv6 tidak valid")
		}
		_, port, _ := strings.Cut(r.Destination6, "]:")
		if r.DestPort != "" && r.DestPort != port {
			return bad("Port tujuan berbeda")
		}
		r.Destination6 = endpoint.Addr().String()
		r.DestPort = port
	}
	return nil
}

var aliasName = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,48}$")

func (c configuration) project(rev string) (policy.Snapshot, error) {
	snap := policy.Snapshot{Format: 1, Revision: rev, Backend: c.Backend, Rules: []policy.Rule{}, Zones: c.Zones}
	if c.Backend == "nftables" {
		snap.Backend = "nft"
	} else if c.Backend != "auto" && c.Backend != "iptables" {
		return snap, bad("Backend tidak valid")
	}
	if c.Rules == nil || c.Aliases == nil || len(c.Rules) > 500 || len(c.Aliases) > 500 {
		return snap, bad("Jumlah rule atau alias tidak valid")
	}
	names := map[string]alias{}
	for _, a := range c.Aliases {
		if !aliasName.MatchString(a.Name) || names[a.Name].Name != "" || a.Sources+a.Sources6+a.Ports == "" {
			return snap, bad("Alias tidak valid")
		}
		temp := policy.Rule{ID: 1, Type: "filter", Chain: "input", Action: "accept", Family: "both", Proto: "tcp", Sources: a.Sources, Sources6: a.Sources6, DPort: a.Ports}
		if err := temp.Validate(); err != nil {
			return snap, bad(err.Error())
		}
		names[a.Name] = a
	}
	slices.SortStableFunc(c.Rules, func(a, b row) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.Group, b.Group), cmp.Compare(a.ID, b.ID))
	})
	ids := map[int64]bool{}
	for _, v := range c.Rules {
		r := v.Rule
		if v.Enabled == nil {
			return snap, bad("Status aktif wajib diisi")
		}
		if ids[r.ID] || len(v.Name) > 4000 || len(v.Group) > 4000 || len(v.Note) > 4096 || strings.ContainsRune(v.Name+v.Group+v.Note, 0) {
			return snap, bad("ID atau label rule tidak valid")
		}
		ids[r.ID] = true
		if v.SourceAlias != "" {
			a := names[v.SourceAlias]
			if r.Sources+r.Sources6 != "" || r.HasFamily(false) && a.Sources == "" || r.HasFamily(true) && a.Sources6 == "" {
				return snap, bad("Alias sumber tidak cocok")
			}
			if r.HasFamily(false) {
				r.Sources = a.Sources
			}
			if r.HasFamily(true) {
				r.Sources6 = a.Sources6
			}
		}
		if v.PortAlias != "" {
			a := names[v.PortAlias]
			if r.DPort != "" || a.Ports == "" {
				return snap, bad("Alias port tidak cocok")
			}
			r.DPort = a.Ports
		}
		if err := r.Validate(); err != nil {
			return snap, bad(err.Error())
		}
		if *v.Enabled {
			snap.Rules = append(snap.Rules, r)
		}
	}
	if err := snap.Validate(); err != nil {
		return snap, bad(err.Error())
	}
	return snap, nil
}

// A preflight and recovery both use this path. Verify that metadata replays
// exactly the proposal already validated by the privileged side.
func persist(tx *sql.Tx, d transition.Draft) error {
	var p proposal
	if err := json.Unmarshal(d.Data, &p); err != nil {
		return err
	}
	c := p.Config
	snap, err := c.project(d.Config.Revision)
	if err != nil {
		return err
	}
	if snap.Backend != d.Config.Backend || !slices.Equal(snap.Rules, d.Config.Rules) || !snap.Zones.Equal(d.Config.Zones) {
		return errors.New("proyeksi SQLite berbeda dari transaksi")
	}
	if p.Policy != nil {
		if p.Operation != "restore" {
			return denied
		}
		if err = p.Policy.save(tx); err != nil {
			return err
		}
	}
	if p.Operation == "network/apply" || p.Operation == "live" || p.Operation == "ipforward" {
		// No managed rules changed. Preserve the previous managed undo snapshot.
		return (actor{Name: p.Username, IP: p.IP}).audit(tx, "confirm", p.Operation+" "+d.Config.Revision)
	}
	before, err := loadConfig(tx)
	if err != nil {
		return err
	}
	previous, err := json.Marshal(before)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO meta(key,value) VALUES('previous',?)", string(previous)); err != nil {
		return err
	}
	if !before.Zones.Equal(c.Zones) {
		raw, err := json.Marshal(c.Zones)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT OR REPLACE INTO meta(key,value) VALUES('firewall404_zones',?)", string(raw)); err != nil {
			return err
		}
	}
	if p.Operation == "zones/apply" {
		return (actor{Name: p.Username, IP: p.IP}).audit(tx, "confirm", p.Operation+" "+d.Config.Revision)
	}
	if _, err = tx.Exec("DELETE FROM rules; DELETE FROM aliases"); err != nil {
		return err
	}
	for _, a := range c.Aliases {
		if _, err = tx.Exec("INSERT INTO aliases(name,sources,sources6,ports) VALUES(?,?,?,?)", a.Name, a.Sources, a.Sources6, a.Ports); err != nil {
			return err
		}
	}
	for _, r := range c.Rules {
		_, err = tx.Exec(`INSERT INTO rules(id,type,proto,in_if,out_if,sources,dport,dest_ip,dest_port,to_source,name,grp,note,enabled,family,sources6,dest_ip6,to_source6,chain,action,source_alias,port_alias,priority,starts,expires,rate,connections,logging)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.ID, r.Type, r.Proto, r.In, r.Out, r.Sources, r.DPort, r.Destination, r.DestPort, r.ToSource, r.Name, r.Group, r.Note, bool(*r.Enabled), r.Family, r.Sources6, r.Destination6, r.ToSource6, r.Chain, r.Action, r.SourceAlias, r.PortAlias, r.Priority, r.Starts, r.Expires, r.Rate, r.Connections, r.Logging)
		if err != nil {
			return err
		}
	}
	if err = one(tx.Exec("UPDATE settings SET backend=? WHERE id=1", c.Backend)); err != nil {
		return err
	}
	return (actor{Name: p.Username, IP: p.IP}).audit(tx, "confirm", p.Operation+" "+d.Config.Revision)
}
