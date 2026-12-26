package web

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"

	"firewall404/internal/firewall"
	"firewall404/internal/network"
	"firewall404/internal/panel"
	"firewall404/internal/transition"
)

type change struct {
	Network *network.Change
	Edit    *firewall.Edit `json:"edit,omitempty"`
	row
	Revision, PreviewRevision, Password, Operation, Direction, Backend, Ports string
	Version                                                                   int
	Rules                                                                     []row
	Aliases                                                                   []alias
}

func (s *Server) current() (firewall.Reply, proposal, error) {
	st, err := s.coord.Sync()
	if err != nil {
		return st, proposal{}, unavailable(err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return st, proposal{}, err
	}
	defer tx.Rollback()
	var p proposal
	if st.Pending != "" {
		d, e := transition.Pending(tx)
		if e != nil {
			return st, p, e
		}
		if d.Config.Revision != st.Pending {
			return st, p, errors.New("revisi berubah")
		}
		err = json.Unmarshal(d.Data, &p)
	} else {
		p.Config, err = loadConfig(tx)
	}
	return st, p, err
}

func (s *Server) state(a actor, op string) (any, error) {
	st, p, err := s.current()
	if err != nil {
		return nil, err
	}
	c := p.Config
	out := object{"rules": c.Rules, "aliases": c.Aliases}
	if op == "backup" {
		if st.Pending != "" {
			return nil, fault{409, "Selesaikan perubahan terlebih dahulu"}
		}
		out["version"] = 3
		if st.Allow != "" {
			out["version"] = 4
			out["network"] = network.Change{Replace: true, Steps: network.Desired(st.Managed.Network), Allow: st.Allow}
		}
		return out, nil
	}
	out["revision"] = st.Revision
	out["protectedPorts"] = st.Protected
	if a.admin() {
		out["allowlist"] = st.Allow
		out["clientIP"] = a.IP
		out["openPanel"] = st.Public && panel.Unrestricted(st.Allow)
	}
	out["backend"] = st.Backend
	out["managed4"] = st.Managed.IPv4
	out["managed6"] = st.Managed.IPv6
	if snap, e := c.project(st.Revision); e == nil {
		out["warnings"] = warningsFor(snap.Rules, st.Protected, st.Now)
	} else {
		out["warnings"] = []string{e.Error()}
	}
	out["pending"] = st.Pending != ""
	out["now"] = st.Now
	out["deadline"] = st.Deadline
	if st.Pending != "" {
		out["revision"] = st.Pending
		out["canConfirm"] = a.admin() && p.SID == a.SID
	} else if res, e := s.fw.Call(firewall.Request{Op: "counters"}); e == nil && res.Revision == st.Revision {
		out["counters"] = res.Counters
		if res.Effective != "" {
			out["backend"] = res.Effective
		}
	}
	names := []string{}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range interfaces {
		names = append(names, i.Name)
	}
	out["interfaces"] = names
	v4, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	v6, e := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
	out["ipForward"] = strings.TrimSpace(string(v4)) == "1"
	out["ipForward6"] = strings.TrimSpace(string(v6)) == "1"
	out["ipv6Available"] = e == nil
	return out, nil
}

func (s *Server) network(a actor, op string, q change) (any, error) {
	st, p, err := s.current()
	if err != nil {
		return nil, err
	}
	conflict := fault{409, "Revisi berubah atau menunggu konfirmasi. Muat ulang."}
	if op == "confirm" || op == "cancel" {
		if st.Pending == "" || q.Revision != st.Pending {
			return nil, conflict
		}
		if p.SID != a.SID {
			return nil, denied
		}
		if op == "cancel" {
			if err = s.record(a, "cancel.request", q.Revision); err != nil {
				return nil, err
			}
		}
		if _, err = s.coord.Settle(q.Revision, op == "confirm"); err != nil {
			return nil, unavailable(err)
		}
		return object{}, nil
	}
	if st.Pending != "" || q.Revision != st.Revision || op == "rules" && q.PreviewRevision != st.Revision {
		return nil, conflict
	}
	c := p.Config
	var action *firewall.Action
	var netChange *network.Change
	preview := op == "network/preview" || op == "restore/preview"
	if op == "restore/preview" {
		op = "restore"
	}
	if op == "network/preview" {
		op = "network/apply"
	}
	var detail string
	if op == "network/apply" || op == "restore" && q.Version == 4 {
		if q.Network == nil || q.Network.Replace != (op == "restore") || op == "restore" && q.Network.Allow == "" {
			return nil, bad("Invalid network request")
		}
		netChange = q.Network
		netChange.Client = a.IP
		if netChange.Allow != "" {
			if !panel.Allows(netChange.Allow, a.IP) {
				return nil, bad("Invalid allowlist or current IP excluded")
			}
		}
		raw, _ := json.Marshal(netChange)
		detail = " " + string(raw)
	} else if q.Network != nil || preview {
		return nil, bad("Invalid network request")
	}
	switch op {
	case "network/apply":
	case "live":
		if q.Edit == nil || len(q.Edit.Key) != 64 || !slices.Contains([]string{"accept", "drop", "dnat"}, q.Edit.Action) || q.Edit.Port < 1 || q.Edit.Port > 65535 {
			return nil, bad("Pilih ulang rule Linux")
		}
		if _, e := hex.DecodeString(q.Edit.Key); e != nil {
			return nil, bad("Pilih ulang rule Linux")
		}
		action = &firewall.Action{Edit: q.Edit}
		detail = fmt.Sprintf(" %s %s %d", q.Edit.Key, q.Edit.Action, q.Edit.Port)
	case "ipforward":
		if q.Family != "ipv4" && q.Family != "ipv6" {
			return nil, bad("Family tidak valid")
		}
		action = &firewall.Action{Forward: q.Family}
		detail = " " + q.Family
	default:
		if err = s.edit(&c, op, q); err != nil {
			return nil, err
		}
	}
	snap, err := c.project(token(16))
	if err != nil {
		return nil, err
	}
	if preview {
		res, e := s.fw.Call(firewall.Request{Op: "preview", Base: st.Revision, Config: &snap, Network: netChange})
		if e != nil {
			return nil, bad(e.Error())
		}
		return object{"script": res.Preview, "proof": res.Proof, "revision": st.Revision}, nil
	}
	if op == "preview" {
		reply, err := s.fw.Call(firewall.Request{Op: "preview", Base: st.Revision, Config: &snap})
		if err != nil {
			return nil, unavailable(err)
		}
		return object{"revision": st.Revision, "script": reply.Preview, "warnings": warningsFor(snap.Rules, st.Protected, st.Now)}, nil
	}
	data, err := json.Marshal(proposal{c, a.SID, a.Name, a.IP, op})
	if err != nil {
		return nil, err
	}
	if err = s.record(a, "apply.request", op+detail+" "+st.Revision); err != nil {
		return nil, err
	}
	reply, err := s.coord.ApplyAction(st.Revision, snap.Backend, snap.Rules, data, action, netChange)
	if err != nil {
		if _, syncErr := s.coord.Sync(); syncErr == nil && (action != nil || netChange != nil) {
			return nil, fault{409, "Perubahan ditolak. Muat ulang dan periksa port, rule, atau status forwarding."}
		}
		return nil, unavailable(err)
	}
	return object{"revision": reply.Pending, "deadline": reply.Deadline}, nil
}

func (s *Server) record(a actor, op, detail string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = a.audit(tx, op, detail); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) edit(c *configuration, op string, q change) error {
	idx := slices.IndexFunc(c.Rules, func(r row) bool { return r.ID == q.ID })
	switch op {
	case "backend":
		c.Backend = q.Backend
	case "rules", "preview":
		if strings.TrimSpace(q.Name) == "" {
			return bad("Nama rule wajib diisi")
		}
		if err := q.row.normalize(); err != nil {
			return err
		}
		if q.ID == 0 {
			for _, item := range c.Rules {
				q.ID = max(q.ID, item.ID)
			}
			q.ID++
			c.Rules = append(c.Rules, q.row)
		} else if idx >= 0 {
			c.Rules[idx] = q.row
		} else {
			return bad("Rule tidak ditemukan")
		}
	case "delete", "move":
		if idx < 0 {
			return bad("Rule tidak ditemukan")
		}
		if op == "delete" {
			c.Rules = slices.Delete(c.Rules, idx, idx+1)
			break
		}
		next := idx + map[string]int{"up": -1, "down": 1}[q.Direction]
		if next == idx || next < 0 || next >= len(c.Rules) {
			return bad("Posisi tidak valid")
		}
		c.Rules[idx], c.Rules[next] = c.Rules[next], c.Rules[idx]
		for i := range c.Rules {
			c.Rules[i].Priority = (i + 1) * 10
		}
	case "aliases":
		a := alias{q.Name, csv(q.Sources), csv(q.Sources6), csv(q.Ports)}
		i := slices.IndexFunc(c.Aliases, func(v alias) bool { return v.Name == q.Name })
		switch {
		case i < 0 && q.Operation == "create":
			c.Aliases = append(c.Aliases, a)
		case i >= 0 && q.Operation == "update":
			c.Aliases[i] = a
		case i >= 0 && q.Operation == "delete":
			c.Aliases = slices.Delete(c.Aliases, i, i+1)
		default:
			return bad("Operasi alias tidak valid")
		}
	case "restore":
		if q.Version < 1 || q.Version > 4 || q.Rules == nil || q.Version >= 3 && q.Aliases == nil || q.Version < 3 && len(q.Aliases) != 0 {
			return bad("Backup tidak valid")
		}
		c.Rules = q.Rules
		c.Aliases = append([]alias{}, q.Aliases...)
		if q.Version < 3 {
			legacyRows(c)
		}
		for i := range c.Rules {
			r := &c.Rules[i]
			if q.Version == 1 && r.Family != "ipv4" {
				return bad("Format v1 hanya IPv4")
			}
			if err := r.normalize(); err != nil {
				return err
			}
		}
	case "rollback":
		var prev string
		err := s.db.QueryRow("SELECT value FROM meta WHERE key='previous'").Scan(&prev)
		if errors.Is(err, sql.ErrNoRows) {
			return bad("Belum ada perubahan")
		}
		if err != nil {
			return err
		}
		before := configuration{Backend: c.Backend, Aliases: []alias{}}
		if strings.HasPrefix(strings.TrimSpace(prev), "[") {
			err = json.Unmarshal([]byte(prev), &before.Rules)
			legacyRows(&before)
		} else {
			err = json.Unmarshal([]byte(prev), &before)
		}
		if err != nil {
			return bad("Riwayat tidak valid")
		}
		*c = before
	default:
		return denied
	}
	return nil
}

func legacyRows(c *configuration) {
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.ID == 0 {
			r.ID = int64(i + 1)
		}
		if r.Family == "" {
			r.Family = "ipv4"
		}
		if r.Type == "dnat" && r.Family == "ipv4" && r.Destination == "" && r.DestPort != "" {
			r.Type = "redirect"
		}
	}
}
