package firewall

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Edit is a selector for a previously observed, supported kernel rule. The
// client cannot supply identifiers, a handle, a protocol or an expression.
type Edit struct {
	Key        string `json:"key"`
	Port       int    `json:"port"`
	Action     string `json:"action"`
	Addr       string `json:"addr,omitempty"`
	TargetPort int    `json:"targetPort,omitempty"`
}
type LiveChain struct {
	Backend  string     `json:"backend"`
	Family   string     `json:"family"`
	Table    string     `json:"table"`
	Name     string     `json:"name"`
	Hook     string     `json:"hook"`
	Priority *int       `json:"priority,omitempty"`
	Policy   string     `json:"policy"`
	Rules    []LiveRule `json:"rules"`
}
type LiveRule struct {
	Number  int                          `json:"number"`
	Handle  uint64                       `json:"handle"`
	Expr    []map[string]json.RawMessage `json:"expr"`
	Comment string                       `json:"comment"`
	*Counter
	Edit *Edit `json:"edit,omitempty"`
}

type simple struct {
	Family, Table, Chain, Proto string
	TableID, ChainID, Handle    uint64
	Count                       bool
	Value                       Edit
}
type replacement struct{ Before, After simple }

func (r simple) key() string {
	r.Value.Key = ""
	data, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func (r simple) valid(ports []int) bool {
	v := r.Value
	if (r.Family != "ip" && r.Family != "ip6") || r.Handle == 0 || r.ChainID == 0 || r.TableID == 0 ||
		(r.Proto != "tcp" && r.Proto != "udp") || v.Port <= 0 || v.Port > 65535 || r.Proto == "tcp" && slices.Contains(ports, v.Port) {
		return false
	}
	if r.Table == "filter" && (r.Chain == "INPUT" || r.Chain == "FORWARD") {
		return (v.Action == "accept" || v.Action == "drop") && v.Addr == "" && v.TargetPort == 0
	}
	if r.Table != "nat" || r.Chain != "PREROUTING" || v.Action != "dnat" || v.TargetPort <= 0 || v.TargetPort > 65535 || r.Proto == "tcp" && slices.Contains(ports, v.TargetPort) {
		return false
	}
	a, err := netip.ParseAddr(v.Addr)
	return err == nil && a.Zone() == "" && !a.Is4In6() && a.Is6() == (r.Family == "ip6") && a.IsGlobalUnicast()
}

func exact(raw json.RawMessage, dest any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dest) == nil
}

// Accept only a single positive dport equality, optional anonymous counter,
// and one terminal verdict. Never drop qualifiers to make a rule editable.
func parseSimple(table uint64, chain, rule object, ports []int) (simple, bool) {
	r := simple{Family: rule.Family, Table: rule.Table, Chain: rule.Chain, TableID: table, ChainID: chain.Handle, Handle: rule.Handle}
	x := rule.Expr
	if rule.Comment != "" || chain.Hook != strings.ToLower(rule.Chain) || chain.Type != rule.Table || (len(x) != 2 && len(x) != 3) {
		return r, false
	}
	for _, expr := range x {
		if len(expr) != 1 {
			return r, false
		}
	}
	var m struct {
		Op   string
		Left struct {
			Payload struct{ Protocol, Field string }
		}
		Right int
	}
	if !exact(x[0]["match"], &m) || m.Op != "==" || m.Left.Payload.Field != "dport" {
		return r, false
	}
	r.Proto = m.Left.Payload.Protocol
	r.Value.Port = m.Right
	if len(x) == 3 {
		var c *Counter
		if !exact(x[1]["counter"], &c) || c == nil {
			return r, false
		}
		r.Count = true
	}
	for action, data := range x[len(x)-1] {
		r.Value.Action = action
		if action == "dnat" {
			var target struct {
				Addr   string
				Port   int
				Family string
			}
			if !exact(data, &target) || target.Family != "" && target.Family != r.Family {
				return r, false
			}
			r.Value.Addr, r.Value.TargetPort = target.Addr, target.Port
		} else if string(data) != "null" {
			return r, false
		}
	}
	return r, r.valid(ports)
}

func (k *Kernel) scanLive() (list []LiveChain, eligible map[string]simple, err error) {
	inv, err := k.read()
	if err != nil {
		return nil, nil, err
	}
	keys := make([]string, 0, len(inv))
	for key := range inv {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	list = []LiveChain{}
	eligible = map[string]simple{}
	for _, key := range keys {
		var table uint64
		chains := map[string]object{}
		indexes := map[string]int{}
		for _, e := range inv[key] {
			switch e.kind {
			case "table":
				table = e.Handle
			case "chain":
				indexes[e.Name] = len(list)
				chains[e.Name] = e.object
				list = append(list, LiveChain{"nft", e.Family, e.Table, e.Name, e.Hook, e.Prio, e.Policy, []LiveRule{}})
			}
		}
		for _, e := range inv[key] {
			if e.kind != "rule" {
				continue
			}
			i, ok := indexes[e.Chain]
			if !ok {
				return nil, nil, errors.New("chain kernel tidak ditemukan")
			}
			c := &list[i]
			row := LiveRule{Number: len(c.Rules) + 1, Handle: e.Handle, Expr: e.Expr, Comment: e.Comment}
			if v, ok := counter(e.object); ok {
				row.Counter = &v
			}
			if r, ok := parseSimple(table, chains[e.Chain], e.object, k.Ports); ok {
				id := r.key()
				eligible[id] = r
				v := r.Value
				v.Key = id
				row.Edit = &v
			}
			c.Rules = append(c.Rules, row)
		}
	}
	return list, eligible, nil
}

var stale = errors.New("rule Linux berubah atau tidak memenuhi syarat")

func (k *Kernel) planEdit(q Edit) (*replacement, error) {
	_, eligible, err := k.scanLive()
	if err != nil {
		return nil, err
	}
	before, ok := eligible[q.Key]
	if !ok {
		return nil, stale
	}
	q.Key = ""
	if q.Addr != "" {
		ip, err := netip.ParseAddr(q.Addr)
		if err != nil {
			return nil, stale
		}
		q.Addr = ip.String()
	}
	after := before
	after.Value = q
	if !after.valid(k.Ports) || after == before {
		return nil, errors.New("port dilindungi atau perubahan Linux tidak valid")
	}
	return &replacement{before, after}, nil
}

func (r simple) script(c Counter) string {
	v := r.Value
	verdict := v.Action
	if verdict == "dnat" {
		addr := v.Addr
		if r.Family == "ip6" {
			addr = "[" + addr + "]"
		}
		verdict = "dnat to " + addr + ":" + strconv.Itoa(v.TargetPort)
	}
	count := ""
	if r.Count {
		count = fmt.Sprintf("counter packets %d bytes %d ", c.Packets, c.Bytes)
	}
	return fmt.Sprintf("replace rule %s %s %s handle %d %s dport %d %s%s\n", r.Family, r.Table, r.Chain, r.Handle, r.Proto, v.Port, count, verdict)
}

func (k *Kernel) replace(p replacement, undo bool) error {
	from, to := p.Before, p.After
	if undo {
		from, to = to, from
	}
	check := from
	check.Value = to.Value
	if check != to || !from.valid(nil) || !to.valid(nil) {
		return stale
	}
	reader := *k
	if undo {
		// Recovery must still recognize a pending replacement if the set of
		// protected ports has changed across a daemon restart.
		reader.Ports = nil
	}
	key := from.key()
	for attempt := 0; attempt < 2; attempt++ {
		list, rows, err := reader.scanLive()
		if err != nil {
			return err
		}
		if _, ok := rows[key]; !ok {
			// On recovery, the write may never have happened, or another manager
			// may have removed or replaced the candidate. Never clobber its rule.
			if undo {
				return nil
			}
			return stale
		}
		var count Counter
		if from.Count {
			for _, chain := range list {
				for _, line := range chain.Rules {
					if line.Edit != nil && line.Edit.Key == key && line.Counter != nil {
						count = *line.Counter
					}
				}
			}
		}
		script := to.script(count)
		if attempt == 0 {
			if _, err = k.Run(script, "-c", "-f", "-"); err != nil {
				return err
			}
		} else {
			_, err = k.Run(script, "-f", "-")
			return err
		}
	}
	return stale
}
