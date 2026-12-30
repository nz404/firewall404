package firewall

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"firewall404/internal/network"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

type FeedUpdate struct {
	Source policy.Source `json:"source"`
	Data   string        `json:"data"`
}
type FeedStatus struct {
	ID            string
	Source        policy.Source
	Updated       int64
	Count         int
	Failed, Stale bool
	Hits          uint64
}
type Match struct {
	Time                           int64
	Client, Target, Source, Action string
}
type ProtectionReport struct {
	Feeds   []FeedStatus
	Events  []Match
	Hits    map[string]uint64
	Catalog []policy.Source
	Logging bool
}
type feedData struct {
	entries []string
	updated int64
	failed  bool
}
type protection struct {
	lastCheck time.Time
	safe      []string
	totals    map[string]uint64
	dir       string
	data      map[policy.Source]feedData
	log       matchLog
}
type matchLog struct {
	mu     sync.Mutex
	hits   map[string]uint64
	events []Match
}

func (l *matchLog) add(m Match) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil || len(l.hits) > 64 {
		l.hits = map[string]uint64{}
	}
	l.hits[m.Source]++
	if len(l.events) >= 256 {
		copy(l.events, l.events[1:])
		l.events = l.events[:255]
	}
	l.events = append(l.events, m)
}
func (l *matchLog) report(now time.Time) *ProtectionReport {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := &ProtectionReport{Feeds: []FeedStatus{}, Events: []Match{}, Hits: map[string]uint64{}, Catalog: policy.Catalog()}
	for k, n := range l.hits {
		r.Hits[k] = n
	}
	cutoff := now.Add(-5 * time.Minute).UnixMilli()
	for len(l.events) > 0 && l.events[0].Time <= cutoff {
		l.events = l.events[1:]
	}
	r.Events = append(r.Events, l.events...)
	slices.Reverse(r.Events)
	return r
}
func (g *protection) path(s policy.Source) string {
	return filepath.Join(g.dir, fmt.Sprintf("feed-%x.txt", sha256.Sum256([]byte(s.Kind+" "+s.URL))))
}

// Bound aggregate memory even when all ten custom slots are used.
func (g *protection) fits(p *policy.Protection, next policy.Source, count int) bool {
	limit := 300000
	if next.IsIP() {
		limit = 60000
	}
	for _, s := range p.Sources() {
		if s != next && s.IsIP() == next.IsIP() {
			count += len(g.data[s].entries)
		}
	}
	return count <= limit
}
func (g *protection) load(p *policy.Protection) {
	if g.data == nil {
		g.data = map[policy.Source]feedData{}
	}
	for _, s := range p.Sources() {
		if _, ok := g.data[s]; ok {
			continue
		}
		var d feedData
		path := g.path(s)
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && fi.Size() <= policy.MaxFeedBytes {
			raw, err := os.ReadFile(path)
			if err == nil {
				if entries, err := policy.ParseFeed(s, string(raw)); err == nil {
					d.entries = entries
					d.updated = fi.ModTime().UnixMilli()
				}
			}
		}
		if !g.fits(p, s, len(d.entries)) {
			d = feedData{failed: true}
		}
		g.data[s] = d
	}
}
func (g *protection) prune(p *policy.Protection) {
	sources := p.Sources()
	for s := range g.data {
		if !slices.Contains(sources, s) {
			delete(g.data, s)
		}
	}
	if g.dir == "" {
		return
	}
	files, _ := os.ReadDir(g.dir)
	// Keep a bounded set of inactive caches for rollback and quick re-enable.
	var inactive []os.FileInfo
	for _, file := range files {
		name := file.Name()
		if len(name) == 73 && strings.HasPrefix(name, "feed-") && strings.HasSuffix(name, ".txt") && file.Type().IsRegular() && !slices.ContainsFunc(sources, func(s policy.Source) bool { return filepath.Base(g.path(s)) == name }) {
			if info, err := file.Info(); err == nil {
				inactive = append(inactive, info)
			}
		}
	}
	slices.SortFunc(inactive, func(a, b os.FileInfo) int { return b.ModTime().Compare(a.ModTime()) })
	for _, file := range inactive[min(12, len(inactive)):] {
		_ = os.Remove(filepath.Join(g.dir, file.Name()))
	}
}
func (g *protection) save(s policy.Source, raw string) error {
	if err := os.MkdirAll(g.dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(g.dir, ".download-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(raw)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), g.path(s))
}

func (e *Engine) protectionRequest(q Request) (Reply, error) {
	k, ok := e.kernel.(*Kernel)
	if !ok || k.guard == nil {
		return Reply{}, stale
	}
	g := k.guard
	z := e.current.Zones
	if e.current.Pending != nil {
		z = e.current.Pending.Zones
	}
	p := z.Guard()
	if q == (Request{Op: "protection"}) {
		r := g.log.report(e.now())
		r.Logging = k.Packets.Ready()
		for id, n := range g.totals {
			r.Hits[id] += n
		}
		for _, ev := range k.Packets.ProtectionEvents(e.now()) {
			target := ev.Destination
			if ev.Rule[1] == 'S' {
				target = ev.Source
			}
			r.Events = append(r.Events, Match{ev.Time, ev.Source, target, ev.Rule[2:], ev.Action})
		}
		slices.SortFunc(r.Events, func(a, b Match) int { return cmp.Compare(b.Time, a.Time) })
		if len(r.Events) > 256 {
			r.Events = r.Events[:256]
		}
		if p != nil {
			if p.IP != "off" || p.DoT || p.DoH || p.Force {
				inv, err := k.read()
				if err != nil {
					return Reply{}, err
				}
				for _, item := range inv[guardKey] {
					if c, ok := counter(item.object); ok && strings.HasPrefix(item.Comment, guardMark+"/") {
						r.Hits[strings.TrimPrefix(item.Comment, guardMark+"/")] += c.Packets
					}
				}
			}
			for _, s := range p.Sources() {
				d := g.data[s]
				r.Feeds = append(r.Feeds, FeedStatus{sourceID(s), s, d.updated, len(d.entries), d.failed, d.updated == 0 || e.now().Sub(time.UnixMilli(d.updated)) > 24*time.Hour, r.Hits[sourceID(s)]})
			}
		}
		return Reply{Protection: r, Revision: e.current.Revision, Pending: e.status().Pending}, nil
	}
	u := q.Feed
	if u == nil || q != (Request{Op: "protection/update", Base: e.current.Revision, Feed: u}) || e.current.Pending != nil || !slices.Contains(p.Sources(), u.Source) {
		return Reply{}, stale
	}
	s := u.Source
	old := g.data[s]
	entries, err := policy.ParseFeed(s, u.Data)
	if err == nil && !g.fits(p, s, len(entries)) {
		err = errors.New("combined feed limit exceeded")
	}
	if err != nil {
		old.failed = true
		g.data[s] = old
		return Reply{}, err
	}
	next := feedData{entries: entries, updated: e.now().UnixMilli()}
	g.data[s] = next
	apply := func() error {
		if s.IsIP() {
			return k.refreshSets(z)
		}
		return e.services.reloadDNS(z, g)
	}
	changed := !slices.Equal(old.entries, entries)
	if changed {
		err = apply()
	}
	if err == nil {
		err = g.save(s, u.Data)
	}
	if err != nil {
		old.failed = true
		g.data[s] = old
		if changed {
			err = errors.Join(err, apply())
		}
		return Reply{}, err
	}
	return Reply{}, nil
}

const guardKey = "inet firewall404_protection"
const guardMark = "fw404-protect-v1"

var guardSet = regexp.MustCompile("^fw404_[ab]_(safe|[a-f0-9]{12})_ip6?$")

func sourceID(s policy.Source) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(s.Kind+" "+s.URL)))[:12]
}

// Only the endpoint matched by a feed is compared with these exclusions.
// A private client can still be protected from a malicious public destination.
func (k *Kernel) exceptions(z *policy.ZoneConfig) ([]string, error) {
	out := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
	add := func(v string) {
		if a, err := netip.ParseAddr(v); err == nil {
			out = append(out, a.WithZone("").Unmap().String())
		}
	}
	for _, v := range z.Protection.Allow {
		add(v)
	}
	if k.Panel.Allow != "" {
		list, err := panel.Parse(k.Panel.Allow)
		if err != nil {
			return nil, err
		}
		for _, p := range list {
			out = append(out, p.String())
		}
	}
	add(k.Panel.Proxy.String())
	if s := z.Services; s != nil {
		for _, v := range s.Forwarders {
			add(v)
		}
		for _, v := range s.Scopes {
			if v.DHCP != nil {
				add(v.DHCP.Gateway)
				for _, server := range v.DHCP.Servers {
					add(server)
				}
			}
		}
	}
	view, err := network.Read()
	if err != nil {
		return nil, err
	}
	for _, item := range view.Addresses {
		if p, err := netip.ParsePrefix(item.Step.CIDR); err == nil {
			add(p.Addr().String())
		}
	}
	for _, route := range view.Routes {
		add(route.Step.Gateway)
	}
	if f, err := os.Open("/etc/resolv.conf"); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			parts := strings.Fields(sc.Text())
			if len(parts) > 1 && parts[0] == "nameserver" {
				add(parts[1])
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
func (k *Kernel) guardScript(inv inventory, z *policy.ZoneConfig) (string, error) {
	p := z.Guard()
	active := p != nil && (p.IP != "off" || p.DoH || p.DoT || p.Force)
	// Alternate set names so nft never merges the new intervals with
	// elements in the table being deleted in the same transaction.
	prefix := "fw404_a_"
	if slices.ContainsFunc(inv[guardKey], func(it entry) bool { return it.kind == "set" && it.Name == "fw404_a_safe_ip" }) {
		prefix = "fw404_b_"
	}
	var b strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	if items := inv[guardKey]; len(items) > 0 {
		var handle uint64
		ours := false
		clean := true
		for _, it := range items {
			switch it.kind {
			case "table":
				handle = it.Handle
			case "rule":
				if it.Comment == guardMark {
					ours = true
				} else if !strings.HasPrefix(it.Comment, guardMark+"/") {
					clean = false
				}
			case "chain":
				if !slices.Contains([]string{"input", "forward", "redirect_dns"}, it.Name) {
					clean = false
				}
			case "set":
				if !guardSet.MatchString(it.Name) {
					clean = false
				}
			default:
				clean = false
			}
		}
		if !ours && !active {
			return "", nil
		}
		if !ours || !clean || handle == 0 {
			return "", foreign(guardKey)
		}
		line("delete table inet handle %d", handle)
	}
	if !active {
		return b.String(), nil
	}
	line("create table %s", guardKey)
	rule := func(chain, expr, id string) {
		tag := guardMark
		if id != "" {
			tag += "/" + id
		}
		line("add rule %s %s %s comment %q", guardKey, chain, expr, tag)
	}
	for _, chain := range []string{"input", "forward"} {
		line("create chain %s %s { type filter hook %s priority -8; policy accept; }", guardKey, chain, chain)
		rule(chain, "ct state established,related return", "")
		rule(chain, "meta l4proto ipv6-icmp return", "")
		rule(chain, "udp sport { 67, 68, 546, 547 } udp dport { 67, 68, 546, 547 } return", "")
	}
	for _, port := range k.Ports {
		if port > 0 && port < 65536 {
			rule("input", fmt.Sprintf("tcp dport %d return", port), "")
		}
	}
	set := func(name string, entries []string, v6 bool) {
		family := "ipv4_addr"
		if v6 {
			family = "ipv6_addr"
		}
		line("create set %s %s { type %s; flags interval; auto-merge; }", guardKey, name, family)
		var values []string
		for _, v := range entries {
			if strings.Contains(v, ":") == v6 {
				values = append(values, v)
			}
		}
		for len(values) > 0 {
			n := min(512, len(values))
			line("add element %s %s { %s }", guardKey, name, strings.Join(values[:n], ", "))
			values = values[n:]
		}
	}
	safe, err := k.exceptions(z)
	if err != nil {
		return "", err
	}
	var lan []string
	for _, group := range z.Groups {
		if group.Name == "LAN" {
			for _, dev := range group.Interfaces {
				lan = append(lan, fmt.Sprintf("%q", dev))
			}
		}
	}
	from := "iifname { " + strings.Join(lan, ", ") + " } "
	hit := func(chain, match, id, side string, block bool) {
		action := "monitor"
		verdict := "return"
		if block {
			action = "drop"
			verdict = "drop"
		}
		if k.Packets.Ready() {
			rule(chain, match+liveLog("G"+side+id, action), "")
		}
		rule(chain, match+"counter "+verdict, id)
	}
	if p.Force {
		line("create chain %s redirect_dns { type nat hook prerouting priority -105; policy accept; }", guardKey)
		for _, v := range z.Services.Scopes {
			if !slices.Contains(lan, fmt.Sprintf("%q", v.Device)) {
				continue
			}
			addr := netip.MustParsePrefix(v.Address).Addr().String()
			for _, proto := range []string{"tcp", "udp"} {
				match := fmt.Sprintf("iifname %q ip daddr != %s %s dport 53 ", v.Device, addr, proto)
				if k.Packets.Ready() {
					rule("redirect_dns", match+liveLog("GDforce", "redirect"), "")
				}
				rule("redirect_dns", match+"counter dnat ip to "+addr, "force")
			}
		}
		hit("forward", from+"meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 ", "force", "D", true)
	}
	if p.DoT {
		hit("forward", from+"meta l4proto { tcp, udp } th dport 853 ", "dot", "D", true)
	}
	for _, family := range []string{"ip", "ip6"} {
		safeName := prefix + "safe_" + family
		set(safeName, safe, family == "ip6")
		for _, s := range p.Sources() {
			if !s.IsIP() {
				continue
			}
			id := sourceID(s)
			name := prefix + id + "_" + family
			var entries []string
			if k.guard != nil {
				entries = k.guard.data[s].entries
			}
			set(name, entries, family == "ip6")
			match := func(field string) string {
				return family + " " + field + " @" + name + " " + family + " " + field + " != @" + safeName + " "
			}
			if s.Kind == "doh" {
				hit("forward", from+"meta l4proto { tcp, udp } th dport 443 "+match("daddr"), id, "D", true)
				continue
			}
			hit("input", match("saddr"), id, "S", p.IP == "block")
			hit("forward", match("saddr"), id, "S", p.IP == "block")
			hit("forward", match("daddr"), id, "D", p.IP == "block")
		}
	}
	return b.String(), nil
}
func (k *Kernel) refreshSets(z *policy.ZoneConfig) error {
	inv, err := k.read()
	if err != nil {
		return err
	}
	script, err := k.guardScript(inv, z)
	if err != nil || script == "" {
		return err
	}
	if _, err = k.Run(script, "-c", "-f", "-"); err != nil {
		return err
	}
	current, err := k.read()
	if err != nil {
		return err
	}
	again, err := k.guardScript(current, z)
	if err != nil {
		return err
	}
	if again != script {
		return stale
	}
	_, err = k.Run(script, "-f", "-")
	if err == nil {
		k.collectProtection(current)
	}
	return err
}

func (k *Kernel) collectProtection(inv inventory) {
	g := k.guard
	if g == nil {
		return
	}
	if g.totals == nil || len(g.totals) > 64 {
		g.totals = map[string]uint64{}
	}
	for _, it := range inv[guardKey] {
		if id, ok := strings.CutPrefix(it.Comment, guardMark+"/"); ok {
			if c, ok := counter(it.object); ok {
				g.totals[id] += c.Packets
			}
		}
	}
}

func (k *Kernel) checkExclusions(z *policy.ZoneConfig, force bool) error {
	p := z.Guard()
	g := k.guard
	if g == nil || p == nil || p.IP == "off" && !p.DoH || !force && time.Since(g.lastCheck) < 30*time.Second {
		return nil
	}
	g.lastCheck = time.Now()
	safe, err := k.exceptions(z)
	if err != nil {
		return err
	}
	if slices.Equal(g.safe, safe) && !force {
		return nil
	}
	if err = k.refreshSets(z); err != nil {
		return err
	}
	g.safe = safe
	return nil
}
