package firewall

import (
	"errors"
	"fmt"
	"path/filepath"

	"slices"
	"sync"
	"time"

	"firewall404/internal/dashboard"
	"firewall404/internal/diagnostic"
	"firewall404/internal/network"
	"firewall404/internal/packetlog"
	"firewall404/internal/policy"
)

const Timeout = 120 * time.Second

type Request struct {
	Diagnostic *diagnostic.Query `json:"diagnostic,omitempty"`
	WG         *WGRequest        `json:"wg,omitempty"`
	Feed       *FeedUpdate       `json:"feed,omitempty"`
	ZoneProof  string            `json:"zoneProof,omitempty"`
	Network    *network.Change   `json:"network,omitempty"`
	Action     *Action           `json:"action,omitempty"`
	Op         string            `json:"op"`
	Base       string            `json:"base,omitempty"`
	Next       string            `json:"next,omitempty"`
	Config     *policy.Snapshot  `json:"config,omitempty"`
}
type Reply struct {
	IP          *IPSample          `json:"ip,omitempty"`
	Uplinks     *uplinkReport      `json:"uplinks,omitempty"`
	Diagnostic  *diagnostic.Result `json:"diagnostic,omitempty"`
	ListFailure int64              `json:"listFailure,omitempty"`
	WANDevices  []string           `json:"wanDevices,omitempty"`
	RolledBack  string             `json:"rolledBack,omitempty"`
	Paused      bool               `json:"paused,omitempty"`
	HA          *HAStatus          `json:"ha,omitempty"`
	Routing     *RoutingStatus     `json:"routing,omitempty"`
	Inspection  *InspectionStatus  `json:"inspection,omitempty"`
	Shaping     *ShapingReport     `json:"shaping,omitempty"`
	WAN         *WANReport         `json:"multiwan,omitempty"`
	WGStats     map[string]WGStat  `json:"wgStats,omitempty"`
	WGPublic    string             `json:"wgPublic,omitempty"`
	WGClient    string             `json:"wgClient,omitempty"`
	WGBackup    []byte             `json:"wgBackup,omitempty"`
	Protection  *ProtectionReport  `json:"protection,omitempty"`
	Services    *ServiceStatus     `json:"services,omitempty"`
	LiveLog     bool               `json:"liveLog,omitempty"`
	Connections *dashboard.Table   `json:"connections,omitempty"`
	Packets     *packetlog.Report  `json:"packets,omitempty"`
	ZoneProof   string             `json:"zoneProof,omitempty"`
	Allow       string             `json:"allow,omitempty"`
	Public      bool               `json:"public,omitempty"`
	Proof       string             `json:"proof,omitempty"`
	View        *network.View      `json:"view,omitempty"`
	Revision    string             `json:"revision,omitempty"`
	Pending     string             `json:"pending,omitempty"`
	Deadline    int64              `json:"deadline,omitempty"`
	Now         int64              `json:"now,omitempty"`
	Backend     string             `json:"backend,omitempty"`
	Protected   []int              `json:"protectedPorts,omitempty"`
	Preview     string             `json:"preview,omitempty"`
	Counters    map[int64]Counter  `json:"counters,omitempty"`
	Managed     preferences        `json:"managed"`
	Chains      []LiveChain        `json:"chains,omitempty"`
	Effective   string             `json:"effective,omitempty"`
	Error       string             `json:"error,omitempty"`
}
type record struct {
	Managed preferences `json:"managed"`
	Trial   *trial      `json:"trial,omitempty"`
	policy.Snapshot
	Pending  *policy.Snapshot `json:"pending,omitempty"`
	Deadline int64            `json:"deadline,omitempty"`
}
type journal interface {
	Load() (record, error)
	Save(record) error
}
type driver interface {
	Install(policy.Snapshot, int64, bool) (string, error)
	Counters() (map[int64]Counter, error)
}
type Engine struct {
	meter        ipMeter
	uplinks      uplinkManager
	diagnostics  diagnostic.Gate
	lastRollback string
	pauseID      string
	pauseUntil   time.Time
	pair         pairState
	routing      routerState
	ids          inspection
	shapingError string
	wan          wanState
	keyPath      string
	wgActive     []policy.WGServer
	services     services
	tracker      dashboard.Tracker
	review       zoneReview
	proc         procFS
	mu           sync.Mutex
	store        journal
	kernel       driver
	ports        []int
	now          func() time.Time
	current      record
	deadline     time.Time
	active       []int64
	recovering   bool
}

func New(path string, k *Kernel) (*Engine, error) {
	e := &Engine{proc: "/proc", store: disk(path), kernel: k, ports: slices.Clone(k.Ports), now: time.Now}
	e.uplinks.ppp.dir = filepath.Join(filepath.Dir(path), "pppoe")
	e.ids.dir = filepath.Join(filepath.Dir(path), "inspection")
	e.keyPath = filepath.Join(filepath.Dir(path), "wireguard.keys")
	e.services.leaseFile = filepath.Join(filepath.Dir(path), "dnsmasq.leases")
	k.guard = &protection{dir: filepath.Join(filepath.Dir(path), "protection")}
	e.services.guard = k.guard
	historyPath := filepath.Join(filepath.Dir(path), "wan-history.json")
	e.wan.load(historyPath)
	if err := e.start(); err != nil {
		return e, err
	}
	e.wan.path = historyPath
	return e, nil
}
func activeIDs(s policy.Snapshot, ms int64) []int64 {
	var ids []int64
	for _, r := range s.Rules {
		if r.Active(ms) {
			ids = append(ids, r.ID)
		}
	}
	return ids
}
func (e *Engine) install(s policy.Snapshot) error {
	if !e.services.active.Equal(s.Zones.ServiceConfig()) || e.services.active == nil && len(e.services.children) > 0 {
		if err := e.services.stop(); err != nil {
			return err
		}
	}
	if err := e.stopWG(s.Zones); err != nil {
		return err
	}
	ms := e.now().UnixMilli()
	if _, err := e.kernel.Install(s, ms, false); err != nil {
		return err
	}
	if err := e.startWG(s.Zones); err != nil {
		return err
	}
	if e.wan.path != "" {
		if err := e.applyShaping(s.Zones, false); err != nil {
			return err
		}
		if err := e.wanApply(s.Zones, false); err != nil {
			return err
		}
	}
	e.services.zones = s.Zones
	e.active = activeIDs(s, ms)
	return nil
}
func (e *Engine) start() error {
	e.review = zoneReview{}
	r, err := e.store.Load()
	if err != nil {
		return err
	}
	if err = r.Snapshot.Validate(); err != nil {
		return err
	}
	e.setAccess(r)
	if k, ok := e.kernel.(*Kernel); ok {
		r.Managed.Allow = k.Panel.Allow
		r.Managed.Generation = k.Panel.Generation
	}
	e.current = r
	e.wgActive = r.Zones.Tunnels()
	if r.Pending != nil && !slices.EqualFunc(r.Zones.Tunnels(), r.Pending.Zones.Tunnels(), policy.WGServer.Equal) {
		if err = r.Pending.Validate(); err != nil {
			return err
		}
		e.wgActive = r.Pending.Zones.Tunnels()
		if err = e.stopWG(r.Zones); err != nil {
			return err
		}
		e.wgActive = r.Zones.Tunnels()
	}
	if r.Trial != nil {
		if err = e.change(r.Trial, true); err != nil {
			return err
		}
	}
	// A restart is never an implicit confirmation. Always reapply the last
	// committed snapshot before the first socket request, including after reboot.
	if err = e.install(r.Snapshot); err != nil {
		return err
	}
	// Install the filter before enabling persistent forwarding.
	if err = network.Replay(r.Managed.Network); err != nil {
		return err
	}
	e.replayUplinks()
	if err = e.proc.reapply(r.Managed); err != nil {
		return err
	}
	if r.Pending != nil && (r.Pending.Zones.WAN() != nil || len(r.Pending.Zones.Shapers()) > 0) {
		if err = r.Pending.Validate(); err != nil {
			return err
		}
	}
	if err = e.applyShaping(r.Zones, true); err != nil {
		return err
	}
	if err = e.wanApply(r.Zones, true); err != nil {
		return err
	}
	if r.Zones.Cluster() != nil || r.Pending != nil && r.Pending.Zones.Cluster() != nil {
		_ = e.pair.set(r.Snapshot)
	}
	if r.Zones.FRR() != nil || r.Pending != nil && r.Pending.Zones.FRR() != nil {
		e.routing.managed = true
		_ = e.routing.set(r.Zones.FRR())
	}
	if e.ids.dir != "" && (r.Zones.IDS() != nil || r.Pending != nil && r.Pending.Zones.IDS() != nil) {
		_ = e.setInspection(r.Zones.IDS())
	}
	e.current = record{Snapshot: r.Snapshot, Managed: r.Managed}
	if r.Pending != nil {
		e.lastRollback = r.Pending.Revision
	}
	if k, ok := e.kernel.(*Kernel); ok && k.guard != nil {
		k.guard.prune(r.Zones.Guard())
		if p := r.Zones.Guard(); p != nil && (p.IP != "off" || p.DoH) {
			if err = k.checkExclusions(r.Zones, true); err != nil {
				return err
			}
		}
	}
	// Service failures must not prevent access to the firewall after reboot.
	_ = e.services.start(r.Zones.ServiceConfig())
	if r.Pending != nil || r.Deadline != 0 || r.Trial != nil {
		if err := e.store.Save(e.current); err != nil {
			return errors.Join(err, e.services.stop())
		}
	}
	e.uplinks.ppp.prune(e.current.Managed.Uplinks)
	return nil
}

func (e *Engine) expired() bool {
	now := e.now()
	return e.current.Pending != nil && (!now.Before(e.deadline) || now.UnixMilli() >= e.current.Deadline)
}
func (e *Engine) rollback() error {
	e.recovering = true
	stable := record{Snapshot: e.current.Snapshot, Managed: e.current.Managed}
	var err error
	if e.current.Trial != nil {
		err = e.change(e.current.Trial, true)
	} else {
		err = e.install(stable.Snapshot)
	}
	if err != nil {
		return fmt.Errorf("pemulihan firewall tertunda: %w", err)
	}
	if e.current.Pending != nil && !stable.Zones.Cluster().Equal(e.current.Pending.Zones.Cluster()) {
		_ = e.pair.set(stable.Snapshot)
	}
	if e.current.Pending != nil && !stable.Zones.FRR().Equal(e.current.Pending.Zones.FRR()) {
		if err := e.routing.set(stable.Zones.FRR()); err != nil && e.routing.managed {
			return err
		}
	}
	if e.current.Pending != nil && !stable.Zones.IDS().Equal(e.current.Pending.Zones.IDS()) {
		if err := e.setInspection(stable.Zones.IDS()); err != nil && !inline(stable.Zones.IDS()) && inline(e.current.Pending.Zones.IDS()) {
			return err
		}
	}
	if err := e.store.Save(stable); err != nil {
		return fmt.Errorf("pemulihan jurnal tertunda: %w", err)
	}
	if e.current.Pending != nil {
		e.lastRollback = e.current.Pending.Revision
	}
	e.current = stable
	e.uplinks.ppp.prune(stable.Managed.Uplinks)
	e.pair.commit(stable.Snapshot)
	if k, ok := e.kernel.(*Kernel); ok && k.guard != nil {
		k.guard.prune(stable.Zones.Guard())
	}
	_ = e.services.start(stable.Zones.ServiceConfig())
	e.recovering = false
	return nil
}
func (e *Engine) tick() error {
	if e.pauseID != "" {
		if !e.pauseUntil.IsZero() && !e.now().Before(e.pauseUntil) {
			return e.resumeRules()
		}
		return nil
	}
	if e.recovering || e.expired() {
		return e.rollback()
	}
	s := e.current.Snapshot
	if e.current.Pending != nil {
		s = *e.current.Pending
	}
	if e.current.Pending != nil && s.Zones.Cluster() != nil && !s.Zones.Cluster().Equal(e.current.Zones.Cluster()) && !e.pair.status().Running {
		return e.rollback()
	}
	if e.routing.managed {
		if err := e.routing.health(); err != nil {
			e.routing.failure = err.Error()
			if e.current.Pending != nil && !s.Zones.FRR().Equal(e.current.Zones.FRR()) {
				return e.rollback()
			}
			_ = e.routing.stop()
		}
	}
	if e.services.active != nil && time.Since(e.services.checked) > 2*time.Second {
		e.services.checked = time.Now()
		if err := e.services.check(); err != nil {
			if stopErr := e.services.stop(); stopErr != nil {
				return stopErr
			}
			e.services.failure = err.Error()
			if e.current.Pending != nil {
				return e.rollback()
			}
		}
	}
	if !slices.Equal(activeIDs(s, e.now().UnixMilli()), e.active) {
		if err := e.install(s); err != nil {
			if e.current.Pending != nil {
				return errors.Join(err, e.rollback())
			}
			return err
		}
		if e.expired() {
			return e.rollback()
		}
	}
	return nil
}
func (e *Engine) Tick() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.tick(); err != nil {
		return err
	}
	if e.pauseID != "" {
		return nil
	}
	if err := e.tickInspection(); err != nil {
		return err
	}
	e.retryUplink()
	e.syncPPP()
	e.wan.tick(e.now(), e.wan.config.Equal(e.current.Zones.WAN()))
	if k, ok := e.kernel.(*Kernel); ok && e.current.Pending == nil {
		return k.checkExclusions(e.current.Zones, false)
	}
	return nil
}
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var err error
	if e.pauseID != "" {
		err = e.resumeRules()
	}
	if e.current.Pending != nil || e.recovering {
		err = e.rollback()
	}
	if e.ids.cancel != nil {
		e.ids.cancel()
	}
	e.pair.close()
	e.ids.stop()
	return errors.Join(err, e.routing.stop(), e.services.stop())
}
func (e *Engine) status() Reply {
	r := Reply{ListFailure: e.ids.updateFailedAt, RolledBack: e.lastRollback, Paused: e.pauseID != "", Managed: e.current.Managed, Revision: e.current.Revision, Backend: e.current.Backend, Now: e.now().UnixMilli(), Protected: e.ports}
	if k, ok := e.kernel.(*Kernel); ok {
		r.LiveLog = k.Packets.Ready()
		r.Allow = k.Panel.Allow
		r.Public = !k.Panel.Host.IsLoopback() || k.Panel.Proxy.IsValid()
	}
	if p := e.current.Pending; p != nil {
		r.Pending = p.Revision
		r.Deadline = e.current.Deadline
		r.Backend = p.Backend
	}
	return r
}
func (e *Engine) Handle(q Request) (Reply, error) {
	if q.Op == "diagnostic" || q.Diagnostic != nil {
		return e.diagnose(q)
	}
	// Conntrack uses its own lock and never reads transaction state. A slow
	// kernel dump must not block the rollback timer.
	if q.Op == "conntrack" {
		if q != (Request{Op: "conntrack"}) {
			return Reply{}, errors.New("unexpected conntrack arguments")
		}
		table := e.tracker.Read()
		return Reply{Connections: &table}, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.tick(); err != nil {
		return Reply{}, err
	}
	if e.pauseID != "" {
		switch q.Op {
		case "status", "access", "counters", "inventory", "live", "dashboard", "packets", "services", "ha", "multiwan", "shaping", "routing", "inspection", "protection":
			if q != (Request{Op: q.Op}) {
				return Reply{}, stale
			}
		default:
			return Reply{}, errors.New("Firewall 404 is paused. Use firewall404-safe to resume rules")
		}
	}
	if q.Op == "ha" {
		return e.haStatus(q)
	}
	if q.Op == "routing" {
		return e.routingStatus(q)
	}
	if q.Op == "inspection" || q.Op == "inspection/update" {
		return e.sensorRequest(q)
	}
	if q.Op == "shaping" {
		return e.shapingStatus(q)
	}
	if q.Op == "multiwan" {
		return e.wanStatus(q)
	}
	if q.WG != nil {
		return e.wgRequest(q)
	}
	if q.Feed != nil || q.Op == "protection" || q.Op == "protection/update" {
		return e.protectionRequest(q)
	}
	if e.zonesChanged(q.Config) {
		for _, p := range e.current.Managed.Uplinks {
			if p.Online && p.Profile.PPP() && q.Config.Zones != nil {
				for _, group := range q.Config.Zones.Groups {
					if group.Name != "WAN" && slices.Contains(group.Interfaces, p.Profile.Parent) {
						return Reply{}, occupied
					}
				}
			}
			if p.Online && !isWAN(q.Config.Zones, p.Profile.Device) {
				return Reply{}, errors.New("disconnect the WAN profile before changing its zone")
			}
		}
		return e.reviewZones(q)
	}
	if q.ZoneProof != "" {
		return Reply{}, errors.New("unexpected zone proof")
	}
	return e.dispatch(q)
}

func (e *Engine) dispatch(q Request) (Reply, error) {
	if q.Op == "dashboard" {
		if q != (Request{Op: q.Op}) {
			return Reply{}, stale
		}
		return Reply{IP: e.meter.read(), LiveLog: e.status().LiveLog}, nil
	}
	if q.Op == "uplinks" || q.Op == "ipstatus" {
		if q != (Request{Op: q.Op}) {
			return Reply{}, stale
		}
		return Reply{Uplinks: e.uplinkStatus(q.Op == "ipstatus")}, nil
	}
	if q.Op == "services" {
		if q != (Request{Op: "services"}) {
			return Reply{}, stale
		}
		return Reply{Services: e.services.status(e.now())}, nil
	}
	if q.Op == "packets" {
		if q != (Request{Op: "packets"}) {
			return Reply{}, errors.New("unexpected packet log arguments")
		}
		k, ok := e.kernel.(*Kernel)
		if !ok {
			return Reply{}, stale
		}
		report := k.Packets.Snapshot(e.now())
		return Reply{Packets: &report}, nil
	}
	if q.Network != nil {
		return e.planNetwork(q)
	}
	if q.Action != nil {
		if q.Op != "apply" || q.Config != nil || q.Base != e.current.Revision || q.Base == q.Next || !policy.Revision(q.Next) || e.current.Pending != nil {
			return Reply{}, errors.New("permintaan perubahan tidak valid")
		}
		t, err := e.prepare(*q.Action)
		if err != nil {
			return Reply{}, err
		}
		s := e.current.Snapshot
		s.Revision = q.Next
		return e.begin(s, t)
	}
	if q.Op == "access" && q.Config == nil && q.Base == "" && q.Next == "" {
		return Reply{Allow: e.status().Allow}, nil
	}
	if q.Op == "status" || q.Op == "inventory" || q.Op == "counters" || q.Op == "live" {
		if q.Base != "" || q.Next != "" || q.Config != nil {
			return Reply{}, errors.New("argumen baca tidak valid")
		}
		res := e.status()
		if q.Op == "inventory" {
			v, err := network.Read()
			if err != nil {
				return Reply{}, err
			}
			res.View = &v
		}
		if q.Op == "live" {
			k, ok := e.kernel.(*Kernel)
			if !ok {
				return Reply{}, stale
			}
			list, _, err := k.scanLive()
			if err != nil {
				return Reply{}, err
			}
			res.Chains = list
		}
		if q.Op == "counters" {
			if e.current.Pending != nil {
				return Reply{}, errors.New("counter ditunda sampai konfirmasi")
			}
			var c map[int64]Counter
			var err error
			if k, ok := e.kernel.(*Kernel); ok {
				c, res.Effective, err = k.counts(res.Backend)
			} else {
				c, err = e.kernel.Counters()
			}
			if err != nil {
				return Reply{}, err
			}
			res.Counters = c
		}
		return res, nil
	}
	if q.Base != e.current.Revision {
		return Reply{}, errors.New("revisi dasar tidak cocok")
	}
	switch q.Op {
	case "preview", "apply":
		if e.current.Pending != nil {
			return Reply{}, errors.New("transaksi menunggu konfirmasi")
		}
		if q.Config == nil || q.Next != "" || q.Config.Revision == q.Base {
			return Reply{}, errors.New("snapshot baru wajib berbeda")
		}
		s := *q.Config
		if err := s.Validate(); err != nil {
			return Reply{}, err
		}
		if e.zonesChanged(&s) {
			if err := checkZoneLinks(s.Zones, nil); err != nil {
				return Reply{}, err
			}
		}
		s.Rules = append([]policy.Rule{}, s.Rules...)
		if q.Op == "preview" {
			res := e.status()
			script, err := e.kernel.Install(s, res.Now, true)
			if err != nil {
				return Reply{}, err
			}
			res.Preview = script
			return res, nil
		}
		return e.begin(s, nil)
	case "confirm", "cancel":
		if q.Config != nil || e.current.Pending == nil || q.Next != e.current.Pending.Revision {
			return Reply{}, errors.New("revisi tertunda tidak cocok")
		}
		if q.Op == "cancel" {
			if err := e.rollback(); err != nil {
				return Reply{}, err
			}
		} else {
			if e.expired() {
				return Reply{}, errors.Join(errors.New("konfirmasi terlambat"), e.rollback())
			}
			stable := record{Snapshot: *e.current.Pending, Managed: e.current.Managed}
			if e.zonesChanged(e.current.Pending) {
				if stable.Zones.Cluster() != nil && !stable.Zones.Cluster().Equal(e.current.Zones.Cluster()) {
					if st := e.pair.status(); !st.Running || !st.WitnessOnline {
						return Reply{}, errors.New("wait for HA witness connectivity before confirmation")
					}
				}
				if stable.Zones.FRR() != nil && !stable.Zones.FRR().Equal(e.current.Zones.FRR()) {
					if err := e.routing.health(); err != nil {
						return Reply{}, errors.Join(err, e.rollback())
					}
				}
				if stable.Zones.IDS() != nil && !stable.Zones.IDS().Equal(e.current.Zones.IDS()) {
					ready, err := e.ids.health()
					if err != nil {
						return Reply{}, errors.Join(err, e.rollback())
					}
					if !ready {
						return Reply{}, errors.New("Suricata is starting. Check status and retry confirmation")
					}
				}
				if !slices.Equal(stable.Zones.Shapers(), e.current.Zones.Shapers()) {
					for _, s := range stable.Zones.Shapers() {
						if err := checkShaper(s); err != nil {
							return Reply{}, errors.Join(err, e.rollback())
						}
					}
				}
				if c := stable.Zones.WAN(); !c.Equal(e.current.Zones.WAN()) {
					if err := syncWAN(c, e.wan.selected, []*policy.MultiWAN{c}, false, true); err != nil {
						return Reply{}, errors.Join(err, e.rollback())
					}
				}
				if _, err := wgStats(stable.Zones); len(stable.Zones.Tunnels()) > 0 && err != nil {
					return Reply{}, errors.Join(err, e.rollback())
				}
				if stable.Zones.ServiceConfig() != nil {
					if err := e.services.check(); err != nil {
						return Reply{}, errors.Join(err, e.rollback())
					}
				}
				if err := checkZoneLinks(stable.Zones, nil); err != nil {
					return Reply{}, errors.Join(err, e.rollback())
				}
			}
			if t := e.current.Trial; t != nil {
				if err := e.verify(t); err != nil {
					return Reply{}, errors.Join(err, e.rollback())
				}
				if n := t.Network; n != nil {
					if n.Uplink != nil {
						stable.Managed.Uplinks = n.Uplink.saved(stable.Managed.Uplinks)
					} else {
						stable.Managed.Network = n.Plan.Saved
					}
					if n.Allow != "" {
						stable.Managed.Allow = n.Allow
					}
				}
				if t.Forward != nil {
					if t.Forward.Family == "ipv4" {
						stable.Managed.IPv4 = true
					} else {
						stable.Managed.IPv6 = true
					}
				}
			}
			if e.expired() {
				return Reply{}, errors.Join(errors.New("konfirmasi terlambat"), e.rollback())
			}
			if err := e.store.Save(stable); err != nil {
				return Reply{}, errors.Join(err, e.rollback())
			}
			if !stable.Zones.WAN().Equal(e.current.Zones.WAN()) {
				e.wan.save(true)
			}
			e.current = stable
			e.uplinks.ppp.prune(stable.Managed.Uplinks)
			e.pair.commit(stable.Snapshot)
			if k, ok := e.kernel.(*Kernel); ok && k.guard != nil {
				k.guard.prune(stable.Zones.Guard())
			}
		}
	default:
		return Reply{}, errors.New("operasi tidak dikenal")
	}
	return e.status(), nil
}
