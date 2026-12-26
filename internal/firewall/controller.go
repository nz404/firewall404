package firewall

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"firewall404/internal/network"
	"firewall404/internal/policy"
)

const Timeout = 120 * time.Second

type Request struct {
	Network *network.Change  `json:"network,omitempty"`
	Action  *Action          `json:"action,omitempty"`
	Op      string           `json:"op"`
	Base    string           `json:"base,omitempty"`
	Next    string           `json:"next,omitempty"`
	Config  *policy.Snapshot `json:"config,omitempty"`
}
type Reply struct {
	Allow     string            `json:"allow,omitempty"`
	Public    bool              `json:"public,omitempty"`
	Proof     string            `json:"proof,omitempty"`
	View      *network.View     `json:"view,omitempty"`
	Revision  string            `json:"revision,omitempty"`
	Pending   string            `json:"pending,omitempty"`
	Deadline  int64             `json:"deadline,omitempty"`
	Now       int64             `json:"now,omitempty"`
	Backend   string            `json:"backend,omitempty"`
	Protected []int             `json:"protectedPorts,omitempty"`
	Preview   string            `json:"preview,omitempty"`
	Counters  map[int64]Counter `json:"counters,omitempty"`
	Managed   preferences       `json:"managed"`
	Chains    []LiveChain       `json:"chains,omitempty"`
	Effective string            `json:"effective,omitempty"`
	Error     string            `json:"error,omitempty"`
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
	proc       procFS
	mu         sync.Mutex
	store      journal
	kernel     driver
	ports      []int
	now        func() time.Time
	current    record
	deadline   time.Time
	active     []int64
	recovering bool
}

func New(path string, k *Kernel) (*Engine, error) {
	e := &Engine{proc: "/proc", store: disk(path), kernel: k, ports: slices.Clone(k.Ports), now: time.Now}
	return e, e.start()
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
	ms := e.now().UnixMilli()
	if _, err := e.kernel.Install(s, ms, false); err != nil {
		return err
	}
	e.active = activeIDs(s, ms)
	return nil
}
func (e *Engine) start() error {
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
	if err = e.proc.reapply(r.Managed); err != nil {
		return err
	}
	e.current = record{Snapshot: r.Snapshot, Managed: r.Managed}
	if r.Pending != nil || r.Deadline != 0 || r.Trial != nil {
		return e.store.Save(e.current)
	}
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
	if err := e.store.Save(stable); err != nil {
		return fmt.Errorf("pemulihan jurnal tertunda: %w", err)
	}
	e.current = stable
	e.recovering = false
	return nil
}
func (e *Engine) tick() error {
	if e.recovering || e.expired() {
		return e.rollback()
	}
	s := e.current.Snapshot
	if e.current.Pending != nil {
		s = *e.current.Pending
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
	return e.tick()
}
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.current.Pending != nil || e.recovering {
		return e.rollback()
	}
	return nil
}
func (e *Engine) status() Reply {
	r := Reply{Managed: e.current.Managed, Revision: e.current.Revision, Backend: e.current.Backend, Now: e.now().UnixMilli(), Protected: e.ports}
	if k, ok := e.kernel.(*Kernel); ok {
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
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.tick(); err != nil {
		return Reply{}, err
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
			if t := e.current.Trial; t != nil {
				if err := e.verify(t); err != nil {
					return Reply{}, errors.Join(err, e.rollback())
				}
				if n := t.Network; n != nil {
					stable.Managed.Network = n.Plan.Saved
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
				if e.expired() {
					return Reply{}, errors.Join(errors.New("konfirmasi terlambat"), e.rollback())
				}
			}
			if err := e.store.Save(stable); err != nil {
				return Reply{}, errors.Join(err, e.rollback())
			}
			e.current = stable
		}
	default:
		return Reply{}, errors.New("operasi tidak dikenal")
	}
	return e.status(), nil
}
