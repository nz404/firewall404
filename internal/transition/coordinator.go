// Package transition runs on the unprivileged side. The daemon never opens a
// web-owned SQLite file. Commit the intent before RPC and recover by revision,
// not by assuming that a timeout means the kernel transaction failed.
package transition

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"

	"firewall404/internal/firewall"
	"firewall404/internal/network"
	"firewall404/internal/policy"
)

const intentKey = "firewall404_intent"

type Client interface {
	Call(firewall.Request) (firewall.Reply, error)
}
type Draft struct {
	Base   string          `json:"base"`
	Config policy.Snapshot `json:"config"`
	Data   json.RawMessage `json:"data"`
}

// Persist must be deterministic and make only transactional SQL writes. Data
// contains the UI fields (including disabled rules) needed for a full replay.
type Persist func(*sql.Tx, Draft) error

// Pending reads the UI payload in the same SQLite snapshot as the web request.
func Pending(tx *sql.Tx) (Draft, error) {
	var d Draft
	var raw string
	if err := tx.QueryRow("SELECT value FROM meta WHERE key=?", intentKey).Scan(&raw); err != nil {
		return d, err
	}
	err := json.Unmarshal([]byte(raw), &d)
	return d, err
}

type Coordinator struct {
	mu      sync.Mutex
	db      *sql.DB
	client  Client
	persist Persist
	discard func(*sql.Tx, Draft, firewall.Reply) error
	commit  func(*sql.Tx, Draft, firewall.Reply) error
}

func New(db *sql.DB, client Client, persist Persist) *Coordinator {
	return &Coordinator{db: db, client: client, persist: persist}
}

// OnCommit runs once in the confirmed transaction, including crash recovery.
func (c *Coordinator) OnCommit(fn func(*sql.Tx, Draft, firewall.Reply) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.commit = fn
}

// OnDiscard registers a transactional audit hook for uncommitted proposals.
// A lost RPC reply, timeout and explicit cancellation all reconcile here.
func (c *Coordinator) OnDiscard(fn func(*sql.Tx, Draft, firewall.Reply) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.discard = fn
}

func (c *Coordinator) state() (string, *Draft, error) {
	var rev string
	if err := c.db.QueryRow("SELECT value FROM meta WHERE key='fw_revision'").Scan(&rev); err != nil {
		return "", nil, err
	}
	var b string
	err := c.db.QueryRow("SELECT value FROM meta WHERE key=?", intentKey).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return rev, nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	var d Draft
	if err = json.Unmarshal([]byte(b), &d); err != nil {
		return "", nil, err
	}
	if d.Base != rev || d.Config.Revision == rev || d.Config.Validate() != nil {
		return "", nil, errors.New("intent SQLite tidak valid")
	}
	return rev, &d, nil
}
func (c *Coordinator) reconcile() (firewall.Reply, error) {
	rev, d, err := c.state()
	if err != nil {
		return firewall.Reply{}, err
	}
	status, err := c.client.Call(firewall.Request{Op: "status"})
	if err != nil {
		return status, err
	}
	mismatch := errors.New("revisi daemon dan SQLite berbeda, hentikan mutasi")
	if d == nil {
		if status.Revision != rev || status.Pending != "" {
			return status, mismatch
		}
		return status, nil
	}
	if status.Pending != "" {
		if status.Pending != d.Config.Revision || status.Revision != rev {
			return status, mismatch
		}
		return status, nil
	}
	tx, err := c.db.Begin()
	if err != nil {
		return status, err
	}
	defer tx.Rollback()
	switch status.Revision {
	case d.Config.Revision:
		if err = c.persist(tx, *d); err != nil {
			return status, err
		}
		if c.commit != nil {
			if err = c.commit(tx, *d, status); err != nil {
				return status, err
			}
		}
		result, err := tx.Exec("UPDATE meta SET value=? WHERE key='fw_revision' AND value=?", status.Revision, rev)
		if err != nil {
			return status, err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return status, mismatch
		}
	case rev: // Rejected, cancelled or rolled back. Stable rows are untouched.
		if c.discard != nil {
			if err = c.discard(tx, *d, status); err != nil {
				return status, err
			}
		}
	default:
		return status, mismatch
	}
	if _, err = tx.Exec("DELETE FROM meta WHERE key=?", intentKey); err != nil {
		return status, err
	}
	return status, tx.Commit()
}
func (c *Coordinator) Sync() (firewall.Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reconcile()
}
func (c *Coordinator) Apply(base, backend string, rules []policy.Rule, data json.RawMessage) (firewall.Reply, error) {
	return c.ApplySnapshot(base, policy.Snapshot{Format: 1, Backend: backend, Rules: rules}, data, nil, nil, "")
}

// ApplySnapshot reserves the same durable revision for a standalone kernel
// operation. The daemon takes its managed snapshot from its own journal.
func (c *Coordinator) ApplySnapshot(base string, snap policy.Snapshot, data json.RawMessage, action *firewall.Action, change *network.Change, zoneProof string) (firewall.Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	status, err := c.reconcile()
	if err != nil {
		return status, err
	}
	if status.Pending != "" || status.Revision != base {
		return status, errors.New("revisi usang atau sedang menunggu konfirmasi")
	}
	if c.persist == nil || !json.Valid(data) || len(data) > 32<<20 {
		return status, errors.New("data transaksi tidak valid")
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return status, err
	}
	snap.Revision = hex.EncodeToString(nonce[:])
	d := Draft{base, snap, data}
	if err = d.Config.Validate(); err != nil {
		return status, err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return status, err
	}
	// Preflight constraints in SQLite before asking root to change the firewall.
	tx, err := c.db.Begin()
	if err != nil {
		return status, err
	}
	err = c.persist(tx, d)
	if e := tx.Rollback(); err != nil || e != nil {
		return status, errors.Join(err, e)
	}
	if _, err = c.db.Exec("INSERT INTO meta(key,value) VALUES(?,?)", intentKey, string(b)); err != nil {
		return status, err
	}
	request := firewall.Request{Op: "apply", Base: base, Config: &d.Config, Network: change, ZoneProof: zoneProof}
	if action != nil {
		request = firewall.Request{Op: "apply", Base: base, Next: d.Config.Revision, Action: action}
	}
	res, err := c.client.Call(request)
	if err != nil {
		return res, err
	} // A lost reply leaves a recoverable intent.
	if res.Pending != d.Config.Revision || res.Revision != base || res.Deadline <= 0 {
		return res, errors.New("respons apply tidak cocok")
	}
	return res, nil
}
func (c *Coordinator) Settle(next string, confirm bool) (firewall.Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.reconcile()
	if err != nil {
		return s, err
	}
	if next == "" || s.Pending != next {
		return s, errors.New("tidak ada transaksi ini")
	}
	op := "cancel"
	if confirm {
		op = "confirm"
	}
	if _, err = c.client.Call(firewall.Request{Op: op, Base: s.Revision, Next: next}); err != nil {
		return s, err
	}
	return c.reconcile()
}
