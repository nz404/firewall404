package firewall

import (
	"crypto/rand"
	"errors"
	"log"
	"time"

	"firewall404/internal/policy"
)

// Console is reached only through the root peer credential branch. A pause
// never alters the journal. Boot always installs the confirmed snapshot.
func (e *Engine) Console(q Request) (Reply, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if q != (Request{Op: q.Op, Next: q.Next}) || q.Next != "" && q.Op != "safe/keep" && q.Op != "safe/cancel" {
		return Reply{}, stale
	}
	if e.current.Pending != nil || e.recovering {
		return Reply{}, errors.New("resolve the pending transaction first")
	}
	if e.pauseID != "" && !e.pauseUntil.IsZero() && !e.now().Before(e.pauseUntil) {
		if err := e.resumeRules(); err != nil {
			return Reply{}, err
		}
	}
	switch q.Op {
	case "safe/pause":
		if e.pauseID != "" {
			return Reply{}, errors.New("already paused")
		}
		k, ok := e.kernel.(*Kernel)
		if !ok {
			return Reply{}, stale
		}
		// Retain anti-lockout and the current panel/proxy restrictions.
		s := e.current.Snapshot
		s.Rules = []policy.Rule{}
		s.Zones = nil
		e.pauseID = rand.Text()
		e.pauseUntil = e.now().Add(Timeout)
		if _, err := k.installBatch(s, e.now().UnixMilli(), false, true); err != nil {
			var unknown batchResultUnknown
			if !errors.As(err, &unknown) {
				e.pauseID = ""
				e.pauseUntil = time.Time{}
				return Reply{}, err
			}
			// The kernel may have committed just before a lost reply.
			e.pauseUntil = e.now()
			return Reply{}, errors.Join(err, e.resumeRules())
		}
		e.pair.trial()
		log.Print("root console paused managed rules for 120 seconds")
		return Reply{Paused: true, Proof: e.pauseID, Deadline: e.pauseUntil.UnixMilli(), Now: e.now().UnixMilli()}, nil
	case "safe/keep", "safe/cancel":
		if q.Next == "" || q.Next != e.pauseID || e.pauseUntil.IsZero() {
			return Reply{}, stale
		}
		if q.Op == "safe/keep" {
			e.pauseUntil = time.Time{}
			log.Print("root console confirmed rule pause until resume or daemon restart")
			return Reply{Paused: true}, nil
		}
		return Reply{}, e.resumeRules()
	case "safe/resume":
		if e.pauseID == "" {
			return Reply{}, errors.New("managed rules are not paused")
		}
		return Reply{}, e.resumeRules()
	default:
		return Reply{}, errors.New("invalid console operation")
	}
}

func (e *Engine) resumeRules() error {
	k, ok := e.kernel.(*Kernel)
	if !ok {
		return stale
	}
	now := e.now().UnixMilli()
	if _, err := k.installBatch(e.current.Snapshot, now, false, true); err != nil {
		return err
	}
	e.active = activeIDs(e.current.Snapshot, now)
	e.pair.commit(e.current.Snapshot)
	e.pauseID = ""
	e.pauseUntil = time.Time{}
	log.Print("Firewall 404 managed rules resumed")
	return nil
}
