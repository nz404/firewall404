package firewall

import (
	"errors"

	"firewall404/internal/network"
	"firewall404/internal/policy"
)

// An independent operation shares the same exclusive confirmation slot and
// revision protocol. It cannot smuggle in a concurrent managed rule change.
type Action struct {
	Edit    *Edit  `json:"edit,omitempty"`
	Forward string `json:"forward,omitempty"`
}
type trial struct {
	Network *networkTrial `json:"network,omitempty"`
	Boot    string
	Rule    *replacement `json:"rule,omitempty"`
	Forward *forwarding  `json:"forward,omitempty"`
}

func (e *Engine) prepare(a Action) (*trial, error) {
	if (a.Edit != nil) == (a.Forward != "") {
		return nil, errors.New("pilih satu operasi")
	}
	boot, err := e.proc.boot()
	if err != nil {
		return nil, err
	}
	t := &trial{Boot: boot}
	if a.Edit != nil {
		k, ok := e.kernel.(*Kernel)
		if !ok {
			return nil, stale
		}
		t.Rule, err = k.planEdit(*a.Edit)
	} else {
		t.Forward, err = e.proc.capture(a.Forward)
	}
	return t, err
}

func (e *Engine) change(t *trial, undo bool) error {
	if t.Network == nil && (t.Rule != nil) == (t.Forward != nil) {
		return errors.New("jurnal perubahan tidak valid")
	}
	boot, err := e.proc.boot()
	if err != nil {
		return err
	}
	// Handles and transient sysctls belong to a single kernel boot.
	if t.Boot != boot {
		if undo {
			return nil
		}
		return stale
	}
	if t.Network != nil {
		return e.changeNetwork(t.Network, undo)
	}
	if t.Rule != nil {
		k, ok := e.kernel.(*Kernel)
		if !ok {
			return stale
		}
		return k.replace(*t.Rule, undo)
	}
	if undo {
		return e.proc.restore(t.Forward)
	}
	return e.proc.enable(t.Forward)
}

func (e *Engine) verify(t *trial) error {
	if t.Network != nil {
		if u := t.Network.Uplink; u != nil {
			return e.verifyUplink(u.After)
		}
		return network.Verify(t.Network.Plan.Apply)
	}
	if t.Rule != nil {
		k, ok := e.kernel.(*Kernel)
		if !ok {
			return stale
		}
		_, eligible, err := k.scanLive()
		if err != nil {
			return err
		}
		if _, ok := eligible[t.Rule.After.key()]; !ok {
			return stale
		}
		return nil
	}
	v, err := e.proc.get(t.Forward.Family, "all", "forwarding")
	if err != nil || v != 1 {
		return errors.New("forwarding berubah")
	}
	return nil
}

func (e *Engine) begin(s policy.Snapshot, t *trial) (Reply, error) {
	until := e.now().Add(Timeout)
	next := record{Snapshot: e.current.Snapshot, Managed: e.current.Managed, Pending: &s, Deadline: until.UnixMilli(), Trial: t}
	if err := e.store.Save(next); err != nil {
		return Reply{}, err
	}
	e.current = next
	e.deadline = until
	e.pair.trial()
	var err error
	if t == nil {
		err = e.install(s)
	} else {
		// DHCP runs asynchronously. Verify its lease during confirmation.
		if err = e.change(t, false); err == nil && (t.Network == nil || t.Network.Uplink == nil) {
			err = e.verify(t)
		}
	}
	if err == nil && e.zonesChanged(&s) {
		err = e.services.start(s.Zones.ServiceConfig())
		if err == nil && !s.Zones.Cluster().Equal(e.current.Zones.Cluster()) {
			err = e.pair.set(s)
		}
		if err == nil && !s.Zones.FRR().Equal(e.current.Zones.FRR()) {
			err = e.routing.set(s.Zones.FRR())
		}
		if err == nil && !s.Zones.IDS().Equal(e.current.Zones.IDS()) {
			err = e.setInspection(s.Zones.IDS())
		}
	}
	if err != nil {
		return Reply{}, errors.Join(err, e.rollback())
	}
	if e.expired() {
		return Reply{}, errors.Join(errors.New("waktu apply habis"), e.rollback())
	}
	return e.status(), nil
}
