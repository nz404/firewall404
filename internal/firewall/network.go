package firewall

import (
	"encoding/json"
	"errors"
	"slices"

	"firewall404/internal/network"
	"firewall404/internal/panel"
)

type networkTrial struct {
	Plan    network.Plan
	Allow   string
	Install bool
}

func (e *Engine) planNetwork(q Request) (Reply, error) {
	c := *q.Network
	if q.Action != nil || q.Config == nil || q.Next != "" || q.Base != e.current.Revision || q.Base == q.Config.Revision || e.current.Pending != nil || (q.Op != "preview" && q.Op != "apply") {
		return Reply{}, errors.New("stale network proposal")
	}
	if err := q.Config.Validate(); err != nil {
		return Reply{}, err
	}
	k, ok := e.kernel.(*Kernel)
	if !ok {
		return Reply{}, stale
	}
	if !c.Replace && (q.Config.Backend != e.current.Backend || !slices.Equal(q.Config.Rules, e.current.Rules)) {
		return Reply{}, errors.New("unexpected simultaneous firewall change")
	}
	if c.Allow != "" {
		if !panel.Allows(c.Allow, c.Client) {
			return Reply{}, errors.New("invalid allowlist or current client excluded")
		}
	} else if !c.Replace && len(c.Steps) == 0 {
		return Reply{}, errors.New("empty network change")
	}
	var v network.View
	var err error
	if len(c.Steps) > 0 || c.Replace {
		v, err = network.Read()
		if err != nil {
			return Reply{}, err
		}
	}
	plan, err := network.Prepare(v, e.current.Managed.Network, c)
	if err != nil {
		return Reply{}, err
	}
	// Both previews and applies have a fresh random next revision. Bind the
	// proof to everything else, including the base and the restored firewall.
	snapshot := *q.Config
	snapshot.Revision = q.Base
	proof := plan.Digest(c, snapshot)
	n := &networkTrial{Plan: plan, Allow: c.Allow, Install: c.Allow != "" || c.Replace}
	if q.Op == "preview" {
		res := e.status()
		data, _ := json.MarshalIndent(struct {
			Changes   []network.Step
			Allowlist string
			External  []string
		}{plan.Apply, c.Allow, plan.Warnings}, "", "  ")
		res.Preview = string(data)
		for _, step := range plan.Apply {
			if step.Kind == "link" {
				state := "down"
				if step.Up {
					state = "up"
				}
				res.Preview += "\n" + step.Name + " → " + state
			}
		}
		res.Proof = proof
		if n.Install {
			preview := *k
			if c.Allow != "" {
				preview.Panel.Allow = c.Allow
			}
			script, err := preview.Install(*q.Config, res.Now, true)
			if err != nil {
				return Reply{}, err
			}
			res.Preview += "\n" + script
		}
		return res, nil
	}
	if proof != c.Proof {
		return Reply{}, errors.New("preview expired")
	}
	boot, err := e.proc.boot()
	if err != nil {
		return Reply{}, err
	}
	return e.begin(*q.Config, &trial{Boot: boot, Network: n})
}

func (e *Engine) setAccess(r record) {
	if k, ok := e.kernel.(*Kernel); ok {
		if r.Managed.Generation == k.Panel.Generation && r.Managed.Allow != "" {
			k.Panel.Allow = r.Managed.Allow
		}
	}
}

func (e *Engine) changeNetwork(n *networkTrial, undo bool) error {
	k, ok := e.kernel.(*Kernel)
	if !ok {
		return stale
	}
	if undo {
		err := network.Run(n.Plan.Undo, true)
		if n.Install {
			e.setAccess(e.current)
			err = errors.Join(err, e.install(e.current.Snapshot))
		}
		return err
	}
	if n.Install {
		if n.Allow != "" {
			k.Panel.Allow = n.Allow
		}
		if err := e.install(*e.current.Pending); err != nil {
			return err
		}
	}
	return network.Run(n.Plan.Apply, false)
}
