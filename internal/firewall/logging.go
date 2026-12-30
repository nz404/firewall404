package firewall

import (
	"fmt"
	"strconv"
	"strings"

	"firewall404/internal/identity"
	"firewall404/internal/packetlog"
	"firewall404/internal/policy"
)

type logMode struct{ live bool }

func (k *Kernel) logging() logMode {
	return logMode{live: k.Packets.Ready()}
}

// The logging statement never supplies the verdict. Exhausting a log rate
// bucket must not cause a packet to fall through to a different action.
func liveLog(rule, action string) string {
	return fmt.Sprintf(`limit rate 5/second burst 5 packets log prefix "FW404-%s-%s" group %d snaplen %d queue-threshold 1`, rule, action, packetlog.Group, packetlog.Snaplen)
}

const overPrefix = "FW404_OVER_"

func overName(id int64) string { return overPrefix + strconv.FormatInt(id, 10) }

func overChain(name string) bool {
	suffix, ok := strings.CutPrefix(name, overPrefix)
	n, err := strconv.ParseInt(suffix, 10, 64)
	return ok && err == nil && n > 0 && overName(n) == name
}

// Evaluate each stateful limit once. An over-limit packet jumps to its own
// bounded logger and unconditional drop, retaining the original rule counter.
func (mode logMode) limitChains(b *strings.Builder, key, family string, s policy.Snapshot, now int64) {
	if !mode.live {
		return
	}
	for _, r := range s.Rules {
		if r.Logging == policy.LogOff || r.Connections == 0 && r.Rate == 0 || !r.HasFamily(family == "ip6") || !r.Active(now) {
			continue
		}
		name := overName(r.ID)
		fmt.Fprintf(b, "create chain %s %s\n", key, name)
		render(b, key, name, []line{{"counter", 0}, {liveLog(strconv.FormatInt(r.ID, 10), "drop"), 0}, {"drop", 0}})
	}
}

// Only remove helper chains referenced by our own, verified filter chains.
// An unrelated reference will make the atomic nft delete fail.
func (inv inventory) removeLimitChains(family string) (string, error) {
	key := family + " filter"
	names := map[string]bool{}
	for _, e := range inv[key] {
		if e.kind == "rule" && (e.Chain == identity.Input || e.Chain == identity.Forward) && owned(e.Comment, identity.Marker) {
			if id, err := strconv.ParseInt(strings.TrimPrefix(e.Comment, identity.Marker+"-"), 10, 64); err == nil && targets(e.object, overName(id)) {
				names[overName(id)] = true
			}
		}
	}
	var rules, chains strings.Builder
	for _, e := range inv[key] {
		if e.kind == "chain" && names[e.Name] {
			if e.Hook != "" || e.Comment != "" {
				return "", foreign(key)
			}
			fmt.Fprintf(&chains, "delete chain %s %s\n", key, e.Name)
		}
		if e.kind == "rule" && names[e.Chain] {
			if e.Comment != identity.Marker || e.Handle == 0 {
				return "", foreign(key)
			}
			fmt.Fprintf(&rules, "delete rule %s %s handle %d\n", key, e.Chain, e.Handle)
		}
	}
	return rules.String() + chains.String(), nil
}
