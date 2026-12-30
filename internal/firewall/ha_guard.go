package firewall

import (
	"errors"
	"fmt"
	"strings"

	"firewall404/internal/policy"
)

const pairTable = "inet firewall404_ha"
const pairOwner = "fw404-ha-v1"

// Do not trust a source IP by itself. In particular, a route change must
// never send conntrack updates out of a physical interface in plaintext.
func pairScript(inv inventory, h *policy.HA) (string, error) {
	var b strings.Builder
	if items := inv[pairTable]; len(items) > 0 {
		var handle uint64
		owned, clean := false, true
		for _, it := range items {
			switch it.kind {
			case "table":
				handle = it.Handle
			case "chain":
				clean = clean && (it.Name == "input" || it.Name == "output")
			case "rule":
				if it.Comment == pairOwner {
					owned = true
				} else {
					clean = false
				}
			default:
				clean = false
			}
		}
		if !owned && h == nil {
			return "", nil
		}
		if !owned || !clean || handle == 0 {
			return "", foreign(pairTable)
		}
		fmt.Fprintf(&b, "delete table inet handle %d\n", handle)
	}
	if h == nil {
		return b.String(), nil
	}
	fmt.Fprintf(&b, "create table %s\n", pairTable)
	for _, hook := range []string{"input", "output"} {
		fmt.Fprintf(&b, "create chain %s %s { type filter hook %s priority -170; policy accept; }\n", pairTable, hook, hook)
	}
	for _, match := range []string{"udp dport 3780", "ip protocol 112", "tcp dport 44045"} {
		fmt.Fprintf(&b, "add rule %s input ip daddr %s %s iifname != %q drop comment %q\n", pairTable, h.Local, match, h.Link, pairOwner)
		fmt.Fprintf(&b, "add rule %s input ip daddr %s %s ip saddr != %s drop comment %q\n", pairTable, h.Local, match, h.Peer, pairOwner)
	}
	fmt.Fprintf(&b, "add rule %s output ip saddr %s ip daddr { %s, %s } oifname != %q drop comment %q\n", pairTable, h.Local, h.Peer, h.Witness, h.Link, pairOwner)
	return b.String(), nil
}

func pairGuard(h *policy.HA, preview bool) error {
	k := NewKernel(nil)
	inv, err := k.read()
	if err != nil {
		return err
	}
	script, err := pairScript(inv, h)
	if err != nil || script == "" {
		return err
	}
	if _, err = k.Run(script, "-c", "-f", "-"); err != nil || preview {
		return err
	}
	now, err := k.read()
	if err != nil {
		return err
	}
	again, err := pairScript(now, h)
	if err != nil || again != script {
		return errors.New("HA table changed during validation")
	}
	_, err = k.Run(script, "-f", "-")
	return err
}
