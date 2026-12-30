package firewall

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"firewall404/internal/policy"
)

const sensorTable = "inet firewall404_ips"
const sensorTag = "fw404-ips-v1"

func inline(c *policy.Inspection) bool { return c != nil && c.Failure != "" }

// A separate forward hook lets the base firewall finish first. A userspace
// ACCEPT verdict must never skip a later rule in a Firewall 404 chain.
func sensorScript(inv inventory, c *policy.Inspection) (string, error) {
	var b strings.Builder
	if items := inv[sensorTable]; len(items) > 0 {
		var handle uint64
		owned, clean := false, true
		for _, it := range items {
			switch it.kind {
			case "table":
				handle = it.Handle
			case "chain":
				clean = clean && it.Name == "inspect"
			case "rule":
				if it.Comment == sensorTag {
					owned = true
				} else {
					clean = false
				}
			default:
				clean = false
			}
		}
		if !owned && !inline(c) {
			return "", nil
		}
		if !owned || !clean || handle == 0 {
			return "", foreign(sensorTable)
		}
		fmt.Fprintf(&b, "delete table inet handle %d\n", handle)
	}
	if !inline(c) {
		return b.String(), nil
	}
	fmt.Fprintf(&b, "create table %s\ncreate chain %s inspect { type filter hook forward priority 50; policy accept; }\n", sensorTable, sensorTable)
	suffix := ""
	if c.Failure == "open" {
		suffix = " bypass"
	}
	for _, s := range c.Sensors {
		if s.Mode != "ips" {
			continue
		}
		for _, d := range []string{"iifname", "oifname"} {
			fmt.Fprintf(&b, "add rule %s inspect %s %q counter queue num 4040%s comment %q\n", sensorTable, d, s.Device, suffix, sensorTag)
		}
	}
	return b.String(), nil
}

func (e *Engine) queue(c *policy.Inspection, preview bool) error {
	k, ok := e.kernel.(*Kernel)
	if !ok {
		return errors.New("missing kernel driver")
	}
	inv, err := k.read()
	if err != nil {
		return err
	}
	script, err := sensorScript(inv, c)
	if err != nil || script == "" {
		return err
	}
	if _, err = k.Run(script, "-c", "-f", "-"); err != nil || preview {
		return err
	}
	inv, err = k.read()
	if err != nil {
		return err
	}
	again, err := sensorScript(inv, c)
	if err != nil || again != script {
		return errors.New("IPS table changed during validation")
	}
	_, err = k.Run(script, "-f", "-")
	return err
}

func queueBusy() bool {
	data, _ := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	for _, row := range strings.Split(string(data), "\n") {
		if f := strings.Fields(row); len(f) > 0 && f[0] == "4040" {
			return true
		}
	}
	return false
}
