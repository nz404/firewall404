package firewall

import (
	"fmt"
	"hash/crc32"
	"slices"
	"strconv"
	"strings"

	"firewall404/internal/policy"
)

const wanTable = "inet firewall404_wan"
const wanOwner = "fw404-wan-v1"

// Stable across changes of preference and list order. Only set empty marks.
func wanMark(dev string) uint32 { return 0x40400000 | crc32.ChecksumIEEE([]byte(dev))&0xfffff }

func wanScript(inv inventory, z *policy.ZoneConfig) (string, error) {
	m := z.WAN()
	var b strings.Builder
	line := func(f string, args ...any) { fmt.Fprintf(&b, f+"\n", args...) }
	if items := inv[wanTable]; len(items) > 0 {
		var handle uint64
		owned, clean := false, true
		for _, it := range items {
			switch it.kind {
			case "table":
				handle = it.Handle
			case "chain":
				if !slices.Contains([]string{"incoming", "local_reply", "pin", "nat"}, it.Name) {
					clean = false
				}
			case "rule":
				if it.Comment == wanOwner {
					owned = true
				} else {
					clean = false
				}
			default:
				clean = false
			}
		}
		if !owned && m == nil {
			return "", nil
		}
		if !owned || !clean || handle == 0 {
			return "", foreign(wanTable)
		}
		line("delete table inet handle %d", handle)
	}
	if m == nil {
		return b.String(), nil
	}
	line("create table %s", wanTable)
	for _, def := range []string{"incoming { type filter hook prerouting priority -150; policy accept; }", "local_reply { type route hook output priority -150; policy accept; }", "pin { type filter hook postrouting priority 90; policy accept; }"} {
		line("create chain %s %s", wanTable, def)
	}
	if m.NAT {
		line("create chain %s nat { type nat hook postrouting priority 110; policy accept; }", wanTable)
	}
	rule := func(chain, expr string) { line("add rule %s %s %s comment %q", wanTable, chain, expr, wanOwner) }
	var internal []string
	for _, g := range z.Groups {
		if g.Name == "WAN" {
			continue
		}
		for _, dev := range g.Interfaces {
			internal = append(internal, strconv.Quote(dev))
		}
	}
	marks := map[uint32]string{}
	for _, l := range m.Links {
		mark := wanMark(l.Device)
		if prev := marks[mark]; prev != "" && prev != l.Device {
			return "", fmt.Errorf("WAN mark collision between %s and %s", prev, l.Device)
		}
		marks[mark] = l.Device
		family := fmt.Sprintf("meta nfproto ipv%d ", l.Family())
		dev := strconv.Quote(l.Device)
		tag := fmt.Sprintf("0x%x", mark)
		// An inbound connection (including DNAT) is tagged before destination
		// translation. The tag is restored only for packets going back out.
		rule("incoming", family+"iifname "+dev+" ct direction original ct state new meta mark 0 ct mark 0 ct mark set "+tag)
		restore := family + "ct mark " + tag + " meta mark 0 meta mark set " + tag
		rule("incoming", "iifname != "+dev+" "+restore)
		rule("local_reply", restore)
		rule("pin", family+"oifname "+dev+" ct direction original ct state new meta mark 0 ct mark 0 ct mark set "+tag)
		if m.NAT && l.Family() == 4 && len(internal) > 0 {
			rule("nat", family+"iifname { "+strings.Join(internal, ", ")+" } oifname "+dev+" counter masquerade")
		}
	}
	return b.String(), nil
}
