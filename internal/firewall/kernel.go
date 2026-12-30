package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"firewall404/internal/identity"
	"firewall404/internal/packetlog"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

type limited struct {
	buf       bytes.Buffer
	remaining int
}

func (w *limited) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		return 0, errors.New("output nft melebihi batas")
	}
	w.remaining -= len(p)
	return w.buf.Write(p)
}

// The executable, argv and environment are fixed by the daemon. No shell,
// PATH lookup, user configuration files or raw scripts from the socket.
func nft(input string, args ...string) ([]byte, error) {
	return runProgram("/usr/sbin/nft", input, args...)
}
func runProgram(binary, input string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	stdout, stderr := limited{remaining: 32 << 20}, limited{remaining: 64 << 10}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Stdin = strings.NewReader(input)
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		if len(msg) > 600 {
			msg = msg[:600]
		}
		return nil, fmt.Errorf("nft: %w %s", err, msg)
	}
	return stdout.buf.Bytes(), nil
}

type Kernel struct {
	guard   *protection
	Packets *packetlog.Feed
	Panel   panel.Config
	Ports   []int
	Run     func(string, ...string) ([]byte, error)
}

func NewKernel(ports []int) *Kernel { return &Kernel{Ports: ports, Run: nft} }

func (k *Kernel) read() (inventory, error) {
	b, err := k.Run("", "-j", "-a", "-n", "list", "ruleset")
	if err != nil {
		return nil, err
	}
	inv, err := inspect(b)
	if err != nil {
		return nil, err
	}
	err = inv.resolveLegacyComments(func(family, table string) ([]byte, error) {
		binary := "/usr/sbin/iptables-nft-save"
		if family == "ip6" {
			binary = "/usr/sbin/ip6tables-nft-save"
		}
		return runProgram(binary, "", "-t", table)
	})
	return inv, err
}
func (k *Kernel) Install(s policy.Snapshot, now int64, preview bool) (string, error) {
	return k.installBatch(s, now, preview, false)
}

type batchResultUnknown struct{ error }

// Console transitions switch the IPS hook in the same transaction as
// the managed filter, NAT, zone, IP, country and WAN policies.
func (k *Kernel) installBatch(s policy.Snapshot, now int64, preview, withIPS bool) (string, error) {
	inv, err := k.read()
	if err != nil {
		return "", err
	}
	if k.guard != nil && !preview {
		k.guard.load(s.Zones.Guard())
	}
	mode := k.logging()
	build := func(v inventory) (string, error) {
		main, err := mode.build(v, s, k.Ports, now, k.Panel)
		if err != nil {
			return "", err
		}
		guard, err := k.guardScript(v, s.Zones)
		if err != nil {
			return "", err
		}
		geo, err := k.geoScript(v, s.Zones)
		if err != nil {
			return "", err
		}
		wan, err := wanScript(v, s.Zones)
		if err != nil {
			return "", err
		}
		var ips string
		if withIPS {
			ips, err = sensorScript(v, s.Zones.IDS())
		}
		return main + guard + geo + wan + ips, err
	}
	script, err := build(inv)
	if err != nil || script == "" {
		return "", err
	}
	if _, err = k.Run(script, "-c", "-f", "-"); err != nil {
		return "", err
	}
	if preview {
		return geoPreview(script, s.Zones.Geo()), nil
	}
	// Refuse stale handles if another manager changed our objects during validation.
	current, err := k.read()
	if err != nil {
		return "", err
	}
	again, err := build(current)
	if err != nil {
		return "", err
	}
	if again != script {
		return "", errors.New("firewall berubah selama pemeriksaan")
	}
	_, err = k.Run(script, "-f", "-")
	if err != nil && withIPS {
		return "", batchResultUnknown{err}
	}
	if err == nil {
		k.collectProtection(current)
	}
	return "", err
}
func (k *Kernel) Counters() (map[int64]Counter, error) {
	c, _, err := k.counts("auto")
	return c, err
}
func (k *Kernel) counts(mode string) (map[int64]Counter, string, error) {
	inv, err := k.read()
	if err != nil {
		return nil, "", err
	}
	out := map[int64]Counter{}
	for _, family := range []string{"ip", "ip6"} {
		if _, err := inv.remove(family, false); err != nil {
			return nil, "", err
		}
		for _, table := range []string{identity.Table, "filter", "nat"} {
			for _, e := range inv[family+" "+table] {
				if e.kind != "rule" || !owned(e.Comment, identity.Marker) || e.Comment == identity.Marker {
					continue
				}
				if table != identity.Table {
					ok := false
					for _, h := range hooks {
						if h.table == table && h.name == e.Chain {
							ok = true
						}
					}
					if !ok {
						continue
					}
				}
				id, _ := strconv.ParseInt(strings.TrimPrefix(e.Comment, identity.Marker+"-"), 10, 64)
				if val, ok := counter(e.object); ok {
					c := out[id]
					c.Packets += val.Packets
					c.Bytes += val.Bytes
					out[id] = c
				}
			}
		}
	}
	return out, inv.resolve(mode), nil
}
