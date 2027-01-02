package firewall

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"firewall404/internal/network"
)

// Keep paths out of the RPC and the journal. Reconstruct each one from a
// validated family, interface and an allow-listed sysctl name.
type forwarding struct {
	Family string
	Before map[string]map[string]int
}
type procFS string

func (p procFS) boot() (string, error) {
	b, err := os.ReadFile(filepath.Join(string(p), "sys/kernel/random/boot_id"))
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(b))
	if id == "" {
		return "", errors.New("boot ID kosong")
	}
	return id, nil
}
func (p procFS) conf(f string) string { return filepath.Join(string(p), "sys/net", f, "conf") }
func (p procFS) path(f, dev, field string) (string, error) {
	if (f != "ipv4" && f != "ipv6") || dev == "" || dev == "." || dev == ".." || strings.ContainsAny(dev, "/\\") ||
		(field != "forwarding" && !(f == "ipv6" && (field == "accept_ra" || field == "force_forwarding")) && !(f == "ipv4" && field == "accept_redirects")) {
		return "", errors.New("parameter forwarding tidak valid")
	}
	return filepath.Join(p.conf(f), dev, field), nil
}
func (p procFS) get(f, dev, field string) (int, error) {
	path, e := p.path(f, dev, field)
	if e != nil {
		return 0, e
	}
	data, e := os.ReadFile(path)
	if e != nil {
		return 0, e
	}
	n, e := strconv.Atoi(strings.TrimSpace(string(data)))
	if e != nil || n < 0 || n > 2 {
		return 0, errors.New("sysctl tidak valid")
	}
	return n, nil
}
func (p procFS) set(f, dev, field string, v int) error {
	old, e := p.get(f, dev, field)
	if e != nil || old == v {
		return e
	}
	if v < 0 || v > 1 && !(field == "accept_ra" && v == 2) {
		return errors.New("nilai sysctl tidak valid")
	}
	path, e := p.path(f, dev, field)
	if e != nil {
		return e
	}
	file, e := os.OpenFile(path, os.O_WRONLY, 0)
	if e != nil {
		return e
	}
	_, e = file.WriteString(strconv.Itoa(v) + "\n")
	if e = errors.Join(e, file.Close()); e != nil {
		return e
	}
	got, e := p.get(f, dev, field)
	if e != nil || got != v {
		return fmt.Errorf("gagal memverifikasi %s", path)
	}
	return nil
}
func (p procFS) capture(f string) (*forwarding, error) {
	if f != "ipv4" && f != "ipv6" {
		return nil, errors.New("family forwarding tidak valid")
	}
	items, err := os.ReadDir(p.conf(f))
	if err != nil {
		return nil, err
	}
	if len(items) > 4096 {
		return nil, errors.New("terlalu banyak interface")
	}
	state := &forwarding{f, map[string]map[string]int{}}
	fields := []string{"forwarding", "accept_redirects"}
	if f == "ipv6" {
		fields = []string{"forwarding", "accept_ra", "force_forwarding"}
	}
	for _, item := range items {
		if !item.IsDir() {
			continue
		}
		dev := item.Name()
		values := map[string]int{}
		for _, field := range fields {
			v, e := p.get(f, dev, field)
			if os.IsNotExist(e) && field == "force_forwarding" {
				continue
			}
			if e != nil {
				return nil, e
			}
			values[field] = v
		}
		state.Before[dev] = values
	}
	if state.Before["all"] == nil || state.Before["default"] == nil {
		return nil, errors.New("sysctl forwarding tidak lengkap")
	}
	return state, nil
}

func (p procFS) enable(s *forwarding) error {
	if s.Family == "ipv6" {
		// Preserve RA reception for current interfaces and subsequently created
		// ones. An explicit zero remains zero.
		for dev, m := range s.Before {
			if m["accept_ra"] == 1 && m["forwarding"] == 0 {
				if err := p.set("ipv6", dev, "accept_ra", 2); err != nil {
					return err
				}
			}
		}
	}
	return p.set(s.Family, "all", "forwarding", 1)
}

func (p procFS) restore(s *forwarding) error {
	// Global forwarding changes per-device flags as a side effect. Restore
	// global first, then restore the previous interface-specific settings.
	var result error
	for _, field := range []string{"forwarding", "accept_redirects", "force_forwarding", "accept_ra"} {
		for _, global := range []bool{true, false} {
			for dev, m := range s.Before {
				if (dev == "all") != global {
					continue
				}
				v, ok := m[field]
				if !ok {
					continue
				}
				if err := p.set(s.Family, dev, field, v); err != nil && !(os.IsNotExist(err) && !slices.Contains([]string{"all", "default"}, dev)) {
					result = errors.Join(result, err)
				}
			}
		}
	}
	return result
}

type preferences struct {
	Uplinks    []uplink        `json:"uplinks,omitempty"`
	Network    []network.Entry `json:"network,omitempty"`
	Allow      string          `json:"allow,omitempty"`
	Generation string          `json:"generation,omitempty"`
	IPv4       bool            `json:"ipv4,omitempty"`
	IPv6       bool            `json:"ipv6,omitempty"`
}

func (p procFS) reapply(saved preferences) error {
	for _, family := range []string{"ipv4", "ipv6"} {
		if family == "ipv4" && !saved.IPv4 || family == "ipv6" && !saved.IPv6 {
			continue
		}
		prev, err := p.capture(family)
		if err != nil {
			return err
		}
		if err = p.enable(prev); err != nil {
			return errors.Join(err, p.restore(prev))
		}
	}
	return nil
}
