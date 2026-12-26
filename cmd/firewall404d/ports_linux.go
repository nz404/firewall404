//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"firewall404/internal/policy"
)

// Discover nonstandard SSH listeners by matching socket inodes, without
// executing any sshd configuration directives. Systemd socket activation and
// reverse proxies may require FIREWALL404_PROTECTED_PORTS.
func sshPorts(ports map[int]bool) error {
	processes, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	owned := map[string]bool{}
	for _, entry := range processes {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		dir := filepath.Join("/proc", entry.Name())
		name, err := os.ReadFile(filepath.Join(dir, "comm"))
		if err != nil || !slices.Contains([]string{"sshd", "sshd-session", "dropbear"}, strings.TrimSpace(string(name))) {
			continue
		}
		fds, err := os.ReadDir(filepath.Join(dir, "fd"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
			if err == nil && strings.HasPrefix(link, "socket:[") {
				owned[link] = true
			}
		}
	}
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(file)
		if os.IsNotExist(err) && file == "/proc/net/tcp6" {
			continue
		}
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "0A" || !owned["socket:["+fields[9]+"]"] {
				continue
			}
			_, hex, _ := strings.Cut(fields[1], ":")
			port, err := strconv.ParseUint(hex, 16, 16)
			if err != nil || port == 0 {
				return errors.New("port SSH tidak valid")
			}
			ports[int(port)] = true
		}
	}
	return nil
}
func protected() ([]int, error) {
	set := map[int]bool{22: true, 8080: true}
	for _, key := range []string{"FIREWALL404_PORT", "FIREWALL404_PROTECTED_PORTS"} {
		value, ok := os.LookupEnv(key)
		if !ok {
			continue
		}
		if key == "FIREWALL404_PORT" && !policy.Port(value) {
			return nil, errors.New("port panel tidak valid")
		}
		for _, s := range strings.Split(value, ",") {
			s = strings.TrimSpace(s)
			if !policy.Port(s) {
				return nil, errors.New("port manajemen tidak valid")
			}
			n, _ := strconv.Atoi(s)
			set[n] = true
		}
	}
	if err := sshPorts(set); err != nil {
		return nil, err
	}
	if len(set) > 128 {
		return nil, errors.New("terlalu banyak port manajemen")
	}
	var p []int
	for n := range set {
		p = append(p, n)
	}
	slices.Sort(p)
	return p, nil
}
