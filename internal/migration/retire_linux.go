//go:build linux

package migration

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"firewall404/internal/identity"
)

const archive = "/etc/firewall404/retired"
const unitDir = "/etc/systemd/system/"

type oldFile struct {
	path            string
	data            []byte
	unit            string
	active, enabled bool
}

func manager(args ...string) (string, error) {
	c := exec.Command("/usr/bin/systemctl", append([]string{"--no-pager", "--no-ask-password"}, args...)...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	b, err := c.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("systemctl %s: %w (%s)", args[0], err, strings.TrimSpace(string(b)))
	}
	return strings.TrimSpace(string(b)), nil
}

func trusted(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Size() > 65536 {
		return nil, fmt.Errorf("izin atau tipe file tidak aman: %s", path)
	}
	return os.ReadFile(path)
}
func inspectUnits(call func(...string) (string, error)) ([]oldFile, error) {
	var items []oldFile
	// Stop all web writers first. Never stop the Go daemon or a vendor unit.
	for _, suffix := range []string{".service", "-watch.service", "-fw.service"} {
		for _, prefix := range []string{"firewall404", "natpanel"} {
			name := prefix + suffix
			path := unitDir + name
			data, err := trusted(path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !recognized(name, data) {
				return nil, fmt.Errorf("unit kustom ditolak: %s", path)
			}
			item := oldFile{path: path, data: data, unit: name}
			for _, prop := range []string{"FragmentPath", "DropInPaths", "NeedDaemonReload", "ActiveState", "UnitFileState"} {
				value, err := call("show", "--value", "--property="+prop, name)
				if err != nil {
					return nil, err
				}
				switch prop {
				case "FragmentPath":
					if value != path {
						return nil, fmt.Errorf("asal unit berbeda: %s", value)
					}
				case "DropInPaths":
					if value != "" {
						return nil, fmt.Errorf("drop-in ditemukan: %s", value)
					}
				case "NeedDaemonReload":
					if value != "no" {
						return nil, errors.New("periksa perubahan konfigurasi systemd sebelum migrasi")
					}
				case "ActiveState":
					if !slices.Contains([]string{"active", "inactive", "failed"}, value) {
						return nil, fmt.Errorf("unit belum stabil: %s", name)
					}
					item.active = value == "active"
				case "UnitFileState":
					if value != "enabled" && value != "disabled" {
						return nil, fmt.Errorf("status unit khusus: %s", name)
					}
					item.enabled = value == "enabled"
				}
			}
			items = append(items, item)
		}
	}
	if len(items) == 0 {
		return nil, errors.New("tidak ada unit lama yang dikenali di /etc/systemd/system")
	}
	const sudoers = "/etc/sudoers.d/natpanel"
	data, err := trusted(sudoers)
	if err == nil {
		if !recognized("sudoers", data) {
			return nil, errors.New("sudoers lama telah dikustomisasi")
		}
		items = append(items, oldFile{path: sudoers, data: data})
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return items, nil
}
func stableSource() error {
	raw, err := optional("/", oldState, 32<<20)
	if err != nil {
		return err
	}
	_, err = parseJournal(raw)
	return err
}

// Retire stops verified services and moves their files into a private
// directory on /etc. This command never installs a database or touches nft.
func Retire(apply bool) ([]string, error) {
	if os.Geteuid() != 0 {
		return nil, errHost
	}
	if _, err := os.Lstat(archive); !os.IsNotExist(err) {
		return nil, errors.New("arsip lama sudah ada atau tidak dapat diperiksa")
	}
	if err := stableSource(); err != nil {
		return nil, err
	}
	items, err := inspectUnits(manager)
	if err != nil {
		return nil, err
	}
	paths := []string{}
	for _, item := range items {
		paths = append(paths, item.path)
	}
	if !apply {
		return paths, nil
	}
	parent := filepath.Dir(identity.Config)
	dir, err := os.Lstat(parent)
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || dir.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("pasang paket dan periksa direktori konfigurasi root")
	}
	if err = os.Mkdir(archive, 0700); err != nil {
		return nil, err
	}
	if err = archiveUnits(items, archive, manager, stableSource); err != nil {
		return nil, err
	}
	return paths, nil
}

func archiveUnits(items []oldFile, dir string, call func(...string) (string, error), stable func() error) (err error) {
	moved := 0
	stopped := []string{}
	disabled := []string{}
	defer func() {
		if err == nil {
			return
		}
		// Restore files before trying to reactivate the original units.
		var restore error
		for i := moved - 1; i >= 0; i-- {
			name := items[i].path
			if _, e := os.Lstat(name); !os.IsNotExist(e) {
				restore = errors.Join(restore, fmt.Errorf("path berubah: %s", name))
				continue
			}
			restore = errors.Join(restore, os.Rename(filepath.Join(dir, filepath.Base(name)), name))
		}
		if restore != nil {
			err = errors.Join(err, restore)
			return
		}
		_, e := call("daemon-reload")
		err = errors.Join(err, e)
		for _, name := range disabled {
			_, e = call("enable", name)
			err = errors.Join(err, e)
		}
		for i := len(stopped) - 1; i >= 0; i-- {
			_, e = call("start", stopped[i])
			err = errors.Join(err, e)
		}
		err = errors.Join(err, os.Remove(dir))
	}()
	for _, item := range items {
		if item.unit == "" {
			continue
		}
		if item.active {
			if _, err = call("stop", item.unit); err != nil {
				return err
			}
			stopped = append(stopped, item.unit)
		}
		if item.unit == "firewall404.service" || item.unit == "natpanel.service" {
			if err = stable(); err != nil {
				return err
			}
		}
	}
	if err = stable(); err != nil {
		return err
	}
	for _, item := range items {
		if item.enabled {
			if _, err = call("disable", item.unit); err != nil {
				return err
			}
			disabled = append(disabled, item.unit)
		}
	}
	for _, item := range items {
		data, e := trusted(item.path)
		if e != nil || !bytes.Equal(data, item.data) {
			return fmt.Errorf("file berubah: %s", item.path)
		}
		if err = os.Rename(item.path, filepath.Join(dir, filepath.Base(item.path))); err != nil {
			return err
		}
		moved++
	}
	_, err = call("daemon-reload")
	return err
}
