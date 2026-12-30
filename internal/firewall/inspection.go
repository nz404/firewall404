package firewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"firewall404/internal/policy"
)

type InspectionStatus struct {
	CPUs, AvailableMB, Rules    int
	Version, Error, UpdateError string
	Low, Running, Updating      bool
	Updated                     int64
	Events                      []SensorEvent
}

type inspection struct {
	dir                    string
	children               []*sensorChild
	started, next, manual  time.Time
	count                  int
	stamp                  int64
	failure, updateFailure string
	updateFailedAt         int64
	ring                   eventRing
	pending                chan error
	cancel                 context.CancelFunc
	switching              bool
}

func sensorInfo() InspectionStatus {
	r := InspectionStatus{CPUs: runtime.NumCPU()}
	mem, _ := os.ReadFile("/proc/meminfo")
	for _, line := range strings.Split(string(mem), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			fmt.Sscanf(line, "MemAvailable: %d", &r.AvailableMB)
			r.AvailableMB /= 1024
		}
	}
	r.Low = r.CPUs < 2 || r.AvailableMB < 2048
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, suricata, "-V")
	cmd.Env = []string{"LC_ALL=C"}
	if out, err := cmd.CombinedOutput(); err == nil && strings.Contains(string(out), "Suricata version 8.") {
		r.Version = strings.TrimSpace(string(out))
	}
	return r
}

func (m *inspection) file() string { return filepath.Join(m.dir, "et.rules") }
func (m *inspection) update() error {
	if m.pending != nil || m.switching {
		return errors.New("ET update already running")
	}
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	m.cancel = cancel
	done := make(chan error, 1)
	m.pending = done
	go func() {
		defer cancel()
		data, err := downloadET(ctx)
		if err == nil {
			if old, readErr := os.ReadFile(m.file()); readErr == nil && bytes.Count(data, []byte("\n"))*2 < bytes.Count(old, []byte("\n")) {
				err = errors.New("ET rule count fell by more than half")
			}
		}
		if err == nil {
			err = validateET(ctx, m.dir, data)
		}
		if err == nil {
			var file *os.File
			file, err = os.OpenFile(m.file()+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
			if err == nil {
				_, err = file.Write(data)
				err = errors.Join(err, file.Sync(), file.Close())
			}
		}
		done <- err
	}()
	return nil
}

func (e *Engine) sensorRequest(q Request) (Reply, error) {
	if q != (Request{Op: q.Op}) {
		return Reply{}, errors.New("unexpected inspection arguments")
	}
	m := &e.ids
	info := sensorInfo()
	if q.Op == "inspection/update" {
		if info.Version == "" || m.dir == "" || e.current.Pending != nil {
			return Reply{}, errors.New("finish pending changes and run sudo firewall404-activate --modules (2) for Suricata 8")
		}
		if time.Now().Before(m.manual) {
			return Reply{}, errors.New("wait before requesting another ET update")
		}
		if err := m.update(); err != nil {
			return Reply{}, err
		}
		m.manual = time.Now().Add(5 * time.Minute)
	}
	info.Error = m.failure
	info.UpdateError = m.updateFailure
	info.Updating = m.pending != nil || m.switching
	if st, err := os.Stat(m.file()); err == nil {
		info.Updated = st.ModTime().UnixMilli()
		if m.stamp != info.Updated {
			data, _ := os.ReadFile(m.file())
			m.count = bytes.Count(data, []byte("\n"))
			m.stamp = info.Updated
		}
		info.Rules = m.count
	}
	if len(m.children) > 0 {
		info.Running, _ = m.health()
	}
	m.ring.mu.Lock()
	info.Events = slices.Clone(m.ring.events)
	m.ring.mu.Unlock()
	return Reply{Inspection: &info}, nil
}

func (e *Engine) reviewInspection(z *policy.ZoneConfig) (string, error) {
	c := z.IDS()
	if c.Equal(e.current.Zones.IDS()) {
		return "", nil
	}
	if c == nil {
		return "\nStop managed Suricata sensors and remove managed NFQUEUE rules.\n", nil
	}
	m := &e.ids
	if m.switching {
		return "", errors.New("wait for ET activation")
	}
	info := sensorInfo()
	if info.Version == "" {
		return "", errors.New("Suricata 8 unavailable. Run sudo firewall404-activate --modules (2)")
	}
	if u, err := user.Lookup("suricata"); err != nil || u.Uid == "0" {
		return "", errors.New("create a non-root suricata system account")
	}
	data, err := os.ReadFile(m.file())
	if err != nil || len(data) == 0 {
		return "", errors.New("download and validate ET Open first")
	}
	if inline(c) {
		if !inline(e.current.Zones.IDS()) && queueBusy() {
			return "", errors.New("NFQUEUE 4040 already in use")
		}
		if err = e.queue(c, true); err != nil {
			return "", err
		}
	}
	// Bind the approval to the exact validated feed. Volatile RAM readings
	// are shown separately so they cannot invalidate a preview token.
	text := fmt.Sprintf("\n%s, ET Open %x. IDS observes only. Suppression hides alerts only.\n", info.Version, sha256.Sum256(data))
	if inline(c) {
		text += fmt.Sprintf("IPS queues forwarded packets in both directions on NFQUEUE 4040, fail-%s. High-confidence matches drop in IPS.\n", c.Failure)
	}
	return text, nil
}

func (e *Engine) setInspection(c *policy.Inspection) error {
	m := &e.ids
	m.failure = ""
	if m.switching {
		m.revert()
	}
	m.stop()
	if inline(c) && queueBusy() {
		m.failure = "NFQUEUE 4040 already has a listener"
		return errors.New(m.failure)
	}
	if err := e.queue(c, false); err != nil {
		m.failure = err.Error()
		return err
	}
	if c == nil {
		return nil
	}
	data, err := os.ReadFile(m.file())
	if err == nil {
		err = m.launch(c, data)
	}
	if err != nil {
		m.failure = err.Error()
	}
	return err
}

func (m *inspection) revert() {
	m.switching = false
	_ = os.Remove(m.file() + ".new")
}

func (m *inspection) activate(c *policy.Inspection) error {
	file := m.file() + ".new"
	if c == nil {
		return os.Rename(file, m.file())
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	old, _ := os.ReadFile(m.file())
	if bytes.Equal(data, old) && len(m.children) > 0 {
		return os.Rename(file, m.file())
	}
	m.switching = true
	return m.launch(c, data)
}

// Called under the engine lock. Network I/O and both -T runs happen on
// the worker. Do not switch files during a configuration trial.
func (e *Engine) tickInspection() error {
	m := &e.ids
	if m.dir == "" {
		return nil
	}
	c := e.current.Zones.IDS()
	trial := e.current.Pending
	if trial != nil {
		c = trial.Zones.IDS()
	}
	if len(m.children) > 0 {
		ready, err := m.health()
		if err != nil {
			m.failure = err.Error()
			m.stop()
			if trial != nil && !c.Equal(e.current.Zones.IDS()) {
				return e.rollback()
			}
			m.next = time.Now().Add(time.Minute)
			if m.switching {
				m.failedUpdate(c, err)
			}
		} else if m.switching && ready {
			if err = os.Rename(m.file()+".new", m.file()); err != nil {
				m.failedUpdate(c, err)
			} else {
				m.switching = false
				m.failure = ""
				m.updateFailure = ""
			}
		}
	}
	if trial != nil || m.switching {
		return nil
	}
	if m.pending != nil {
		select {
		case err := <-m.pending:
			m.pending = nil
			m.next = time.Now().Add(24 * time.Hour)
			if err == nil {
				err = m.activate(c)
			}
			if err != nil {
				m.failedUpdate(c, err)
			} else {
				m.updateFailure = ""
			}
		default:
		}
	} else if c != nil && time.Now().After(m.next) {
		m.next = time.Now().Add(time.Minute)
		if len(m.children) == 0 {
			if err := e.setInspection(c); err != nil {
				m.failure = err.Error()
			}
		}
		if st, err := os.Stat(m.file()); err != nil || time.Since(st.ModTime()) >= 24*time.Hour {
			if err = m.update(); err != nil {
				m.updateFailedAt = time.Now().UnixMilli()
				m.updateFailure = err.Error()
			}
		}
	}
	return nil
}

func (m *inspection) failedUpdate(c *policy.Inspection, err error) {
	m.updateFailedAt = time.Now().UnixMilli()
	m.updateFailure = err.Error()
	m.next = time.Now().Add(time.Hour)
	if m.switching {
		m.revert()
		data, readErr := os.ReadFile(m.file())
		if readErr == nil {
			readErr = m.launch(c, data)
		}
		if readErr != nil {
			m.failure = readErr.Error()
		} else {
			m.failure = ""
		}
	}
}
