package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"firewall404/internal/policy"
)

type SensorEvent struct {
	Time, Interface, Source, Destination, Action, Message string
	SID                                                   int
}

type eventRing struct {
	mu     sync.Mutex
	events []SensorEvent
}

func (r *eventRing) read(conn *net.UnixConn, mode string) {
	buf := make([]byte, 65536)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		var ev struct {
			Timestamp string
			Device    string `json:"in_iface"`
			Src       string `json:"src_ip"`
			Dst       string `json:"dest_ip"`
			Alert     struct {
				ID                int `json:"signature_id"`
				Action, Signature string
			}
		}
		if json.Unmarshal(buf[:n], &ev) != nil || ev.Alert.ID < 2000000 || ev.Alert.ID > 2799999 {
			continue
		}
		if len(ev.Alert.Signature) > 240 {
			ev.Alert.Signature = ev.Alert.Signature[:240]
		}
		if len(ev.Device) > 32 || len(ev.Src) > 64 || len(ev.Dst) > 64 || len(ev.Timestamp) > 64 || len(ev.Alert.Action) > 24 {
			continue
		}
		msg := SensorEvent{ev.Timestamp, mode + " " + ev.Device, ev.Src, ev.Dst, ev.Alert.Action, ev.Alert.Signature, ev.Alert.ID}
		r.mu.Lock()
		if len(r.events) == 200 {
			r.events = r.events[1:]
		}
		r.events = append(r.events, msg)
		r.mu.Unlock()
	}
}

type sensorChild struct {
	cmd    *exec.Cmd
	conn   *net.UnixConn
	done   chan struct{}
	ready  atomic.Bool
	output bytes.Buffer
}

func (p *sensorChild) Write(data []byte) (int, error) {
	if !p.ready.Load() {
		if p.output.Len() > 8192 {
			p.output.Reset()
		}
		p.output.Write(data[:min(len(data), 8192)])
		if strings.Contains(p.output.String(), "Engine started.") {
			p.ready.Store(true)
		}
	}
	return len(data), nil
}
func (p *sensorChild) stop() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
		<-p.done
	}
	if p.conn != nil {
		p.conn.Close()
	}
	os.RemoveAll(p.cmd.Dir)
}

func (m *inspection) spawn(c *policy.Inspection, data []byte, ips bool) error {
	mode := "IDS"
	args := []string{"--user", "suricata", "--group", "suricata"}
	if ips {
		if queueBusy() {
			return errors.New("NFQUEUE 4040 already has a listener")
		}
		args = append(args, "-q", "4040")
		mode = "IPS"
	} else {
		for _, s := range c.Sensors {
			if s.Mode == "ids" {
				args = append(args, "--pcap="+s.Device)
			}
		}
		if len(args) == 4 {
			return nil
		}
	}
	g, err := user.LookupGroup("suricata")
	if err != nil {
		return errors.New("missing suricata system group")
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil || gid <= 0 {
		return errors.New("invalid suricata group")
	}
	dir := filepath.Join(m.dir, mode)
	// Only this daemon creates the fixed directories below its private state.
	if err = os.RemoveAll(dir); err != nil {
		return err
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	child := &sensorChild{cmd: sensorCmd(context.Background(), dir, args...), done: make(chan struct{})}
	defer func() {
		if child.cmd.Process == nil {
			child.stop()
		}
	}()
	if err = writeSensor(dir, data, c, ips); err != nil {
		return err
	}
	sock := filepath.Join(dir, "events.sock")
	child.conn, err = net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return err
	}
	// Suricata drops privileges after opening capture devices. It only
	// needs read access to its working files and write access to the socket.
	for _, n := range []string{"", "events.sock", "sensor.yaml", "active.rules", "exceptions.config"} {
		path := filepath.Join(dir, n)
		if err = os.Chown(path, 0, gid); err != nil {
			return err
		}
		mode := os.FileMode(0640)
		if n == "" {
			mode = 0750
		} else if n == "events.sock" {
			mode = 0620
		}
		if err = os.Chmod(path, mode); err != nil {
			return err
		}
	}
	child.cmd.Stdout = child
	child.cmd.Stderr = child
	if err = child.cmd.Start(); err != nil {
		return err
	}
	go m.ring.read(child.conn, mode)
	go func() { _ = child.cmd.Wait(); close(child.done) }()
	m.children = append(m.children, child)
	return nil
}

func (m *inspection) health() (bool, error) {
	ready := len(m.children) > 0
	for _, child := range m.children {
		select {
		case <-child.done:
			return false, fmt.Errorf("Suricata stopped: %.600s", strings.TrimSpace(child.output.String()))
		default:
		}
		ready = ready && child.ready.Load()
	}
	if !ready && time.Since(m.started) > 100*time.Second {
		return false, errors.New("Suricata startup timeout")
	}
	return ready, nil
}
func (m *inspection) stop() {
	for _, child := range m.children {
		child.stop()
	}
	m.children = nil
}
func (m *inspection) launch(c *policy.Inspection, data []byte) error {
	m.stop()
	m.started = time.Now()
	if u, err := user.Lookup("suricata"); err != nil || u.Uid == "0" {
		return errors.New("Suricata requires a non-root suricata account")
	}
	if err := m.spawn(c, data, false); err != nil {
		return err
	}
	if inline(c) {
		if err := m.spawn(c, data, true); err != nil {
			m.stop()
			return err
		}
	}
	return nil
}
