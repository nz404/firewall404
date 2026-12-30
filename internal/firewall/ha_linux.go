package firewall

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"firewall404/internal/ha"
	"firewall404/internal/policy"
	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const keepBinary = "/usr/sbin/keepalived"
const ctBinary = "/usr/sbin/conntrackd"

type pairState struct {
	worker  *haWorker
	failure string
}
type haWorker struct {
	mu       sync.Mutex
	report   HAStatus
	cfg      policy.HA
	digest   string
	dir      string
	master   atomic.Bool
	pending  atomic.Bool
	cancel   context.CancelFunc
	done     chan struct{}
	children []*haProcess
	events   *os.File
}
type haProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
	log  routerLog
}

func (p *pairState) status() HAStatus {
	w := p.worker
	if w == nil {
		return HAStatus{Error: p.failure}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.report
}
func (p *pairState) trial() {
	if p.worker != nil {
		p.worker.pending.Store(true)
	}
}
func (p *pairState) commit(s policy.Snapshot) {
	if w := p.worker; w != nil && s.Zones.Cluster() != nil {
		w.mu.Lock()
		w.digest = sharedDigest(s)
		w.pending.Store(false)
		w.mu.Unlock()
	}
}
func (p *pairState) close() {
	if w := p.worker; w != nil {
		w.cancel()
		<-w.done
		p.worker = nil
	}
}
func haVIP(h *policy.HA) (nl.Link, *nl.Addr, error) {
	l, err := nl.LinkByName(h.Device)
	if err != nil {
		return nil, nil, err
	}
	if len(l.Attrs().HardwareAddr) != 6 || l.Attrs().Flags&net.FlagUp == 0 || l.Attrs().OperState == nl.OperDown {
		return nil, nil, errors.New("VIP needs an active Ethernet interface")
	}
	addrs, err := nl.AddrList(l, nl.FAMILY_V4)
	if err != nil {
		return nil, nil, err
	}
	ip := net.ParseIP(h.VIP).To4()
	connected := false
	var vip *nl.Addr
	for _, a := range addrs {
		if a.IP.Equal(ip) {
			vip = &a
			continue
		}
		if a.Contains(ip) {
			bits, _ := a.Mask.Size()
			if bits < 31 {
				network := a.IP.Mask(a.Mask)
				broadcast := append(net.IP{}, network...)
				for i := range broadcast {
					broadcast[i] |= ^a.Mask[i]
				}
				if ip.Equal(network) || ip.Equal(broadcast) {
					return nil, nil, errors.New("network or broadcast address cannot be the VIP")
				}
			}
			connected = true
		}
	}
	if !connected {
		return nil, nil, errors.New("VIP must be on a connected subnet and distinct from the node address")
	}
	return l, vip, nil
}

func (p *pairState) check(h *policy.HA) error {
	if err := ha.Check(h.Link, h.Local, h.Peer, h.Witness); err != nil {
		return err
	}
	_, vip, err := haVIP(h)
	if err != nil {
		return err
	}
	if vip != nil && (p.worker == nil || p.worker.cfg.VIP != h.VIP || !p.status().Active) {
		return errors.New("VIP already configured on this node")
	}
	for _, path := range []string{"/run/keepalived.pid", "/run/keepalived/keepalived.pid", "/run/conntrackd.ctl", "/run/conntrackd/conntrackd.ctl", "/run/lock/conntrack.lock"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("existing Keepalived or conntrackd instance detected")
		}
	}
	for _, name := range []string{keepBinary, ctBinary} {
		if _, err := os.Stat(name); err != nil {
			return fmt.Errorf("missing %s. Run sudo firewall404-activate --modules (5 6)", name)
		}
	}
	dir, err := os.MkdirTemp("", "f404-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cfg, _ := haConfig(h, dir)
	if err = os.WriteFile(dir+"/keep.conf", []byte(cfg), 0600); err != nil {
		return err
	}
	if err = os.WriteFile(dir+"/gate", []byte("1\n"), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, keepBinary, "-t", "-P", "-f", dir+"/keep.conf", "-p", dir+"/keep.pid", "-r", dir+"/vrrp.pid")
	cmd.Env = []string{"LC_ALL=C"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("Keepalived validation: %w %.500s", err, out)
	}
	return nil
}

func (p *pairState) set(s policy.Snapshot) (err error) {
	p.close()
	p.failure = ""
	h := s.Zones.Cluster()
	if h == nil {
		return pairGuard(nil, false)
	}
	defer func() {
		if err != nil {
			p.failure = err.Error()
		}
	}()
	if err = p.check(h); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "f404-ha-")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := &haWorker{cfg: *h, dir: dir, cancel: cancel, done: make(chan struct{}), digest: sharedDigest(s)}
	defer func() {
		if err != nil {
			cancel()
			w.cleanup()
		}
	}()
	if err = pairGuard(h, false); err != nil {
		return err
	}
	keep, ct := haConfig(h, dir)
	for name, text := range map[string]string{"keep.conf": keep, "ct.conf": ct, "gate": "1\n"} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			return err
		}
	}
	if err = unix.Mkfifo(dir+"/events", 0600); err != nil {
		return err
	}
	w.events, err = os.OpenFile(dir+"/events", os.O_RDWR|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	go w.readEvents()
	if err = w.start(ctBinary, "-C", dir+"/ct.conf"); err != nil {
		return err
	}
	if err = w.start(keepBinary, "-P", "-n", "-R", "-l", "-G", "-f", dir+"/keep.conf", "-p", dir+"/keep.pid", "-r", dir+"/vrrp.pid"); err != nil {
		return err
	}
	for i := 0; i < 60; i++ {
		time.Sleep(50 * time.Millisecond)
		if err = w.health(); err != nil {
			return err
		}
		if _, err = os.Stat(dir + "/ct.sock"); err == nil && i >= 7 {
			break
		}
	}
	if err != nil {
		return err
	}
	// Ask for the existing table as well as new events after a restart.
	syncCtx, stopSync := context.WithTimeout(ctx, 2*time.Second)
	syncCmd := exec.CommandContext(syncCtx, ctBinary, "-C", dir+"/ct.conf", "-n")
	syncCmd.Env = []string{"LC_ALL=C"}
	out, syncErr := syncCmd.CombinedOutput()
	stopSync()
	if syncErr != nil {
		return fmt.Errorf("conntrackd resync: %w %.300s", syncErr, out)
	}
	w.report = HAStatus{Running: true, Maintenance: h.Maintenance}
	p.worker = w
	go w.loop(ctx)
	return nil
}
func (w *haWorker) start(bin string, args ...string) error {
	child := &haProcess{cmd: exec.Command(bin, args...), done: make(chan struct{})}
	child.cmd.Dir = w.dir
	child.cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	child.cmd.Stderr = &child.log
	child.cmd.Stdout = &child.log
	child.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.cmd.Start(); err != nil {
		return err
	}
	w.children = append(w.children, child)
	go func() { child.cmd.Wait(); close(child.done) }()
	return nil
}
func (w *haWorker) health() error {
	for _, child := range w.children {
		select {
		case <-child.done:
			return fmt.Errorf("%s exited: %.550s", child.cmd.Path, child.log.String())
		default:
		}
	}
	return nil
}
func (w *haWorker) readEvents() {
	sc := bufio.NewScanner(w.events)
	for sc.Scan() {
		parts := strings.Fields(sc.Text())
		if len(parts) >= 3 && parts[0] == "INSTANCE" && strings.Trim(parts[1], "\"") == "HA" {
			w.master.Store(parts[2] == "MASTER")
		}
	}
	w.master.Store(false)
}
func (w *haWorker) cleanup() {
	for _, child := range w.children {
		select {
		case <-child.done:
			continue
		default:
		}
		_ = child.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-child.done:
		case <-time.After(2 * time.Second):
			_ = syscall.Kill(-child.cmd.Process.Pid, syscall.SIGKILL)
			<-child.done
		}
	}
	if w.events != nil {
		w.events.Close()
	}
	_ = pairGuard(nil, false)
	os.RemoveAll(w.dir)
}

// The kernel expires this /32 even if the controller is killed or frozen.
// Keepalived only signals MASTER. It cannot leave a permanent VIP behind.
func (w *haWorker) address(enable bool) error {
	l, current, err := haVIP(&w.cfg)
	if err != nil {
		return err
	}
	active := w.statusActive()
	if !enable {
		if active && current != nil && current.ValidLft <= 8 {
			return nl.AddrDel(l, current)
		}
		return nil
	}
	if current != nil && (!active || current.ValidLft > 8) {
		return errors.New("unmanaged VIP conflict")
	}
	ip := net.ParseIP(w.cfg.VIP).To4()
	a := &nl.Addr{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}, ValidLft: 8, PreferedLft: 8}
	if current != nil {
		return nl.AddrReplace(l, a)
	}
	if err = nl.AddrAdd(l, a); err != nil {
		return err
	}
	if err = announce(l.Attrs(), ip); err != nil {
		nl.AddrDel(l, a)
		return err
	}
	return nil
}
func (w *haWorker) statusActive() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.report.Active }

// RFC 5227 announcement for the newly leased VIP only.
func announce(l *nl.LinkAttrs, ip net.IP) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	packet := []byte{255, 255, 255, 255, 255, 255}
	packet = append(packet, l.HardwareAddr...)
	packet = append(packet, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	packet = append(packet, l.HardwareAddr...)
	packet = append(packet, ip...)
	packet = append(packet, 0, 0, 0, 0, 0, 0)
	packet = append(packet, ip...)
	return unix.Sendto(fd, packet, 0, &unix.SockaddrLinklayer{Ifindex: l.Index, Halen: 6, Addr: [8]byte{255, 255, 255, 255, 255, 255}})
}

func (w *haWorker) loop(ctx context.Context) {
	defer close(w.done)
	defer w.cleanup()
	defer w.address(false)
	h := w.cfg
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var expiry time.Time
	gate := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		w.mu.Lock()
		digest := w.digest
		w.mu.Unlock()
		st := HAStatus{Running: true, Maintenance: h.Maintenance}
		if err := w.health(); err != nil {
			st.Error = err.Error()
			st.Running = false
			_ = w.address(false)
			w.mu.Lock()
			w.report = st
			w.mu.Unlock()
			return
		}
		err := ha.Check(h.Link, h.Local, h.Peer, h.Witness)
		if err == nil {
			var vip *nl.Addr
			_, vip, err = haVIP(&h)
			if err == nil && vip != nil && (!w.statusActive() || vip.ValidLft > 8) {
				err = errors.New("unmanaged VIP conflict")
			}
		}
		if err == nil {
			// Never promote a standby while its firewall transaction is unconfirmed.
			ready := !w.pending.Load() || w.statusActive()
			st.Grant, err = ha.Renew(h.Link, h.Local, h.Witness, ha.Beat{Peer: h.Peer, VIP: h.VIP, VRID: h.VRID, Ready: ready, Maintenance: h.Maintenance, Digest: digest})
			st.WitnessOnline = err == nil
			if err == nil {
				if ready && st.Owner == h.Local && !h.Maintenance {
					expiry = now.Add(ha.MaxLocal)
				} else {
					expiry = time.Time{}
				}
			}
		} else {
			expiry = time.Time{}
		}
		if err != nil {
			st.Error = err.Error()
		}
		allowed := time.Now().Before(expiry) && ctx.Err() == nil
		if allowed != gate {
			value := "1\n"
			if allowed {
				value = "0\n"
			}
			if err = os.WriteFile(w.dir+"/gate", []byte(value), 0600); err == nil {
				gate = allowed
			} else {
				st.Error = err.Error()
			}
		}
		st.Master = w.master.Load()
		st.Active = st.Master && gate && allowed
		if err = w.address(st.Active); err != nil {
			st.Active = false
			st.Error = err.Error()
		}
		w.mu.Lock()
		w.report = st
		w.mu.Unlock()
	}
}
