package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"firewall404/internal/policy"
	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// netlink v1.3.1 only sends FRA_SUPPRESS_PREFIXLEN for 8-bit
// table IDs. A larger ID would silently enable learned default routes.
const routingTable = 214
const routingDir = "/run/firewall404-routing"

type routerChild struct {
	cmd        *exec.Cmd
	name, unit string
	done       chan struct{}
	log        routerLog
}

// Do not embed bytes.Buffer here. Its ReadFrom would bypass the output
// limit when os/exec drains a long-running daemon via io.Copy.
type routerLog struct{ buf bytes.Buffer }

func (l *routerLog) String() string { return l.buf.String() }

func (l *routerLog) Write(b []byte) (int, error) {
	if l.buf.Len() < 8192 {
		l.buf.Write(b[:min(len(b), 8192-l.buf.Len())])
	}
	return len(b), nil
}

type routerState struct {
	dir      string
	children []*routerChild
	failure  string
	managed  bool
}

func routerRules() []nl.Rule {
	var out []nl.Rule
	for i, table := range []int{unix.RT_TABLE_MAIN, routingTable} {
		rule := nl.NewRule()
		rule.Family = unix.AF_INET
		rule.Table = table
		rule.Priority = 31998 + i
		rule.Protocol = 205
		rule.SuppressPrefixlen = 0
		// "not iif lo" excludes locally generated traffic, notably replies
		// from the web panel and SSH daemon.
		rule.IifName = "lo"
		rule.Invert = true
		out = append(out, *rule)
	}
	return out
}
func routerMatch(a, b nl.Rule) bool {
	if a.IifName != b.IifName || a.Invert != b.Invert || a.SuppressIfgroup != b.SuppressIfgroup {
		return false
	}
	a.IifName, b.IifName = "", ""
	a.Invert, b.Invert = false, false
	return sameWANRule(a, b)
}
func routerInventory(owned bool) error {
	rules, err := nl.RuleList(nl.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Priority != 31998 && r.Priority != 31999 && r.Table != routingTable {
			continue
		}
		if !owned || !slices.ContainsFunc(routerRules(), func(w nl.Rule) bool { return routerMatch(r, w) }) {
			return errors.New("FRR policy priorities 31998-31999 or table 214 are in use")
		}
	}
	routes, err := nl.RouteListFiltered(nl.FAMILY_ALL, &nl.Route{Table: routingTable}, nl.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if !owned || r.Protocol != unix.RTPROT_BGP && r.Protocol != unix.RTPROT_OSPF {
			return errors.New("foreign routes in FRR table 214")
		}
	}
	return nil
}

func removeRouterRules() error {
	rules, err := nl.RuleList(nl.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if slices.ContainsFunc(routerRules(), func(w nl.Rule) bool { return routerMatch(r, w) }) {
			if err = nl.RuleDel(&r); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *routerState) conflicts() error {
	for _, n := range []string{"zebra", "ospfd", "bgpd", "watchfrr", "mgmtd"} {
		for _, ext := range []string{".pid", ".vty"} {
			if _, err := os.Lstat("/run/frr/" + n + ext); !os.IsNotExist(err) {
				return errors.New("existing system FRR runtime detected. Leave it under its current manager")
			}
		}
	}
	// A pathspace instance may have no files in /run/frr. Restrict
	// detection to our own network namespace to allow isolated lab peers.
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return err
	}
	paths, err := filepath.Glob("/proc/[0-9]*/comm")
	if err != nil {
		return err
	}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(data)) {
		case "zebra", "ospfd", "bgpd", "watchfrr", "mgmtd":
			base := filepath.Dir(p)
			other, err := os.Readlink(base + "/ns/net")
			if err != nil || other != ns {
				continue
			}
			args, _ := os.ReadFile(base + "/cmdline")
			if m.dir == "" || !bytes.Contains(args, []byte("\x00"+m.dir+"/s\x00")) {
				return errors.New("another FRR instance is active in this network namespace")
			}
		}
	}
	return routerInventory(m.managed)
}

func frrVersion() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/lib/frr/zebra", "--version")
	cmd.Env = []string{"LC_ALL=C"}
	data, err := cmd.Output()
	if err != nil {
		return ""
	}
	version, _, _ := strings.Cut(string(data), "\n")
	if !strings.Contains(version, " 10.") {
		return ""
	}
	return version
}

func routerUser() (int, int, error) {
	group, err := user.LookupGroup("frr")
	if err != nil {
		return 0, 0, err
	}
	account, err := user.Lookup("frr")
	if err != nil {
		return 0, 0, err
	}
	uid, uerr := strconv.Atoi(account.Uid)
	gid, gerr := strconv.Atoi(group.Gid)
	if uerr != nil || gerr != nil || uid <= 0 || gid <= 0 || uint64(uid) >= math.MaxUint32 || uint64(gid) >= math.MaxUint32 {
		return 0, 0, errors.New("invalid frr account")
	}
	return uid, gid, nil
}

func routerFiles(conf map[string]string) (string, error) {
	uid, gid, err := routerUser()
	if err != nil {
		return "", err
	}
	if err = os.MkdirAll(routingDir, 0711); err != nil {
		return "", err
	}
	st, err := os.Lstat(routingDir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return "", errors.New("unsafe FRR runtime directory")
	}
	if err = os.Chmod(routingDir, 0711); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(routingDir, "r")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(dir)
		}
	}()
	if err = os.Chown(dir, 0, gid); err != nil {
		return "", err
	}
	if err = os.Chmod(dir, 0750); err != nil {
		return "", err
	}
	for name, text := range conf {
		path := filepath.Join(dir, name+".conf")
		if err = os.WriteFile(path, []byte(text), 0600); err != nil {
			return "", err
		}
		if err = os.Chown(path, 0, gid); err != nil {
			return "", err
		}
		if err = os.Chmod(path, 0640); err != nil {
			return "", err
		}
	}
	sock := filepath.Join(dir, "s")
	if err = os.Mkdir(sock, 0700); err != nil {
		return "", err
	}
	if err = os.Chown(sock, uid, gid); err != nil {
		return "", err
	}
	ok = true
	return dir, nil
}

// FRR 10 in Debian requests SYS_ADMIN during its own privilege setup.
// Keep that capability out of firewall404d. Only the fixed binaries run
// in transient units. Non-systemd namespace tests use the same argv.
func routerCommand(ctx context.Context, dir, name string, check bool) *routerChild {
	sock := dir + "/s"
	bin := "/usr/lib/frr/" + name
	args := []string{"-f", dir + "/" + name + ".conf", "-i", sock + "/" + name + ".pid", "-z", sock + "/zserv.api", "--vty_socket", sock, "-P", "0", "--limit-fds", "1024"}
	if name == "zebra" {
		args = append(args, "-R", strconv.Itoa(routingTable))
	}
	if check {
		args = append(args, "-C")
	}
	child := &routerChild{name: name, done: make(chan struct{})}
	if os.Getenv("INVOCATION_ID") != "" && !strings.HasSuffix(os.Args[0], ".test") {
		child.unit = "firewall404-" + filepath.Base(dir) + "-" + name + ".service"
		opts := []string{"--quiet", "--wait", "--pipe", "--collect", "--unit=" + child.unit, "--property=BindsTo=firewall404d.service", "--property=TimeoutStopSec=3", "--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes", "--property=RestrictNamespaces=yes", "--property=ReadWritePaths=" + sock, "--property=CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_ADMIN CAP_CHOWN CAP_DAC_OVERRIDE", "--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6", "--property=SystemCallFilter=~@mount @reboot @swap @module @raw-io"}
		if check {
			opts = append(opts, "--property=RuntimeMaxSec=5")
		}
		args = append(append(opts, bin), args...)
		bin = "/usr/bin/systemd-run"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdout = &child.log
	cmd.Stderr = &child.log
	child.cmd = cmd
	return child
}

// In FRR 10.5.1 bgpd -C can abort while activating a peer before
// its keepalive thread has started. Select the parser before running it.
// A failed check must never trigger a retry with a different validator.
func useBGPVTYCheck(version string) bool {
	const affected = "zebra version 10.5.1"
	return version == affected || strings.HasPrefix(version, affected+" ")
}

func checkRouterConfig(dir, name, version string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	var c *routerChild
	if name == "bgpd" && useBGPVTYCheck(version) {
		uid, gid, err := routerUser()
		if err != nil {
			return err
		}
		// Offline syntax check only. Read our private vtysh.conf and
		// bgpd.conf as frr without connecting to any running daemon.
		cmd := exec.CommandContext(ctx, "/usr/bin/vtysh", "-C", "--config_dir", dir, "--vty_socket", dir+"/s", "-f", dir+"/bgpd.conf")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		c = &routerChild{cmd: cmd}
		cmd.Stdout = &c.log
		cmd.Stderr = &c.log
	} else {
		c = routerCommand(ctx, dir, name, true)
	}
	err := c.cmd.Run()
	output := c.log.String()
	lower := strings.ToLower(output)
	if err != nil || strings.Contains(lower, "unknown command") || strings.Contains(lower, "failure") ||
		strings.Contains(lower, "error:") || strings.Contains(lower, "invalid input") ||
		strings.Contains(lower, "no such command") || strings.Contains(lower, "can't open configuration") ||
		strings.Contains(lower, "failed to open configuration") {
		return fmt.Errorf("FRR %s validation failed (%v) %.700s", name, err, output)
	}
	return nil
}

func (m *routerState) review(r *policy.Routing) (string, error) {
	if err := m.conflicts(); err != nil {
		return "", err
	}
	version := frrVersion()
	if version == "" {
		return "", errors.New("FRR 10 unavailable. Run sudo firewall404-activate --modules (1)")
	}
	configs, err := routingConfig(r)
	if err != nil {
		return "", err
	}
	if configs["bgpd"] != "" && useBGPVTYCheck(version) {
		configs["vtysh"] = "!\n"
	}
	dir, err := routerFiles(configs)
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	var text strings.Builder
	fmt.Fprintf(&text, "\n%s · IPv4 forwarding only, table 214. Default routes excluded.\n", version)
	for _, name := range []string{"zebra", "bgpd", "ospfd"} {
		cfg, ok := configs[name]
		if !ok {
			continue
		}
		if err := checkRouterConfig(dir, name, version); err != nil {
			return "", err
		}
		fmt.Fprintf(&text, "%s\n%s", name, cfg)
	}
	return text.String(), nil
}

// FRR's local VTY protocol returns three NUL bytes and a status byte.
// Commands are fixed here, never accepted from the control socket.
func (m *routerState) show(name, query string) (string, error) {
	conn, err := net.DialTimeout("unix", m.dir+"/s/"+name+".vty", 350*time.Millisecond)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err = io.WriteString(conn, query+"\x00"); err != nil {
		return "", err
	}
	var out []byte
	buf := make([]byte, 4096)
	for len(out) < 128<<10 {
		n, err := conn.Read(buf)
		if err != nil {
			return "", err
		}
		out = append(out, buf[:n]...)
		if end := len(out) - 4; end >= 0 && bytes.Equal(out[end:end+3], []byte{0, 0, 0}) {
			if out[end+3] != 0 {
				return "", errors.New("FRR status query failed")
			}
			return strings.TrimSpace(string(out[:end])), nil
		}
	}
	return string(out[:128<<10]) + "\n[truncated]", nil
}
func (m *routerState) status() RoutingStatus {
	report := RoutingStatus{Version: frrVersion(), Error: m.failure}
	if len(m.children) == 0 {
		return report
	}
	if err := m.health(); err != nil {
		report.Error = err.Error()
		return report
	}
	report.Running = true
	for _, c := range m.children {
		var err error
		switch c.name {
		case "bgpd":
			report.BGP, err = m.show(c.name, "show bgp ipv4 unicast summary")
		case "ospfd":
			report.OSPF, err = m.show(c.name, "show ip ospf neighbor")
		case "zebra":
			for _, proto := range []string{"bgp", "ospf"} {
				var routes string
				routes, err = m.show(c.name, "show ip route "+proto)
				if err != nil {
					break
				}
				report.Routes += routes + "\n"
			}
		}
		if err != nil {
			report.Error = err.Error()
		}
	}
	return report
}

func (m *routerState) health() error {
	if len(m.children) == 0 {
		return errors.New("FRR is not running")
	}
	for _, c := range m.children {
		select {
		case <-c.done:
			return fmt.Errorf("FRR %s stopped. %.600s", c.name, c.log.String())
		default:
		}
	}
	return nil
}
func (m *routerState) stop() error {
	var problem error
	if m.managed {
		problem = removeRouterRules()
	}
	for _, c := range slices.Backward(m.children) {
		select {
		case <-c.done:
			continue
		default:
		}
		if c.unit != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := exec.CommandContext(ctx, "/usr/bin/systemctl", "stop", c.unit).Run()
			cancel()
			if err != nil {
				problem = errors.Join(problem, err)
			}
		} else {
			_ = c.cmd.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-c.done:
		case <-time.After(3 * time.Second):
			if c.unit != "" {
				return errors.New("FRR unit did not stop")
			}
			_ = c.cmd.Process.Kill()
			<-c.done
		}
	}
	m.children = nil
	if m.dir != "" {
		os.RemoveAll(m.dir)
		m.dir = ""
	}
	if problem == nil {
		m.managed = false
	}
	return problem
}

func (m *routerState) set(r *policy.Routing) (err error) {
	m.failure = ""
	defer func() {
		if err != nil {
			err = errors.Join(err, m.stop())
			m.failure = err.Error()
		}
	}()
	if err = m.stop(); err != nil || r == nil {
		return err
	}
	if frrVersion() == "" {
		return errors.New("FRR 10 unavailable. Run sudo firewall404-activate --modules (1)")
	}
	if err = m.conflicts(); err != nil {
		return err
	}
	configs, err := routingConfig(r)
	if err != nil {
		return err
	}
	m.dir, err = routerFiles(configs)
	if err != nil {
		return err
	}
	m.managed = true
	for _, name := range []string{"zebra", "bgpd", "ospfd"} {
		if configs[name] == "" {
			continue
		}
		c := routerCommand(context.Background(), m.dir, name, false)
		if err = c.cmd.Start(); err != nil {
			return err
		}
		m.children = append(m.children, c)
		go func() { _ = c.cmd.Wait(); close(c.done) }()
		until := time.Now().Add(5 * time.Second)
		for {
			if err = m.health(); err != nil {
				return err
			}
			if _, err = m.show(name, "show version"); err == nil {
				break
			}
			if time.Now().After(until) {
				return fmt.Errorf("%s readiness: %w", name, err)
			}
			time.Sleep(80 * time.Millisecond)
		}
	}
	for _, rule := range routerRules() {
		if err = nl.RuleAdd(&rule); err != nil {
			return err
		}
	}
	rules, err := nl.RuleList(nl.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, want := range routerRules() {
		if !slices.ContainsFunc(rules, func(actual nl.Rule) bool { return routerMatch(actual, want) }) {
			return errors.New("FRR forwarding selector failed readback")
		}
	}
	return m.health()
}
