//go:build linux

package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

func zoneListener(t *testing.T, port string) {
	t.Helper()
	l, err := net.Listen("tcp", ":"+port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
}

func zoneAddr(id, host string, v6 bool) string {
	if v6 {
		return "2001:db8:" + id + "::" + host
	}
	return "192.0." + id + "." + host
}

func zoneLink(t *testing.T, dev, id, host string) {
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+dev+"/accept_dad", []byte("0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd(t, "ip", "link", "set", dev, "up")
	cmd(t, "ip", "addr", "add", zoneAddr(id, host, false)+"/24", "dev", dev)
	cmd(t, "ip", "-6", "addr", "add", zoneAddr(id, host, true)+"/64", "dev", dev, "nodad")
}

// Peer processes are created with CLONE_NEWNET. Only the test harness uses
// subprocesses for wiring. All packet checks use real kernel sockets.
func TestZonePeer(t *testing.T) {
	id := os.Getenv("FW404_ZONE_PEER")
	if id == "" {
		t.SkipNow()
	}
	scanner := bufio.NewScanner(os.Stdin)
	var held net.Conn
	for scanner.Scan() {
		task := scanner.Text()
		if os.Getenv("FIREWALL404_WAN_NS") == "yes" && strings.HasPrefix(task, "wan-") {
			wanPeerTask(t, id, task)
			continue
		}
		if strings.HasPrefix(task, "wg ") {
			wgClient(t, task[3:])
			fmt.Println("configured")
			continue
		}
		if task == "dmz-dns" || task == "forced" || task == "blocked" || task == "dns-tcp" || task == "wan-tcp" || task == "upstream" || task == "forwarded" || task == "compete" || task == "dynamic" || task == "dns" || task == "dhcp" {
			fmt.Println(serviceQuery(t, task))
			continue
		}
		if task == "init" {
			cmd(t, "ip", "link", "set", "lo", "up")
			zoneLink(t, "peer0", id, "2")
			cmd(t, "ip", "route", "add", "default", "via", zoneAddr(id, "1", false))
			cmd(t, "ip", "-6", "route", "add", "default", "via", zoneAddr(id, "1", true))

			zoneListener(t, "41000")
			zoneListener(t, "41001")
			if os.Getenv("FIREWALL404_CAKE_NS") == "yes" {
				cakeListener(t)
			}
			if os.Getenv("FIREWALL404_PROTECTION_NS") == "yes" {
				zoneListener(t, "853")
				zoneListener(t, "443")
			}
			fmt.Println("ready")
			continue
		}
		if task == "udp4" || task == "udp6" {
			six := task == "udp6"
			src, dst := 67, 68
			if six {
				src, dst = 547, 546
			}
			c, err := net.DialUDP(task, &net.UDPAddr{IP: net.ParseIP(zoneAddr(id, "2", six)), Port: src}, &net.UDPAddr{IP: net.ParseIP(zoneAddr(id, "1", six)), Port: dst})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.Write([]byte("reply")); err != nil {
				t.Fatal(err)
			}
			c.Close()
			fmt.Println("sent")
			continue
		}
		op, addr, _ := strings.Cut(task, " ")
		c := held
		if op != "reuse" {
			var err error
			c, err = net.DialTimeout("tcp", addr, 1800*time.Millisecond)
			if err != nil {
				if e, ok := err.(net.Error); ok && e.Timeout() {

					fmt.Println("timeout")
					continue
				}
				fmt.Fprintln(os.Stderr, err)
				t.Fatal(err)
			}
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("zone")); err != nil {
			t.Fatal(err)
		}
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "zone" {
			t.Fatal("echo", err)
		}
		if op == "hold" {
			held = c
		} else {
			c.Close()
		}
		fmt.Println("echo")
	}
}

func zonePeer(t *testing.T, id, dev string) func(string, string) {
	p := exec.Command(os.Args[0], "-test.run=^TestZonePeer$")
	p.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	p.Env = append(os.Environ(), "FW404_ZONE_PEER="+id)
	p.Stderr = os.Stderr
	in, err := p.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := p.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); p.Process.Kill(); p.Wait() })
	cmd(t, "ip", "link", "add", dev, "type", "veth", "peer", "name", "peer0")
	cmd(t, "ip", "link", "set", "peer0", "netns", strconv.Itoa(p.Process.Pid))
	zoneLink(t, dev, id, "1")
	scanner := bufio.NewScanner(out)
	probe := func(task, want string) {
		t.Helper()
		if _, e := fmt.Fprintln(in, task); e != nil {
			t.Fatal(e)
		}
		if strings.HasPrefix(task, "wg ") {
			task = "wg [redacted]"
		}
		if !scanner.Scan() || scanner.Text() != want {
			t.Fatalf("%s %s got %q, want %s", dev, task, scanner.Text(), want)
		}
		t.Log(dev, task, want)
	}
	probe("init", "ready")
	return probe
}

func TestZoneTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_ZONE_NS") != "yes" {
		t.Skip("requires a fresh Linux network namespace")
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" || strings.TrimSpace(cmd(t, "nft", "list", "ruleset")) != "" {
		t.Fatal("refusing non-empty namespace", err)
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	wan := zonePeer(t, "2", "wan0")
	lan := zonePeer(t, "3", "lan0")
	dmz := zonePeer(t, "4", "dmz0")
	for _, p := range []string{"22", "2222", "9443", "41000"} {
		zoneListener(t, p)
	}
	for _, path := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		if err = os.WriteFile("/proc/sys/net/"+path, []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd(t, "nft", "add", "table", "inet", "admin_test")
	cmd(t, "nft", "add", "table", "ip", "filter")
	cmd(t, "nft", "add", "chain", "ip", "filter", "FORWARD", "{ type filter hook forward priority filter; policy accept; }")
	cmd(t, "nft", "add", "rule", "ip", "filter", "FORWARD", "iifname", "wan0", "accept")
	stable := policy.Snapshot{Format: 1, Revision: strings.Repeat("0", 32), Backend: "nft", Rules: []policy.Rule{}}
	path := filepath.Join(t.TempDir(), "rules.json")
	raw, _ := json.Marshal(stable)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	k := firewall.NewKernel([]int{22, 2222, 9443})
	k.Panel = panel.Config{Host: netip.MustParseAddr("::"), Port: 9443, Allow: "192.0.2.2,2001:db8:2::2"}
	e, err := firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	send := func(q firewall.Request) firewall.Reply {
		t.Helper()
		r, err := e.Handle(q)
		if err != nil {
			t.Fatal(q.Op, err)
		}
		return r
	}
	next := stable
	next.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{
		{Name: "WAN", Interfaces: []string{"wan0"}}, {Name: "LAN", Interfaces: []string{"lan0"}}, {Name: "DMZ", Interfaces: []string{"dmz0"}},
	}, Policies: []policy.ZonePolicy{{From: "DMZ", To: "WAN", Action: "accept"}},
		Rules: []policy.ZoneRule{{From: "WAN", To: "DMZ", Family: "both", Proto: "tcp", DPort: "41001", Action: "accept"}}}
	dial := func(id, host, port string, six bool) string {
		return "dial " + net.JoinHostPort(zoneAddr(id, host, six), port)
	}
	for i, backend := range []string{"nft", "iptables"} {
		next.Backend = backend
		next.Revision = strings.Repeat(strconv.Itoa(i+1), 32)
		q := firewall.Request{Op: "preview", Base: stable.Revision, Config: &next}
		if _, err := e.Handle(firewall.Request{Op: "apply", Base: stable.Revision, Config: &next}); err == nil {
			t.Fatal("applied without review")
		}
		q.ZoneProof = send(q).ZoneProof
		wan("hold 192.0.3.2:41000", "echo")
		for _, six := range []bool{false, true} {
			wan(dial("3", "2", "41000", six), "echo")
			wan(dial("2", "1", "41000", six), "echo")
			wan(dial("4", "2", "41000", six), "echo")
		}
		q.Op = "apply"
		if backend == "iptables" {
			// A shared parent with default DROP still needs the explicit LAN permit.
			cmd(t, "nft", "add", "chain", "ip", "filter", "FORWARD", "{ policy drop; }")
		}
		r := send(q)
		if r.Pending != next.Revision || r.Deadline <= r.Now || r.Deadline-r.Now > 120000 {
			t.Fatal(r)
		}
		wan("reuse", "echo")
		for _, network := range []string{"udp4", "udp6"} {
			six := network == "udp6"
			port := 68
			if six {
				port = 546
			}
			c, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(zoneAddr("2", "1", six)), Port: port})
			if err != nil {
				t.Fatal(err)
			}
			wan(network, "sent")
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			var b [16]byte
			n, _, err := c.ReadFromUDP(b[:])
			c.Close()
			if err != nil || string(b[:n]) != "reply" {
				t.Fatal("DHCP reply ports", network, err)
			}
		}
		for _, six := range []bool{false, true} {
			wan(dial("3", "2", "41000", six), "timeout")
			wan(dial("2", "1", "41000", six), "timeout")
			lan(dial("2", "2", "41000", six), "echo")
			dmz(dial("2", "2", "41000", six), "echo")
			wan(dial("4", "2", "41000", six), "timeout")
			wan(dial("4", "2", "41001", six), "echo")
			for _, port := range []string{"22", "2222", "9443"} {
				wan(dial("2", "1", port, six), "echo")
			}
			lan(dial("3", "1", "9443", six), "timeout")
		}
		if backend == "iptables" {
			t.Log("waiting for real zone trial expiry")
			time.Sleep(time.Until(time.UnixMilli(r.Deadline)) + time.Second)
			if err := e.Tick(); err != nil {
				t.Fatal(err)
			}
			if got := send(firewall.Request{Op: "status"}); got.Pending != "" || got.Revision != stable.Revision {
				t.Fatal(got)
			}
			if !strings.Contains(cmd(t, "nft", "list", "chain", "ip", "filter", "FORWARD"), "policy drop") {
				t.Fatal("changed the shared policy")
			}
			cmd(t, "nft", "add", "chain", "ip", "filter", "FORWARD", "{ policy accept; }")
		} else {
			send(firewall.Request{Op: "cancel", Base: stable.Revision, Next: next.Revision})
		}
		wan("dial 192.0.3.2:41000", "echo")
		rules := cmd(t, "nft", "list", "ruleset")
		if !strings.Contains(rules, "admin_test") || !strings.Contains(rules, `iifname "wan0" accept`) || strings.Contains(rules, "firewall404_zones") {
			t.Fatal(rules)
		}
	}
}
