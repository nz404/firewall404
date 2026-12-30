//go:build linux

// Integration test for an empty throw-away VM only. Opt-in, no shell.
package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/identity"
	"firewall404/internal/policy"
)

func cmd(t *testing.T, name string, args ...string) string {
	t.Helper()
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v %s", name, args, err, output)
	}
	return string(output)
}

// This child has an isolated network stack, connected via veth only.
func TestPeer(t *testing.T) {
	if os.Getenv("FW404_PEER") != "1" {
		t.SkipNow()
	}
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		switch scanner.Text() {
		case "init":
			cmd(t, "ip", "link", "set", "client0", "up")
			cmd(t, "ip", "addr", "add", "192.0.2.2/24", "dev", "client0")
			cmd(t, "ip", "-6", "addr", "add", "2001:db8::2/64", "dev", "client0", "nodad")
		case "udp4", "udp6":
			v6 := scanner.Text() == "udp6"
			ip, normal, snat := "192.0.2.2", "192.0.2.1", "192.0.2.10"
			if v6 {
				ip, normal, snat = "2001:db8::2", "2001:db8::1", "2001:db8::10"
			}
			listener, err := net.ListenUDP(scanner.Text(), &net.UDPAddr{IP: net.ParseIP(ip), Port: 51234})
			if err != nil {
				t.Fatal(err)
			}
			fmt.Println("peer-ready")
			listener.SetReadDeadline(time.Now().Add(5 * time.Second))
			seen := map[byte]bool{}
			for i := 0; i < 2; i++ {
				var packet [1]byte
				_, remote, err := listener.ReadFromUDP(packet[:])
				if err != nil {
					t.Fatal(err)
				}
				want := normal
				if packet[0] == 1 {
					want = snat
				}
				if remote.IP.String() != want {
					t.Fatalf("packet %d got source %s want %s", packet[0], remote.IP, want)
				}
				seen[packet[0]] = true
			}
			listener.Close()
			if !seen[1] || !seen[2] {
				t.Fatal("UDP probe incomplete")
			}
		case "filtered", "open":
			for _, host := range []string{"192.0.2.1", "2001:db8::1"} {
				for _, port := range []string{"22", "8080", "8888", "2222", "50000", "50001", "50002", "50003"} {
					expected := port != "50001"
					if scanner.Text() == "open" {
						expected = port != "50002" && port != "50003"
					}
					c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 1400*time.Millisecond)
					if c != nil {
						c.Close()
					}
					if (err == nil) != expected {
						t.Fatalf("unexpected connectivity %s port %s: %v", host, port, err)
					}
				}
			}
		}
		fmt.Println("peer-ok")
	}
}

func TestDaemonVM(t *testing.T) {
	if os.Getenv("FIREWALL404_DISPOSABLE_VM") != "yes" {
		t.Skip("requires a disposable Linux VM")
	}
	if os.Getuid() != 0 {
		t.Fatal("requires root in the VM")
	}
	for _, path := range []string{identity.State, identity.Socket} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("refuse existing installation")
		}
	}
	if s := cmd(t, "nft", "list", "ruleset"); strings.TrimSpace(s) != "" {
		t.Fatal("requires empty nft ruleset")
	}
	if !strings.Contains(cmd(t, "iptables", "--version"), "nf_tables") {
		t.Fatal("requires iptables-nft")
	}
	account, err := user.Lookup(identity.User)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(account.Uid)
	gid, _ := strconv.Atoi(account.Gid)
	if uid == 0 || gid == 0 {
		t.Fatal("unsafe account")
	}
	peer := exec.Command(os.Args[0], "-test.run=^TestPeer$")
	peer.Env = append(os.Environ(), "FW404_PEER=1")
	peer.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	in, err := peer.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := peer.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	peer.Stderr = os.Stderr
	if err = peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); peer.Process.Kill(); peer.Wait() }()
	reader := bufio.NewScanner(out)
	probe := func(task string) {
		fmt.Fprintln(in, task)
		if !reader.Scan() || reader.Text() != "peer-ok" {
			t.Fatalf("peer %s failed: %s", task, reader.Text())
		}
	}
	cmd(t, "ip", "link", "add", "wan0", "type", "veth", "peer", "name", "client0")
	cmd(t, "ip", "link", "set", "client0", "netns", strconv.Itoa(peer.Process.Pid))
	cmd(t, "ip", "link", "set", "wan0", "up")
	cmd(t, "ip", "addr", "add", "192.0.2.1/24", "dev", "wan0")
	cmd(t, "ip", "-6", "addr", "add", "2001:db8::1/64", "dev", "wan0", "nodad")
	cmd(t, "ip", "link", "set", "lo", "up")
	cmd(t, "ip", "addr", "add", "198.51.100.2/32", "dev", "lo")
	cmd(t, "ip", "-6", "addr", "add", "2001:db8:2::2/128", "dev", "lo", "nodad")
	probe("init")
	outbound := func() {
		for _, network := range []string{"udp4", "udp6"} {
			peerIP, src, masq := "192.0.2.2", "192.0.2.1", "198.51.100.2"
			if network == "udp6" {
				peerIP, src, masq = "2001:db8::2", "2001:db8::1", "2001:db8:2::2"
			}
			fmt.Fprintln(in, network)
			if !reader.Scan() || reader.Text() != "peer-ready" {
				t.Fatal("UDP listener", reader.Text())
			}
			for i, address := range []string{src, masq} {
				conn, err := net.DialUDP(network, &net.UDPAddr{IP: net.ParseIP(address)}, &net.UDPAddr{IP: net.ParseIP(peerIP), Port: 51234})
				if err != nil {
					t.Fatal(err)
				}
				_, err = conn.Write([]byte{byte(i + 1)})
				conn.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			if !reader.Scan() || reader.Text() != "peer-ok" {
				t.Fatal("UDP source verification", reader.Text())
			}
		}
		t.Log("PASS UDP SNAT and MASQUERADE on IPv4 and IPv6")
	}
	for _, port := range []string{"22", "8080", "2222", "8888", "50000", "50001"} {
		listener, err := net.Listen("tcp", ":"+port)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			for {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	cmd(t, "nft", "add", "table", "inet", "admin_test")
	cmd(t, "iptables", "-N", "ADMIN_TEST")
	cmd(t, "iptables", "-A", "ADMIN_TEST", "-j", "RETURN")
	cmd(t, "iptables", "-P", "FORWARD", "DROP")
	cmd(t, "firewall404d", "-init")
	start := func() *exec.Cmd {
		d := exec.Command("firewall404d")
		d.Env = append(os.Environ(), "FIREWALL404_PORT=8888", "FIREWALL404_HOST=::", "FIREWALL404_PROTECTED_PORTS=2222,8080")
		d.Stderr = os.Stderr
		if err := d.Start(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 100; i++ {
			if _, e := os.Stat(identity.Socket); e == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		return d
	}
	daemon := start()
	defer func() { daemon.Process.Signal(syscall.SIGTERM); daemon.Wait() }()
	request := func(id int, q firewall.Request) (firewall.Reply, error) {
		b, _ := json.Marshal(q)
		c := exec.Command("firewall404ctl")
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(id), Gid: uint32(gid)}}
		c.Stdin = bytes.NewReader(b)
		var r firewall.Reply
		output, err := c.CombinedOutput()
		if err != nil {
			return r, fmt.Errorf("%v %s", err, output)
		}
		err = json.Unmarshal(output, &r)
		return r, err
	}
	send := func(q firewall.Request) firewall.Reply {
		t.Helper()
		r, err := request(uid, q)
		if err != nil {
			t.Fatal(q.Op, err)
		}
		return r
	}
	status := firewall.Request{Op: "status"}
	first := send(status)
	if first.Pending != "" || first.Revision != strings.Repeat("0", 32) {
		t.Fatal(first)
	}
	if _, err := request(uid+1, status); err == nil {
		t.Fatal("foreign UID in same group accepted")
	}
	t.Log("PASS peer credentials")
	rules := []policy.Rule{
		{ID: 1, Family: "both", Type: "filter", Proto: "tcp", Chain: "input", Action: "drop", Priority: 100},
		{ID: 2, Family: "both", Type: "filter", Proto: "tcp", Chain: "input", Action: "accept", DPort: "50000", Priority: 10, Logging: 1, Rate: 100, Connections: 50},
		{ID: 3, Family: "both", Type: "redirect", Proto: "tcp", DPort: "50002", DestPort: "50000"},
		{ID: 4, Family: "both", Type: "dnat", Proto: "tcp", DPort: "50003", Destination: "192.0.2.1", Destination6: "2001:db8::1", DestPort: "50000"},
		{ID: 5, Family: "both", Type: "masquerade", Proto: "all", Out: "wan0", Sources: "198.51.100.0/24", Sources6: "2001:db8:2::/64"},
		{ID: 6, Family: "both", Type: "snat", Proto: "udp", Out: "wan0", ToSource: "192.0.2.10", ToSource6: "2001:db8::10"},
		{ID: 7, Family: "both", Type: "filter", Proto: "udp", DPort: "5300-5305", Chain: "forward", Action: "reject"},
	}
	change := func(base, backend, digit string) string {
		next := strings.Repeat(digit, 32)
		q := firewall.Request{Op: "preview", Base: base, Config: &policy.Snapshot{Format: 1, Backend: backend, Revision: next, Rules: rules}}
		if send(q).Preview == "" {
			t.Fatal("empty preview")
		}
		q.Op = "apply"
		res := send(q)
		if res.Pending != next || res.Deadline <= res.Now || res.Deadline-res.Now > 120000 {
			t.Fatal(res)
		}
		return next
	}
	probe("open")
	nftRev := change(first.Revision, "nft", "1")
	probe("filtered")
	outbound()
	send(firewall.Request{Op: "confirm", Base: first.Revision, Next: nftRev})
	hits := send(firewall.Request{Op: "counters"}).Counters
	for _, id := range []int64{1, 2, 3, 4, 5, 6} {
		if hits[id].Packets == 0 {
			t.Fatal("missing counter", id, hits)
		}
	}
	t.Log("PASS IPv4 and IPv6 management, INPUT, DNAT, redirect and counters")
	xtRev := change(nftRev, "iptables", "2")
	probe("filtered")
	outbound()
	send(firewall.Request{Op: "cancel", Base: nftRev, Next: xtRev})
	cmd(t, "nft", "list", "table", "ip", identity.Table)
	t.Log("PASS iptables-nft switch and cancel")
	change(nftRev, "iptables", "3")
	daemon.Process.Kill()
	daemon.Wait()
	daemon = start()
	time.Sleep(time.Second)
	if s := send(status); s.Pending != "" || s.Revision != nftRev {
		t.Fatal(s)
	}
	cmd(t, "nft", "list", "table", "ip6", identity.Table)
	t.Log("PASS restart with unconfirmed transaction")
	rules = []policy.Rule{}
	change(nftRev, "nft", "4")
	probe("open")
	// No client requests for longer than the confirmation window.
	time.Sleep(122 * time.Second)
	probe("filtered")
	if s := send(status); s.Pending != "" || s.Revision != nftRev {
		t.Fatal(s)
	}
	cmd(t, "nft", "list", "table", "inet", "admin_test")
	cmd(t, "iptables", "-C", "ADMIN_TEST", "-j", "RETURN")
	if !strings.Contains(cmd(t, "iptables", "-S", "FORWARD"), "-P FORWARD DROP") {
		t.Fatal("changed external policy")
	}
	t.Log("PASS unattended 120-second rollback and foreign rules")
}
