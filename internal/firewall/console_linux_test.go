package firewall

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"firewall404/internal/panel"
)

func TestSafeClient(t *testing.T) {
	if os.Getenv("FIREWALL404_SAFE_NS") != "yes" || os.Getenv("FW404_SAFE_PEER") != "yes" {
		t.SkipNow()
	}
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		return
	}
	routeAddr(t, "client0", "192.0.2.2/24")
	for sc.Scan() {
		c, err := net.DialTimeout("tcp4", "192.0.2.1:"+sc.Text(), 900*time.Millisecond)
		if err == nil {
			c.Close()
		}
		fmt.Println(err == nil)
	}
}

func TestSafeTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_SAFE_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("use an empty root namespace")
	}
	peer := exec.Command(os.Args[0], "-test.run=^TestSafeClient$")
	peer.Env = append(os.Environ(), "FW404_SAFE_PEER=yes")
	peer.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	in, _ := peer.StdinPipe()
	out, _ := peer.StdoutPipe()
	peer.Stderr = os.Stderr
	if err = peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); peer.Wait() }()
	routeIP(t, "link", "add", "server0", "type", "veth", "peer", "name", "client0")
	routeIP(t, "link", "set", "client0", "netns", strconv.Itoa(peer.Process.Pid))
	routeAddr(t, "server0", "192.0.2.1/24")
	fmt.Fprintln(in, "start")
	sc := bufio.NewScanner(out)
	for _, port := range []string{"2222", "8443", "9001", "9002"} {
		ln, err := net.Listen("tcp4", "192.0.2.1:"+port)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	probe := func(port string, ok bool) {
		t.Helper()
		fmt.Fprintln(in, port)
		if !sc.Scan() || sc.Text() != strconv.FormatBool(ok) {
			t.Fatalf("port %s got %q want %t", port, sc.Text(), ok)
		}
	}
	if _, err = nft("table inet admin { chain guard { type filter hook input priority -15; policy accept; tcp dport 9002 drop; }\n}\n", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	foreign := func() string {
		raw, err := nft("", "-a", "list", "table", "inet", "admin")
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	before := foreign()
	probe("9001", true)
	probe("9002", false)
	k := NewKernel([]int{22, 2222, 8443})
	k.Panel = panel.Config{Host: netip.MustParseAddr("192.0.2.1"), Port: 8443, Allow: "192.0.2.8"}
	for _, backend := range []string{"nft", "iptables"} {
		s := config("1")
		s.Backend = backend
		s.Rules = s.Rules[:1]
		s.Rules[0].Proto = "tcp"
		s.Rules[0].DPort = "9001"
		if _, err = k.Install(s, time.Now().UnixMilli(), false); err != nil {
			t.Fatal(err)
		}
		e := Engine{kernel: k, current: record{Snapshot: s}, now: time.Now, active: []int64{1}}
		probe("9001", false)
		r, err := e.Console(Request{Op: "safe/pause"})
		if err != nil {
			t.Fatal(err)
		}
		probe("9001", true)
		probe("2222", true)
		probe("8443", false)
		probe("9002", false)
		if before != foreign() {
			t.Fatal("admin rule changed during pause")
		}
		if _, err = e.Console(Request{Op: "safe/keep", Next: r.Proof}); err != nil {
			t.Fatal(err)
		}
		if _, err = e.Console(Request{Op: "safe/resume"}); err != nil {
			t.Fatal(err)
		}
		probe("9001", false)
		if before != foreign() || strings.Contains(before, "firewall404") {
			t.Fatal("foreign rules changed")
		}
		t.Log(backend, "TCP blocked, reachable during pause, blocked after resume. SSH, panel restrictions and admin table preserved")
	}
}
