package firewall

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"firewall404/internal/policy"
)

func routeIP(t *testing.T, args ...string) string {
	t.Helper()
	b, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatal(args, err, string(b))
	}
	return string(b)
}
func routeAddr(t *testing.T, name, cidr string) {
	routeIP(t, "link", "set", name, "up")
	routeIP(t, "addr", "add", cidr, "dev", name)
}
func TestFRRPeer(t *testing.T) {
	role := os.Getenv("FW404_ROUTER_PEER")
	if role == "" || os.Getenv("FIREWALL404_FRR_NS") != "yes" {
		t.SkipNow()
	}
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		return
	}
	routeIP(t, "link", "set", "lo", "up")
	if role == "client" {
		routeAddr(t, "eth0", "192.0.3.2/24")
		routeIP(t, "route", "add", "default", "via", "192.0.3.1")
		fmt.Println("ready")
		for sc.Scan() {
			c, err := net.DialTimeout("tcp4", sc.Text()+":42001", time.Second)
			if err != nil {
				fmt.Println("blocked")
				continue
			}
			c.SetDeadline(time.Now().Add(time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			c.Close()
			fmt.Print(line)
		}
		return
	}
	routeAddr(t, "eth0", "192.0.2.2/24")
	routeIP(t, "route", "add", "192.0.3.0/24", "via", "192.0.2.1")
	for i, addr := range []string{"198.51.100.1/24", "203.0.113.1/24", "10.44.0.1/24"} {
		dev := "net" + strconv.Itoa(i)
		routeIP(t, "link", "add", dev, "type", "veth", "peer", "name", "twin"+strconv.Itoa(i))
		routeIP(t, "link", "set", "twin"+strconv.Itoa(i), "up")
		routeAddr(t, dev, addr)
	}
	ln, err := net.Listen("tcp4", ":42001")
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
			fmt.Fprintln(c, "ok")
			c.Close()
		}
	}()
	cfg := &policy.Routing{RouterID: "192.0.2.2", ASN: 65002, Peers: []policy.BGPPeer{{Device: "eth0", Address: "192.0.2.1", RemoteAS: 65001, Import: "192.0.3.0/24", Export: "198.51.100.0/24,203.0.113.0/24"}}, Areas: []policy.OSPFArea{{Device: "eth0", Network: "192.0.2.0/24", Area: "0.0.0.0"}, {Device: "net2", Network: "10.44.0.0/24", Area: "0.0.0.0", Passive: true}}}
	var peer routerState
	defer peer.stop()
	if _, err := peer.review(cfg); err != nil {
		t.Fatal(err)
	}
	if err := peer.set(cfg); err != nil {
		t.Fatal(err)
	}
	fmt.Println("ready")
	for sc.Scan() {
		output, err := peer.show("bgpd", "show bgp ipv4 unicast")
		fmt.Println(err == nil && !strings.Contains(output, "192.0.3.0/24"))
	}
}

func TestBGPValidatorVersion(t *testing.T) {
	for version, want := range map[string]bool{
		"zebra version 10.5.1":         true,
		"zebra version 10.5.1 (build)": true,
		"zebra version 10.5.10":        false,
		"zebra version 10.3":           false,
		"":                             false,
	} {
		if useBGPVTYCheck(version) != want {
			t.Errorf("unexpected validator for %q", version)
		}
	}
}

func TestFRRTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_FRR_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("refusing nonempty namespace")
	}
	if raw, err := exec.Command("nft", "list", "ruleset").CombinedOutput(); err != nil || len(strings.TrimSpace(string(raw))) != 0 {
		t.Fatal("need an empty ruleset")
	}
	routeIP(t, "link", "set", "lo", "up")
	if err = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Run("reject invalid BGP syntax", func(t *testing.T) {
		version := frrVersion()
		dir, err := routerFiles(map[string]string{"bgpd": "hostname fw404-test\n", "vtysh": "!\n"})
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		if err := checkRouterConfig(dir, "bgpd", version); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "bgpd.conf"), []byte("fw404-invalid-command\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := checkRouterConfig(dir, "bgpd", version); err == nil {
			t.Fatal("accepted invalid BGP syntax")
		}
		if err := os.Rename(filepath.Join(dir, "bgpd.conf"), filepath.Join(dir, "invalid.conf")); err != nil {
			t.Fatal(err)
		}
		if err := checkRouterConfig(dir, "bgpd", version); err == nil {
			t.Fatal("accepted missing BGP configuration")
		}
	})
	launch := func(role, name, cidr string) func(string, string) {
		p := exec.Command(os.Args[0], "-test.run=^TestFRRPeer$")
		p.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		p.Env = append(os.Environ(), "FW404_ROUTER_PEER="+role)
		p.Stderr = os.Stderr
		in, _ := p.StdinPipe()
		out, _ := p.StdoutPipe()
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close(); p.Wait() })
		routeIP(t, "link", "add", name, "type", "veth", "peer", "name", "eth0")
		routeIP(t, "link", "set", "eth0", "netns", strconv.Itoa(p.Process.Pid))
		routeAddr(t, name, cidr)
		sc := bufio.NewScanner(out)
		probe := func(req, want string) {
			t.Helper()
			fmt.Fprintln(in, req)
			if !sc.Scan() || sc.Text() != want {
				t.Errorf("%s %s got %q want %q", role, req, sc.Text(), want)
				in.Close()
				for sc.Scan() {
					t.Log(sc.Text())
				}
				t.FailNow()
			}
			t.Log(role, req, want)
		}
		probe("init", "ready")
		return probe
	}
	peer := launch("router", "edge0", "192.0.2.1/24")
	client := launch("client", "lan0", "192.0.3.1/24")
	client("198.51.100.1", "blocked")
	path := filepath.Join(t.TempDir(), "rules.json")
	stable := policy.Snapshot{Format: 1, Revision: strings.Repeat("0", 32), Backend: "nft", Rules: []policy.Rule{}}
	if err = saveJSON(path, stable); err != nil {
		t.Fatal(err)
	}
	e, err := New(path, NewKernel([]int{22}))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	call := func(q Request) Reply {
		t.Helper()
		r, err := e.Handle(q)
		if err != nil {
			t.Fatal(q.Op, err)
		}
		return r
	}
	cfg := &policy.Routing{RouterID: "192.0.2.1", ASN: 65001, Peers: []policy.BGPPeer{{Device: "edge0", Address: "192.0.2.2", RemoteAS: 65002, Import: "198.51.100.0/24"}}, Areas: []policy.OSPFArea{{Device: "edge0", Network: "192.0.2.0/24", Area: "0.0.0.0"}}}
	apply := func(id string, c *policy.Routing) Request {
		next := stable
		next.Revision = strings.Repeat(id, 32)
		next.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "TRANSIT", Interfaces: []string{"edge0"}}, {Name: "LAN", Interfaces: []string{"lan0"}}}, Routing: c, Policies: []policy.ZonePolicy{{From: "LAN", To: "TRANSIT", Action: "accept"}}}
		q := Request{Op: "preview", Base: call(Request{Op: "status"}).Revision, Config: &next}
		q.ZoneProof = call(q).ZoneProof
		q.Op = "apply"
		r := call(q)
		return Request{Op: "confirm", Base: q.Base, Next: r.Pending}
	}
	routeIP(t, "rule", "add", "pref", "31999", "table", "main")
	if _, err := e.routing.review(cfg); err == nil {
		t.Fatal("foreign policy rule accepted")
	}
	routeIP(t, "rule", "del", "pref", "31999", "table", "main")
	decision := apply("1", cfg)
	for i := 0; i < 78; i++ {
		s := routeIP(t, "route", "show", "table", "all")
		if strings.Contains(s, "198.51.100.0/24") && strings.Contains(s, "10.44.0.0/24") {
			break
		}
		if i == 7 || i == 50 || i == 77 {
			t.Logf("status %+v\n%s", call(Request{Op: "routing"}).Routing, routeIP(t, "route", "show", "table", "all"))
		}
		time.Sleep(time.Second)
	}
	r := call(Request{Op: "routing"}).Routing
	t.Logf("status %+v", r)
	if !r.Running || r.Error != "" || !strings.Contains(r.Routes, "198.51.100.0/24") || !strings.Contains(r.Routes, "10.44.0.0/24") || strings.Contains(r.Routes, "203.0.113.0/24") || !strings.Contains(r.OSPF, "Full") {
		t.Fatal("unexpected learned routes")
	}
	if strings.Contains(routeIP(t, "route", "show", "table", "main"), "198.51.100") {
		t.Fatal("main table changed")
	}
	if strings.Contains(routeIP(t, "route", "show", "table", "main"), "10.44.0.0") {
		t.Fatal("OSPF overwrote main routes")
	}
	t.Log(routeIP(t, "rule"))
	peer("no export", "true")
	client("198.51.100.1", "ok")
	if conn, err := net.DialTimeout("tcp4", "198.51.100.1:42001", time.Second); err == nil {
		conn.Close()
		t.Fatal("host traffic used a forwarded-only route")
	}
	t.Log("local traffic stayed outside the dynamic table")
	client("203.0.113.1", "blocked")
	client("10.44.0.1", "ok")
	call(decision)
	edit := *cfg
	edit.Peers = append([]policy.BGPPeer(nil), cfg.Peers...)
	edit.Peers[0].Export = "192.0.3.0/24"
	if _, err := e.routing.review(&edit); err != nil {
		t.Fatal("active FRR review failed", err)
	}
	client("198.51.100.1", "ok")
	off := apply("2", nil)
	client("198.51.100.1", "blocked")
	off.Op = "cancel"
	call(off)
	if !call(Request{Op: "routing"}).Routing.Running {
		t.Fatal("cancel failed", call(Request{Op: "routing"}).Routing, routeIP(t, "rule"), routeIP(t, "route", "show", "table", "all"))
	}
	call(apply("3", nil))
	client("10.44.0.1", "blocked")
	call(apply("5", cfg))
	if err := e.routing.children[0].cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-e.routing.children[0].done
	if err := e.Tick(); err != nil {
		t.Fatal(err)
	}
	if e.routing.managed || call(Request{Op: "routing"}).Routing.Error == "" {
		t.Fatal("failed FRR process left forwarding active")
	}
	call(apply("6", nil))
	if !strings.Contains(routeIP(t, "route", "show", "table", "main"), "192.0.2.0/24") {
		t.Fatal("gateway lost its connected route")
	}
	t.Log("managed FRR failure detached policies and preserved the main route")
	if os.Getenv("FIREWALL404_FRR_TIMEOUT") == "yes" {
		apply("4", cfg)
		t.Log("waiting for 120-second FRR rollback")
		time.Sleep(121 * time.Second)
		if err := e.Tick(); err != nil {
			t.Fatal(err)
		}
		if call(Request{Op: "status"}).Pending != "" || call(Request{Op: "routing"}).Routing.Running {
			t.Fatal("expired FRR trial")
		}
		client("198.51.100.1", "blocked")
	}
	if strings.Contains(routeIP(t, "rule"), "lookup 214") {
		t.Fatal("policy route remains")
	}
}
