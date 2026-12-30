package firewall

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"firewall404/internal/ha"
	"firewall404/internal/policy"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func testTunnel(t *testing.T, id int, key wgtypes.Key, pubs []wgtypes.Key) {
	routeIP(t, "link", "add", "sync0", "type", "wireguard")
	port := 51820
	cfg := wgtypes.Config{PrivateKey: &key, ListenPort: &port}
	for j, p := range pubs {
		if id == j+1 {
			continue
		}
		_, allowed, _ := net.ParseCIDR(fmt.Sprintf("10.40.0.%d/32", j+1))
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: p, Endpoint: &net.UDPAddr{IP: net.IPv4(192, 0, 2, byte(j+1)), Port: port}, AllowedIPs: []net.IPNet{*allowed}})
	}
	c, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.ConfigureDevice("sync0", cfg); err != nil {
		t.Fatal(err)
	}
	routeAddr(t, "sync0", fmt.Sprintf("10.40.0.%d/24", id))
}
func TestHAPeer(t *testing.T) {
	id, _ := strconv.Atoi(os.Getenv("FW404_HA_NODE"))
	if id == 0 || os.Getenv("FIREWALL404_HA_NS") != "yes" {
		t.SkipNow()
	}
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		return
	}
	routeIP(t, "link", "set", "lo", "up")
	routeAddr(t, "lan0", fmt.Sprintf("192.0.2.%d/24", id))
	if id == 4 {
		routeIP(t, "addr", "add", "198.51.100.3/32", "dev", "lo")
		routeIP(t, "route", "add", "192.0.2.3/32", "via", "192.0.2.254")
		ln, err := net.Listen("tcp4", "198.51.100.3:41000")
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
				go func() { io.Copy(c, c); c.Close() }()
			}
		}()
		fmt.Println("ready")
		for sc.Scan() {
			fmt.Println(strings.ReplaceAll(routeIP(t, "neigh", "show"), "\n", " "))
		}
		return
	}
	var keys []wgtypes.Key
	for _, v := range strings.Fields(sc.Text()) {
		k, err := wgtypes.ParseKey(v)
		if err != nil {
			t.Fatal("test tunnel setup")
		}
		keys = append(keys, k)
	}
	testTunnel(t, id, keys[0], keys[1:])
	for _, path := range []string{"ip_forward", "conf/all/send_redirects", "conf/lan0/send_redirects"} {
		value := "0"
		if path == "ip_forward" {
			value = "1"
		}
		if err := os.WriteFile("/proc/sys/net/ipv4/"+path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	routeIP(t, "route", "add", "198.51.100.3/32", "via", "192.0.2.4")
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader("table inet lab { chain f { type filter hook forward priority 0; policy drop; ct state established,related counter accept; tcp flags syn counter accept; ct state invalid counter drop; counter drop; }\n}\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if os.Getenv("FW404_HA_LAB_LIBERAL") == "yes" {
		if err := os.WriteFile("/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal", []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h := &policy.HA{Device: "lan0", VIP: "192.0.2.254", Link: "sync0", Local: fmt.Sprintf("10.40.0.%d", id), Peer: fmt.Sprintf("10.40.0.%d", 3-id), Witness: "10.40.0.3", VRID: 44}
	z := &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "LAN", Interfaces: []string{"lan0"}}}, HA: h}
	if err := z.Validate(); err != nil {
		t.Fatal(err)
	}
	var pair pairState
	defer pair.close()
	fmt.Println("ready")
	for sc.Scan() {
		switch sc.Text() {
		case "start", "maintenance":
			h.Maintenance = sc.Text() == "maintenance"
			if err := pair.set(policy.Snapshot{Zones: z}); err != nil {
				t.Fatal(err)
			}
			fmt.Println("started")
		case "state":
			st := pair.status()
			_, vip, _ := haVIP(h)
			fmt.Printf("%t %t %t %t %t %s %s\n", st.Active, vip != nil, st.WitnessOnline, st.Master, st.PeerReady, st.Owner, st.Error)
		case "flow":
			out, _ := exec.Command("nft", "list", "chain", "inet", "lab", "f").CombinedOutput()
			fmt.Println(strings.ReplaceAll(string(out), "\n", " "))
		case "stateful":
			out, err := exec.Command("/usr/sbin/conntrack", "-L", "-p", "tcp").CombinedOutput()
			if err != nil {
				t.Fatal(err, string(out))
			}
			found := false
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "dst=198.51.100.3") && strings.Contains(line, "ESTABLISHED") {
					found = true
				}
			}
			fmt.Println(found)
		case "isolate":
			routeIP(t, "link", "set", "sync0", "down")
			fmt.Println("isolated")
		case "stop":
			pair.close()
			fmt.Println("stopped")
		}
	}
}
func TestHATraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_HA_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("requires empty root network namespace")
	}
	routeIP(t, "link", "set", "lo", "up")
	routeIP(t, "link", "add", "lab0", "type", "bridge")
	routeAddr(t, "lab0", "192.0.2.3/24")
	var priv, pub []wgtypes.Key
	for i := 0; i < 3; i++ {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		priv = append(priv, k)
		pub = append(pub, k.PublicKey())
	}
	testTunnel(t, 3, priv[2], pub)
	start := func(id int) func(string) string {
		p := exec.Command(os.Args[0], "-test.run=^TestHAPeer$")
		p.Env = append(os.Environ(), fmt.Sprintf("FW404_HA_NODE=%d", id))
		p.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		p.Stderr = os.Stderr
		in, _ := p.StdinPipe()
		out, _ := p.StdoutPipe()
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close(); p.Wait() })
		name := fmt.Sprintf("node%d", id)
		routeIP(t, "link", "add", name, "type", "veth", "peer", "name", "lan0")
		routeIP(t, "link", "set", "lan0", "netns", strconv.Itoa(p.Process.Pid))
		routeIP(t, "link", "set", name, "master", "lab0")
		routeIP(t, "link", "set", name, "up")
		scanner := bufio.NewScanner(out)
		ask := func(s string) string {
			fmt.Fprintln(in, s)
			if !scanner.Scan() {
				t.Fatal("peer stopped", id)
			}
			r := scanner.Text()
			if strings.HasPrefix(r, "--- FAIL") {
				in.Close()
				for scanner.Scan() {
					t.Log(scanner.Text())
				}
				t.Fatal("node failed", id)
			}
			return r
		}
		init := "init"
		if id != 4 {
			init = fmt.Sprint(priv[id-1].String(), " ", pub[0].String(), " ", pub[1].String(), " ", pub[2].String())
		}
		if ask(init) != "ready" {
			t.Fatal("init")
		}
		return ask
	}
	a, b := start(1), start(2)
	server := start(4)
	go func() {
		if err := ha.Serve("sync0", "10.40.0.3", "10.40.0.1", "10.40.0.2"); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}()
	wait := func(primary, standby func(string) string, needPeer bool) {
		t.Helper()
		for i := 0; i < 37; i++ {
			x, y := primary("state"), standby("state")
			if i%5 == 0 {
				t.Log("active candidate", x, "other", y)
			}
			if strings.HasPrefix(x, "true true true true") && strings.HasPrefix(y, "false false") && (!needPeer || strings.HasPrefix(x, "true true true true true")) {
				return
			}
			if strings.HasPrefix(x, "true true") && strings.HasPrefix(y, "true true") {
				t.Fatal("duplicate VIP")
			}
			time.Sleep(time.Second)
		}
		t.Fatal("no unique owner")
	}
	t.Log(a("start"))
	wait(a, b, false)
	t.Log(b("start"))
	wait(a, b, true)
	routeIP(t, "route", "add", "198.51.100.3/32", "via", "192.0.2.254")
	c, err := net.DialTimeout("tcp4", "198.51.100.3:41000", 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo := func() {
		c.SetDeadline(time.Now().Add(7 * time.Second))
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		var buf [5]byte
		if _, err := io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "hello" {
			t.Log(server("arp"), a("flow"), b("flow"), routeIP(t, "neigh", "show"))
			t.Fatal("TCP continuity", err)
		}
		t.Log("same TCP connection received echo")
	}
	echo()
	for i := 0; i < 8 && b("stateful") != "true"; i++ {
		time.Sleep(time.Second)
	}
	if b("stateful") != "true" {
		t.Fatal("standby did not receive conntrack state")
	}
	t.Log("standby has ESTABLISHED flow")
	t.Log(a("maintenance"))
	wait(b, a, false)
	echo()
	t.Log(a("start"))
	wait(b, a, true)
	echo()
	if os.Getenv("FW404_HA_LAB_LIBERAL") != "yes" {
		t.Log("opening a new flow on the second primary with default strict TCP tracking")
		c.Close()
		c, err = net.DialTimeout("tcp4", "198.51.100.3:41000", 4*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		echo()
		time.Sleep(2 * time.Second)
	} else {
		t.Log("lab only: liberal TCP tracking for repeated handover of the original flow")
	}
	t.Log("before fault", a("stateful"), b("stateful"))
	t.Log(b("isolate"))
	wait(a, b, false)
	t.Log("after fault", a("stateful"), b("stateful"), server("arp"))
	echo()
	t.Log(a("stop"))
	if !strings.HasPrefix(a("state"), "false false") {
		t.Fatal("VIP survived shutdown")
	}
}
