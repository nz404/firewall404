package firewall

import (
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"firewall404/internal/network"
)

func TestIPEcho(t *testing.T) {
	if os.Getenv("FW404_TEST_ECHO") != "provider" {
		t.Skip("ISP namespace helper")
	}
	for _, addr := range []string{"192.0.2.1:43044", "[2001:db8:44::1]:43044"} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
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
	time.Sleep(60 * time.Second)
}

func testFamilyEdits(t *testing.T, e *Engine, apply func(network.IPConfig) Request) {
	cmd := exec.Command("ip", "netns", "exec", "provider", os.Args[0], "-test.run=^TestIPEcho$")
	cmd.Env = append(os.Environ(), "FW404_TEST_ECHO=provider")
	cmd.Stdout = os.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	id := e.current.Managed.Uplinks[0].ID
	edit := func(ip network.IPConfig, accept bool) {
		q := apply(ip)
		if accept {
			for i := 0; i < 45; i++ {
				if e.verifyUplink(e.current.Trial.Network.Uplink.After) == nil {
					break
				}
				time.Sleep(300 * time.Millisecond)
			}
		} else {
			q.Op = "cancel"
		}
		if _, err := e.Handle(q); err != nil {
			t.Fatal(ip, err)
		}
		if e.current.Managed.Uplinks[0].ID != id {
			t.Fatal("profile replaced")
		}
	}
	probe := func(c net.Conn) {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("ip")); err != nil {
			t.Fatal(err)
		}
		var buf [2]byte
		if _, err := io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "ip" {
			t.Fatal("lost opposite family", err)
		}
	}
	dial := func(addr string) net.Conn {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		probe(c)
		return c
	}
	time.Sleep(500 * time.Millisecond)
	c4 := dial("192.0.2.1:43044")
	defer c4.Close()
	v6 := network.IPConfig{Family: "ipv6", Mode: "static", Address: "2001:db8:44::10/64", Metric: 100}
	edit(v6, true)
	probe(c4)
	if b, err := exec.Command("/usr/bin/ping", "-6", "-c", "1", "-W", "3", "2001:db8:44::1").CombinedOutput(); err != nil {
		t.Fatal(string(b), err)
	}
	checkIPCounters(t, "ethlab", "192.0.2.1", "2001:db8:44::1")
	c6 := dial("[2001:db8:44::1]:43044")
	defer c6.Close()
	v4 := e.current.Managed.Uplinks[0].family("ipv4")
	v4.DNS = "192.0.2.53"
	edit(v4, true)
	probe(c6)
	v4.Metric++
	edit(v4, false)
	probe(c6)
	v6.DNS = "2001:db8:44::53"
	edit(v6, true)
	probe(c4)
	report := e.uplinkStatus(true)
	if len(report.Ages) == 0 || len(report.Neighbors) == 0 {
		t.Fatal("missing address age or neighbor data", report)
	}
	edit(network.IPConfig{Family: "ipv4", Mode: "dhcp", Metric: 110, Default: true}, true)
	probe(c6)
	fresh4 := dial("192.0.2.1:43044")
	defer fresh4.Close()
	edit(network.IPConfig{Family: "ipv6", Mode: "disabled"}, true)
	probe(fresh4)
	t.Log("same TCP sockets survived opposite-family edits")
}
