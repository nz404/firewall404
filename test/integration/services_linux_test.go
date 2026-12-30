package integration

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/policy"
)

func serviceQuery(t *testing.T, task string) string {
	if task == "dns-tcp" || task == "wan-tcp" {
		target := "192.0.3.1:53"
		if task == "wan-tcp" {
			target = "192.0.2.1:53"
		}
		c, err := net.DialTimeout("tcp4", target, time.Second)
		if err != nil {
			return "closed"
		}
		c.Close()
		return "open"
	}
	if task == "upstream" || task == "compete" {
		port := 53
		if task == "compete" {
			port = 67
		}
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer socket.Close()
			data := make([]byte, 1500)
			n, addr, err := socket.ReadFromUDP(data)
			if err != nil || n < 12 {
				return
			}
			if port == 67 {
				data[0] = 2
				data[242] = 2
				socket.WriteToUDP(data[:n], addr)
				return
			}
			data[2], data[3], data[7], data[11] = 129, 128, 1, 0
			for i := 12; i+4 < n; i++ {
				if data[i] == 0 {
					n = i + 5
					break
				}
			}
			reply := append(data[:n], 192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 45)
			socket.WriteToUDP(reply, addr)
		}()
		return "ready"
	}
	if task == "dmz-dns" || task == "forced" || task == "blocked" || task == "dns" || task == "forwarded" {
		addr := "192.0.3.1:53"
		if task == "dmz-dns" {
			addr = "192.0.4.1:53"
		}
		if task == "forced" {
			addr = "192.0.2.2:53"
		}
		c, err := net.Dial("udp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		query := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x04home\x00\x00\x01\x00\x01")
		if task == "dmz-dns" || task == "forwarded" || task == "blocked" {
			copy(query[13:], "peer")
		}
		c.Write(query)
		buf := make([]byte, 1024)
		n, err := c.Read(buf)
		if err != nil {
			return "none"
		}
		if n < 16 {
			return "bad"
		}
		if buf[3]&15 == 3 {
			return "NXDOMAIN"
		}
		return net.IP(buf[n-4 : n]).String()
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 68})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 240)
	b[0], b[1], b[2], b[4], b[10] = 1, 1, 6, 77, 128
	copy(b[28:], []byte{2, 0, 0, 0, 0, 1})
	if task == "dynamic" {
		b[33] = 2
	}
	copy(b[236:], []byte{99, 130, 83, 99})
	dst := &net.UDPAddr{IP: net.IPv4bcast, Port: 67}
	send := func(options []byte) []byte {
		timeout := 3 * time.Second
		if task == "dynamic" {
			timeout = 8 * time.Second
		}
		c.SetDeadline(time.Now().Add(timeout))
		data := make([]byte, 300)
		copy(data, b)
		copy(data[240:], options)
		if _, err := c.WriteToUDP(data, dst); err != nil {
			t.Fatal(err)
		}
		data = make([]byte, 1500)
		n, _, err := c.ReadFromUDP(data)
		if err != nil || n < 244 {
			return nil
		}
		return data[:n]
	}
	offer := send([]byte{53, 1, 1, 255})
	if offer == nil {
		return "none"
	}
	options := append([]byte{53, 1, 3, 50, 4}, offer[16:20]...)
	options = append(options, 54, 4, 192, 0, 3, 1, 255)
	ack := send(options)
	if ack == nil || ack[242] != 5 {
		return "noack"
	}
	if task == "dynamic" && ack[16] == 192 && ack[17] == 0 && ack[18] == 3 && ack[19] >= 100 && ack[19] <= 120 {
		return "pool"
	}
	return net.IP(ack[16:20]).String()
}

func TestServicesTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_SERVICE_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" || os.Geteuid() != 0 || strings.TrimSpace(cmd(t, "nft", "list", "ruleset")) != "" {
		t.Fatal("requires an empty namespace")
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	lan := zonePeer(t, "3", "lan0")
	wan := zonePeer(t, "2", "wan0")
	s := policy.Snapshot{Format: 1, Backend: "nft", Rules: []policy.Rule{}, Revision: strings.Repeat("0", 32)}
	path := filepath.Join(t.TempDir(), "state")
	raw, _ := json.Marshal(s)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	e, err := firewall.New(path, firewall.NewKernel([]int{22, 8080}))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	next := s
	next.Revision = strings.Repeat("1", 32)
	next.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "LAN", Interfaces: []string{"lan0"}}, {Name: "WAN", Interfaces: []string{"wan0"}}}, Services: &policy.Services{
		Scopes: []policy.Scope{{Device: "lan0", Address: "192.0.3.1/24", DNS: true, DHCP: &policy.Pool{Start: "192.0.3.100", End: "192.0.3.120", Gateway: "192.0.3.1", Servers: []string{"192.0.3.1"}, Static: []policy.Reservation{{MAC: "02:00:00:00:00:01", IP: "192.0.3.20"}}}}},
		Hosts:  []policy.Host{{Name: "test.home", IP: "192.0.3.15"}}, Forwarders: []string{"192.0.2.2"}}}
	send := func(q firewall.Request) firewall.Reply {
		t.Helper()
		r, err := e.Handle(q)
		if err != nil {
			t.Fatal(q.Op, err)
		}
		return r
	}
	next.Zones.Policies = []policy.ZonePolicy{{From: "WAN", To: "HOST", Action: "accept"}}
	q := firewall.Request{Op: "preview", Base: s.Revision, Config: &next}
	for _, port := range []int{53, 67} {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 53), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = e.Handle(q); err == nil || !strings.Contains(err.Error(), fmt.Sprint(port)) {
			t.Fatal("missing conflict", port, err)
		}
		c.Close()
	}
	q.ZoneProof = send(q).ZoneProof
	lan("dns", "none")
	q.Op = "apply"
	lan("compete", "ready")
	if _, err = e.Handle(q); err == nil || !strings.Contains(err.Error(), "another DHCP") {
		t.Fatal("missed DHCP competitor", err)
	}
	q.Op = "preview"
	q.ZoneProof = ""
	q.ZoneProof = send(q).ZoneProof
	q.Op = "apply"
	send(q)
	wan("upstream", "ready")
	lan("forwarded", "192.0.2.45")
	lan("dns", "192.0.3.15")
	wan("dns", "none")
	lan("dns-tcp", "open")
	wan("dns-tcp", "closed")
	wan("wan-tcp", "closed")
	lan("dhcp", "192.0.3.20")
	wan("dhcp", "none")
	r := send(firewall.Request{Op: "services"}).Services
	if !r.Running || len(r.Leases) != 1 || r.Leases[0].IP != "192.0.3.20" {
		t.Fatal(r)
	}
	lan("dynamic", "pool")
	lan("dns-tcp", "open")
	send(firewall.Request{Op: "cancel", Base: s.Revision, Next: next.Revision})
	lan("dns", "none")
	q.Op = "preview"
	q.ZoneProof = ""
	q.ZoneProof = send(q).ZoneProof
	q.Op = "apply"
	send(q)
	send(firewall.Request{Op: "confirm", Base: s.Revision, Next: next.Revision})
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := firewall.New(path, firewall.NewKernel([]int{22, 8080}))
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	lan("dns", "192.0.3.15")
	wan("dns", "none")
}
