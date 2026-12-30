package integration

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/policy"
	nl "github.com/vishvananda/netlink"
)

const cakeBytes = 192 * 1024

func cakeListener(t *testing.T) {
	l, err := net.Listen("tcp", ":41300")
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
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(18 * time.Second))
				var command [1]byte
				if _, err := io.ReadFull(c, command[:]); err != nil {
					return
				}
				if command[0] == 1 {
					c.Write(make([]byte, cakeBytes))
					return
				}
				if _, err := io.CopyN(io.Discard, c, cakeBytes); err == nil {
					c.Write([]byte{1})
				}
			}()
		}
	}()
}

func cakeRateTest(t *testing.T, down bool, rate int) {
	t.Helper()
	addr := "192.0.2.2:41300"
	if down {
		addr = "[2001:db8:2::2]:41300"
	}
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(18 * time.Second))
	start := time.Now()
	if down {
		_, err = c.Write([]byte{1})
		if err == nil {
			_, err = io.CopyN(io.Discard, c, cakeBytes)
		}
	} else {
		_, err = c.Write(make([]byte, cakeBytes+1))
		if err == nil {
			_, err = io.CopyN(io.Discard, c, 1)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	got := float64(cakeBytes*8) / time.Since(start).Seconds() / 1000
	t.Logf("download=%t configured=%d measured=%.1f kbit/s", down, rate, got)
	if got > float64(rate)*1.35 || got < float64(rate)*0.38 {
		t.Fatal("unexpected shaped throughput")
	}
}

func TestCAKETraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_CAKE_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" || strings.TrimSpace(cmd(t, "nft", "list", "ruleset")) != "" {
		t.Fatal("refusing non-empty namespace")
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	edge := zonePeer(t, "2", "edge0")
	zoneListener(t, "22")
	cmd(t, "nft", "add", "table", "inet", "admin_test")
	stable := policy.Snapshot{Format: 1, Revision: strings.Repeat("0", 32), Backend: "nft", Rules: []policy.Rule{}}
	path := filepath.Join(t.TempDir(), "rules.json")
	raw, _ := json.Marshal(stable)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	k := firewall.NewKernel([]int{22, 9443})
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
	s := policy.Shaper{Device: "edge0", Upload: 512, Download: 1024, Fair: true}
	proposal := func(id string, rows ...policy.Shaper) firewall.Request {
		snap := stable
		snap.Revision = strings.Repeat(id, 32)
		snap.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{"edge0"}}}, Shaping: rows}
		return firewall.Request{Op: "preview", Base: send(firewall.Request{Op: "status"}).Revision, Config: &snap}
	}
	apply := func(id, decision string, rows ...policy.Shaper) {
		t.Helper()
		q := proposal(id, rows...)
		r := send(q)
		if !strings.Contains(r.Preview, "CAKE") {
			t.Fatal("missing traffic control preview")
		}
		q.ZoneProof = r.ZoneProof
		q.Op = "apply"
		r = send(q)
		if decision != "" {
			send(firewall.Request{Op: decision, Base: q.Base, Next: r.Pending})
		}
	}
	wan, err := nl.LinkByName("edge0")
	if err != nil {
		t.Fatal(err)
	}
	inventory := func() []string {
		qs, err := nl.QdiscList(wan)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, q := range qs {
			out = append(out, fmt.Sprintf("%s/%x/%x", q.Type(), q.Attrs().Handle, q.Attrs().Parent))
		}
		slices.Sort(out)
		return out
	}
	initial := inventory()
	clean := func() {
		t.Helper()
		if now := inventory(); !slices.Equal(initial, now) {
			t.Fatalf("qdisc changed %v => %v", initial, now)
		}
		if _, err = net.InterfaceByName(s.IFB()); err == nil {
			t.Fatal("leftover IFB")
		}
	}
	foreign := &nl.GenericQdisc{QdiscAttrs: nl.QdiscAttrs{LinkIndex: wan.Attrs().Index, Parent: nl.HANDLE_ROOT, Handle: 0x70000}, QdiscType: "pfifo"}
	if err = nl.QdiscAdd(foreign); err != nil {
		t.Fatal(err)
	}
	before := inventory()
	if _, err = e.Handle(proposal("1", s)); err == nil || !slices.Equal(before, inventory()) {
		t.Fatal("foreign qdisc was not protected")
	}
	if err = nl.QdiscDel(foreign); err != nil {
		t.Fatal(err)
	}
	clean()
	cmd(t, "ip", "link", "add", s.IFB(), "type", "ifb")
	if _, err = e.Handle(proposal("1", s)); err == nil {
		t.Fatal("external IFB accepted")
	}
	cmd(t, "ip", "link", "del", s.IFB())
	if err = nl.LinkSetTxQLen(wan, 0); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("FIREWALL404_CAKE_PARTIAL") == "yes" {
		q := proposal("1", s)
		q.ZoneProof = send(q).ZoneProof
		q.Op = "apply"
		if _, err = e.Handle(q); err == nil {
			t.Fatal("unexpected success without matchall")
		}
		t.Log("kernel rejected trial", err)
		clean()
		if send(firewall.Request{Op: "status"}).Pending != "" {
			t.Fatal("failed trial still pending")
		}
		edge("dial 192.0.2.1:22", "echo")
		return
	}
	apply("1", "confirm", s)
	status := func() {
		r := send(firewall.Request{Op: "shaping"}).Shaping
		if r.Error != "" || !slices.Equal(r.Active, []string{"edge0"}) {
			t.Fatalf("status %+v", r)
		}
	}
	status()
	cakeRateTest(t, false, s.Upload)
	cakeRateTest(t, true, s.Download)
	changed := s
	changed.Upload = 768
	changed.Fair = false
	apply("2", "cancel", changed)
	status()
	apply("3", "")
	clean()
	e, err = firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	status()
	t.Log("restart restored previous CAKE settings")
	if os.Getenv("FIREWALL404_CAKE_TIMEOUT") == "yes" {
		apply("4", "", changed)
		t.Log("waiting for the CAKE 120-second deadline")
		time.Sleep(121 * time.Second)
		if err = e.Tick(); err != nil {
			t.Fatal(err)
		}
		if send(firewall.Request{Op: "status"}).Pending != "" {
			t.Fatal("trial survived timeout")
		}
		status()
		cakeRateTest(t, false, s.Upload)
	}
	apply("5", "confirm")
	clean()
	restored, err := nl.LinkByName("edge0")
	if err != nil || restored.Attrs().TxQLen != 0 {
		t.Fatal("txqueuelen not restored", err)
	}
	edge("dial 192.0.2.1:22", "echo")
	cmd(t, "nft", "list", "table", "inet", "admin_test")
}
