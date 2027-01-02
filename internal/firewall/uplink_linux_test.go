package firewall

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"firewall404/internal/network"
	"firewall404/internal/policy"
)

// Only run in a disposable VM with a private NetworkManager and ISP namespace.
func TestWANLab(t *testing.T) {
	if os.Getenv("FIREWALL404_WAN_LAB") != "ethlab" {
		t.Skip("requires dedicated WAN VM")
	}
	e, j, _, now, _ := fixture(t)
	e.kernel = NewKernel(protected)
	e.proc = "/proc"
	e.current.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{"ethlab"}}}}
	e.current.Rules = []policy.Rule{}
	j.r = e.current
	apply := func(action string, p network.Uplink, family ...network.IPConfig) Request {
		t.Helper()
		snap := e.current.Snapshot
		snap.Revision = strings.Repeat("b", 32)
		if e.current.Revision == snap.Revision {
			snap.Revision = strings.Repeat("c", 32)
		}
		q := Request{Op: "preview", Base: e.current.Revision, Config: &snap, Network: &network.Change{Uplink: &network.UplinkChange{Action: action, Profile: p}}}
		if len(family) > 0 {
			q.Network.Uplink.IP = &family[0]
		}
		r, err := e.Handle(q)
		if err != nil {
			t.Fatal("preview", err)
		}
		q.Network.Proof = r.Proof
		q.Op = "apply"
		r, err = e.Handle(q)
		if err != nil || r.Deadline-r.Now != 120000 {
			t.Fatal("apply", err, e.uplinks.events)
		}
		return Request{Op: "confirm", Base: q.Base, Next: snap.Revision}
	}
	check := func(ip string) {
		t.Helper()
		for i := 0; i < 40; i++ {
			d, err := devices(nmcli)
			if err == nil && d["ethlab"] != nil && d["ethlab"].State == 100 && strings.Contains(strings.Join(d["ethlab"].IP, ","), ip+"/") {
				if out, err := exec.Command("/usr/bin/ping", "-I", "ethlab", "-c", "1", "-W", "2", "192.0.2.1").CombinedOutput(); err != nil {
					t.Fatal(string(out), err)
				}
				if t1 := e.current.Trial; t1 != nil {
					if err := e.verifyUplink(t1.Network.Uplink.After); err != nil {
						t.Fatal(err)
					}
				}
				t.Log("gateway reachable", d["ethlab"])
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatal("address or link missing", ip, e.uplinks.events)
	}
	p := network.Uplink{Device: "ethlab", Mode: "static", Address: "192.0.2.20/24", Default: true, Gateway: "192.0.2.1", Metric: 90, DNS: "192.0.2.1", MSS: true, MTU: 1420}
	q := apply("connect", p)
	check("192.0.2.20")
	if _, err := e.Handle(q); err != nil {
		t.Fatal(err)
	}
	dhcp := network.Uplink{Device: "ethlab", Mode: "dhcp", Metric: 120, Default: true, Reconnect: true}
	apply("reconnect", dhcp)
	check("192.0.2.50")
	*now = now.Add(Timeout)
	if err := e.Tick(); err != nil || j.r.Pending != nil {
		t.Fatal("timeout", err)
	}
	check("192.0.2.20")
	if os.Getenv("FIREWALL404_WAN_IPV6") == "yes" {
		v6 := network.Uplink{Device: "ethlab", Mode: "static", Address: "2001:db8:44::10/64", Gateway: "2001:db8:44::1", Default: true, Metric: 91}
		apply("reconnect", v6)
		for i := 0; i < 20; i++ {
			if e.verifyUplink(e.current.Trial.Network.Uplink.After) == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if err := e.verifyUplink(e.current.Trial.Network.Uplink.After); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/usr/bin/ping", "-6", "-I", "ethlab", "-c", "1", "-W", "3", "2001:db8:44::1").CombinedOutput(); err != nil {
			t.Fatal(string(out), err)
		}
		if err := e.rollback(); err != nil {
			t.Fatal(err)
		}
		check("192.0.2.20")
		dual := dhcp
		dual.IPv6 = true
		dual.PD = 56
		apply("reconnect", dual)
		check("192.0.2.50")
		if out, err := exec.Command("/usr/bin/ping", "-6", "-I", "ethlab", "-c", "1", "-W", "3", "2001:db8:44::1").CombinedOutput(); err != nil {
			t.Fatal(string(out), err)
		}
		if err := e.rollback(); err != nil {
			t.Fatal(err)
		}
		check("192.0.2.20")
	}
	dhcp.Clone = "02:04:04:00:00:10"
	apply("reconnect", dhcp)
	check("192.0.2.51")
	if err := e.start(); err != nil || j.r.Pending != nil {
		t.Fatal("restart", err)
	}
	check("192.0.2.20")
	// Simulate a new boot. Temporary NM profiles and nft tables have gone away.
	apply("disconnect", p)
	j.r.Trial.Boot = "previous-boot"
	if err := e.start(); err != nil || j.r.Pending != nil {
		t.Fatal("new boot", err)
	}
	check("192.0.2.20")
	if os.Getenv("FIREWALL404_WAN_IPV6") == "yes" {
		testFamilyEdits(t, e, func(ip network.IPConfig) Request { return apply("family", network.Uplink{Device: p.Device}, ip) })
	}
	q = apply("disconnect", p)
	if _, err := e.Handle(q); err != nil {
		t.Fatal(err)
	}
	if rows, err := nft("", "list", "tables"); err != nil || strings.Contains(string(rows), "fw404_mss_") {
		t.Fatal("leftover MSS table", err)
	}
	if rows, err := nmcli("-f", "NAME", "connection", "show"); err != nil || strings.Contains(rows, "fw404-") {
		t.Fatal("leftover profile", rows, err)
	}
}
