package integration

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/policy"
)

func TestInspectionTraffic(t *testing.T) {
	if os.Getenv("FIREWALL404_IDS_NS") != "yes" {
		t.SkipNow()
	}
	links, err := net.Interfaces()
	if err != nil || os.Geteuid() != 0 || len(links) != 1 || links[0].Name != "lo" || strings.TrimSpace(cmd(t, "nft", "list", "ruleset")) != "" {
		t.Fatal("refusing non-empty namespace")
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	wan := zonePeer(t, "2", "wan0")
	lan := zonePeer(t, "3", "lan0")
	zoneListener(t, "22")
	if err = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd(t, "nft", "add", "table", "inet", "admin_test")
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	stable := policy.Snapshot{Format: 1, Revision: strings.Repeat("0", 32), Backend: "nft", Rules: []policy.Rule{}}
	raw, _ := json.Marshal(stable)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	rules := `alert tcp any any -> any 41000 (msg:"Firewall 404 test"; tcp.flags:S; sid:2000001; rev:1; metadata:confidence High;)
alert tcp any any -> any 45000 (msg:"unused"; sid:2000002; rev:1;)
`
	if err = os.Mkdir(filepath.Join(dir, "inspection"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "inspection", "et.rules"), []byte(rules), 0600); err != nil {
		t.Fatal(err)
	}
	k := firewall.NewKernel([]int{22})
	e, err := firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { e.Close() }()
	send := func(q firewall.Request) firewall.Reply {
		t.Helper()
		r, err := e.Handle(q)
		if err != nil {
			t.Fatal(q.Op, err)
		}
		return r
	}
	status := func() *firewall.InspectionStatus { return send(firewall.Request{Op: "inspection"}).Inspection }
	wait := func() {
		for i := 0; i < 40; i++ {
			r := status()
			if r.Running {
				return
			}
			if err = e.Tick(); err != nil {
				t.Fatal(err)
			}
			if r.Error != "" || send(firewall.Request{Op: "status"}).Pending == "" {
				t.Fatal("startup", r)
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("timed out waiting for sensor")
	}
	apply := func(id string, c *policy.Inspection, action string) {
		t.Helper()
		snap := stable
		snap.Revision = strings.Repeat(id, 32)
		snap.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{"wan0"}}, {Name: "LAN", Interfaces: []string{"lan0"}}}, Inspection: c}
		q := firewall.Request{Op: "preview", Config: &snap, Base: send(firewall.Request{Op: "status"}).Revision}
		q.ZoneProof = send(q).ZoneProof
		q.Op = "apply"
		r := send(q)
		if c != nil {
			wait()
		}
		if action != "trial" {
			send(firewall.Request{Op: action, Base: q.Base, Next: r.Pending})
		}
	}
	count := func() int { time.Sleep(450 * time.Millisecond); return len(status().Events) }
	probe := func(expect string) {
		t.Helper()
		lan("dial 192.0.2.2:41000", expect)
		lan("dial 192.0.2.2:41001", "echo")
		wan("dial 192.0.2.1:22", "echo")
	}
	ids := policy.Inspection{Sensors: []policy.Sensor{{Device: "lan0", Mode: "ids"}}}
	apply("1", &ids, "confirm")
	probe("echo")
	n := count()
	if n == 0 {
		t.Fatal("missing detection", status())
	}
	t.Log("IDS alert", status().Events[0])
	ips := policy.Inspection{Sensors: []policy.Sensor{{Device: "wan0", Mode: "ips"}}, Failure: "open"}
	apply("2", &ips, "confirm")
	probe("timeout")
	if count() <= n {
		t.Fatal("missing IPS alert")
	}
	n = count()
	suppress := ips
	suppress.Suppressed = []int{2000001}
	apply("3", &suppress, "confirm")
	probe("timeout")
	if count() != n {
		t.Fatal("suppression ignored")
	}
	disabled := ips
	disabled.Disabled = []int{2000001}
	apply("4", &disabled, "confirm")
	probe("echo")
	apply("5", &ips, "cancel")
	time.Sleep(time.Second)
	probe("echo")
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	probe("echo")
	e, err = firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	ips.Failure = "closed"
	apply("6", &ips, "confirm")
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	lan("dial 192.0.2.2:41001", "timeout")
	wan("dial 192.0.2.1:22", "echo")
	e, err = firewall.New(path, k)
	if err != nil {
		t.Fatal(err)
	}
	apply("7", nil, "confirm")
	probe("echo")
	if strings.Contains(cmd(t, "nft", "list", "ruleset"), "firewall404_ips") {
		t.Fatal("queue remained")
	}
	cmd(t, "nft", "list", "table", "inet", "admin_test")
	if os.Getenv("FIREWALL404_IDS_TIMEOUT") == "yes" {
		apply("8", &ips, "trial")
		probe("timeout")
		t.Log("waiting for the 120 second rollback")
		time.Sleep(121 * time.Second)
		if err = e.Tick(); err != nil {
			t.Fatal(err)
		}
		if send(firewall.Request{Op: "status"}).Pending != "" {
			t.Fatal("pending after timeout")
		}
		probe("echo")
		if strings.Contains(cmd(t, "nft", "list", "ruleset"), "firewall404_ips") {
			t.Fatal("queue survived timeout")
		}
	}
}
