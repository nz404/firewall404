//go:build linux

package integration

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
	"firewall404/internal/identity"
	"firewall404/internal/storage"
	"github.com/pquerna/otp/totp"
)

// Never run against a live panel. Use an isolated network namespace in a
// disposable VM and a new, empty data directory.
func TestWebVM(t *testing.T) {
	if os.Getenv("FIREWALL404_WEB_VM") != "yes" || os.Getenv("FIREWALL404_DISPOSABLE_VM") != "yes" {
		t.SkipNow()
	}
	if os.Geteuid() != 0 {
		t.Fatal("root in disposable VM only")
	}
	for _, n := range []string{identity.Socket, identity.State, filepath.Dir(identity.Database)} {
		if _, e := os.Lstat(n); !os.IsNotExist(e) {
			t.Fatal("requires empty VM", n)
		}
	}
	u, e := user.Lookup(identity.User)
	if e != nil {
		t.Fatal(e)
	}
	uid, e := strconv.Atoi(u.Uid)
	if e != nil || uid <= 0 {
		t.Fatal("uid")
	}
	gid, e := strconv.Atoi(u.Gid)
	if e != nil || gid <= 0 {
		t.Fatal("gid")
	}
	dir := filepath.Dir(identity.Database)
	if e = os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(dir, uid, gid); e != nil {
		t.Fatal(e)
	}
	upgrade := os.Getenv("FIREWALL404_UPGRADE_VM") == "yes"
	fromVersion := "2.0.2"
	if os.Getenv("FW404_FROM_210") == "yes" {
		fromVersion = "2.1.0"
	}
	if os.Getenv("FW404_FROM_211") == "yes" {
		fromVersion = "2.1.1"
	}
	prefix := ""
	if upgrade {
		prefix = "/opt/firewall404-" + fromVersion + "/"
	}
	password := rand.Text()
	web := func(args ...string) *exec.Cmd {
		c := exec.Command(prefix+"firewall404", args...)
		c.Dir = "/"
		c.Env = []string{"FIREWALL404_COOKIE_SECURE=0"}
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		c.Stderr = os.Stderr
		return c
	}
	start := func(c *exec.Cmd) {
		if e := c.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if c.ProcessState == nil {
				c.Process.Signal(syscall.SIGTERM)
				c.Wait()
			}
		})
	}
	cmd(t, "ip", "link", "set", "lo", "up")
	cmd(t, "nft", "add", "table", "inet", "admin_test")
	cmd(t, prefix+"firewall404d", "-init")
	daemon := exec.Command(prefix + "firewall404d")
	daemon.Stderr = os.Stderr
	start(daemon)
	setup := web("passwd", "admin")
	setup.Stdin = strings.NewReader(password + "\n")
	if e = setup.Run(); e != nil {
		t.Fatal(e)
	}
	panel := web()
	start(panel)
	jar, _ := cookiejar.New(nil)
	client := http.Client{Jar: jar, Timeout: 40 * time.Second, Transport: &http.Transport{}}
	const url = "http://127.0.0.1:8080"
	waitPanel := func() {
		for limit := time.Now().Add(45 * time.Second); ; {
			res, err := client.Get(url + "/")
			if err == nil {
				data, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if res.StatusCode != 200 || !bytes.Contains(data, []byte("Firewall 404")) {
					t.Fatal("embedded UI")
				}
				break
			}
			if time.Now().After(limit) {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	waitPanel()
	type obj = map[string]any
	csrf := ""
	api := func(op string, b obj, status int) obj {
		t.Helper()
		data, _ := json.Marshal(b)
		method := "GET"
		if b != nil {
			method = "POST"
		}
		r, _ := http.NewRequest(method, url+"/api/"+op, bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		var out obj
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatal(op, err)
		}
		if res.StatusCode != status {
			t.Fatal(op, res.StatusCode, out["error"])
		}
		return out
	}
	login := obj{"username": "admin", "password": password}
	api("login", login, 200)
	api("logout", obj{}, 403)
	csrf = api("me", nil, 200)["csrf"].(string)
	setup2 := api("2fa/setup", obj{"password": password}, 200)
	code, e := totp.GenerateCode(setup2["secret"].(string), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	codes := api("2fa/enable", obj{"password": password, "code": code}, 200)["codes"].([]any)
	api("logout", obj{}, 200)
	login["code"] = codes[0]
	api("login", login, 200)
	csrf = api("me", nil, 200)["csrf"].(string)
	t.Log("non-root web, login, CSRF, TOTP and recovery OK")
	base := api("state", nil, 200)["revision"]
	prefs := api("preferences", obj{"lang": "id", "theme": "dark"}, 200)
	if prefs["lang"] != "id" || prefs["theme"] != "dark" {
		t.Fatal("invalid appearance reply")
	}
	if api("inventory", nil, 200)["Links"] == nil {
		t.Fatal("inventory missing")
	}
	if upgrade {
		if api("me", nil, 200)["appVersion"] != fromVersion {
			t.Fatal("incorrect upgrade fixture")
		}
		api("users/create", obj{"username": "reader", "role": "viewer", "password": password, "newPassword": password}, 200)
		base = api("aliases", obj{"revision": base, "name": "dns", "ports": "53", "operation": "create", "password": password}, 200)["revision"]
		api("confirm", obj{"revision": base, "password": password}, 200)
		rule := obj{"name": "upgrade", "revision": base, "type": "filter", "chain": "input", "action": "accept", "proto": "tcp", "dport": "18555", "family": "both", "enabled": true, "priority": 1000}
		rule["previewRevision"] = api("preview", rule, 200)["revision"]
		rule["password"] = password
		base = api("rules", rule, 200)["revision"]
		api("confirm", obj{"revision": base, "password": password}, 200)
		before := api("backup", nil, 200)
		var oldHistory obj
		if fromVersion == "2.1.0" || fromVersion == "2.1.1" {
			oldHistory = api("history", nil, 200)
		}
		api("logout", obj{}, 200)
		for _, proc := range []*exec.Cmd{panel, daemon} {
			if err := proc.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if err := proc.Wait(); err != nil {
				t.Fatal(err)
			}
		}
		prefix = ""
		nextDaemon := exec.Command("firewall404d")
		nextDaemon.Stderr = os.Stderr
		start(nextDaemon)
		start(web())
		waitPanel()
		login["code"] = codes[1]
		api("login", login, 200)
		me := api("me", nil, 200)
		csrf = me["csrf"].(string)
		if me["appVersion"] != identity.Version() || me["role"] != "admin" || me["lang"] != "id" || me["theme"] != "dark" || me["totp"] != true {
			t.Fatal("account changed")
		}
		state := api("state", nil, 200)
		if state["revision"] != base || state["zones"] != nil || state["pending"] != false {
			t.Fatal("upgrade changed firewall state")
		}
		if !reflect.DeepEqual(before, api("backup", nil, 200)) {
			t.Fatal("upgrade changed backup content")
		}
		history := api("history", nil, 200)
		if oldHistory != nil && !reflect.DeepEqual(oldHistory, history) {
			t.Fatal("history changed during upgrade")
		}
		if len(api("protection", nil, 200)["Feeds"].([]any)) != 0 {
			t.Fatal("feed enabled on upgrade")
		}
		if history["plan"].(obj)["enabled"] != false || oldHistory == nil && len(history["entries"].([]any)) != 1 {
			t.Fatal("unexpected history or schedule")
		}
		api("logout", obj{}, 200)
		api("login", obj{"username": "reader", "password": password}, 200)
		if api("me", nil, 200)["role"] != "viewer" {
			t.Fatal("viewer changed")
		}
		api("history", nil, 403)
		cmd(t, "nft", "list", "table", "inet", "admin_test")
		t.Log(fromVersion, "upgrade preserved rules, aliases, network, revision, admin, viewer, MFA and preferences")
		return
	}
	initial := api("backup", nil, 200)
	if initial["version"] != float64(4) {
		t.Fatal("backup v4 missing")
	}
	testNet := func(change obj, keep bool) {
		body := obj{"revision": base, "network": change}
		change["proof"] = api("network/preview", body, 200)["proof"]
		body["password"] = password
		r := api("network/apply", body, 200)
		if keep {
			api("confirm", obj{"revision": r["revision"]}, 200)
			base = r["revision"]
		} else {
			api("cancel", obj{"revision": r["revision"]}, 200)
		}
	}
	testNet(obj{"allow": "127.0.0.1"}, false)
	step := func(s obj) { testNet(obj{"steps": []obj{s}}, true) }
	step(obj{"kind": "bridge", "name": "fwlab"})
	step(obj{"kind": "link", "name": "fwlab", "up": true})
	step(obj{"kind": "mtu", "name": "fwlab", "mtu": 1400})
	step(obj{"kind": "vlan", "name": "fwlab.20", "parent": "fwlab", "vlan": 20})
	step(obj{"kind": "address", "name": "fwlab", "cidr": "192.0.2.1/24"})
	step(obj{"kind": "address", "name": "fwlab", "cidr": "2001:db8:33::1/64"})
	step(obj{"kind": "route", "name": "fwlab", "cidr": "198.51.100.0/24", "metric": 80})
	step(obj{"kind": "route", "name": "fwlab", "cidr": "2001:db8:34::/64", "metric": 80})
	savedNetwork := api("backup", nil, 200)["network"].(obj)
	if len(savedNetwork["steps"].([]any)) != 8 {
		t.Fatal("missing saved network settings")
	}
	zoneBody := obj{"revision": base, "zones": obj{"enabled": true, "groups": []obj{
		{"name": "WAN", "interfaces": []string{"fwlab.20"}},
		{"name": "OFFICE", "interfaces": []string{"fwlab"}},
	}}}
	api("zones/apply", zoneBody, 409)
	zoneBody["zoneProof"] = api("zones/preview", zoneBody, 200)["zoneProof"]
	base = api("zones/apply", zoneBody, 200)["revision"]
	api("confirm", obj{"revision": base}, 200)
	savedZones := api("backup", nil, 200)
	if savedZones["version"] != float64(5) {
		t.Fatal("missing zones")
	}
	undo := func() {
		body := obj{"revision": base}
		body["zoneProof"] = api("rollback/preview", body, 200)["zoneProof"]
		base = api("rollback", body, 200)["revision"]
		api("confirm", obj{"revision": base}, 200)
	}
	undo()
	if api("state", nil, 200)["zones"] != nil {
		t.Fatal("undo left zones active")
	}
	savedZones["revision"] = base
	review := api("restore/preview", savedZones, 200)
	savedZones["network"].(obj)["proof"] = review["proof"]
	savedZones["zoneProof"] = review["zoneProof"]
	base = api("restore", savedZones, 200)["revision"]
	api("confirm", obj{"revision": base}, 200)
	cmd(t, "nft", "list", "table", "ip6", "firewall404_zones")
	undo()
	t.Log("zone preview, apply, confirm, backup v5, restore and undo OK")
	initial["revision"] = base
	initial["network"].(obj)["proof"] = api("restore/preview", initial, 200)["proof"]
	base = api("restore", initial, 200)["revision"]
	api("confirm", obj{"revision": base}, 200)
	if strings.Contains(cmd(t, "ip", "link", "show"), "fwlab") {
		t.Fatal("network restore failed")
	}
	t.Log("allowlist, rtnetlink and backup restore OK")

	// The VM network namespace is disposable. Nothing below uses host rules.
	cmd(t, "iptables-nft", "-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT")
	cmd(t, "iptables-nft", "-A", "INPUT", "-p", "tcp", "--dport", "23651", "-j", "ACCEPT")
	cmd(t, "iptables-nft", "-A", "INPUT", "-p", "tcp", "-s", "192.0.2.9", "--dport", "23652", "-j", "ACCEPT")
	findEdit := func() obj {
		for _, item := range api("live", nil, 200)["chains"].([]any) {
			c := item.(obj)
			if c["family"] != "ip" || c["table"] != "filter" || c["name"] != "INPUT" {
				continue
			}
			rules := c["rules"].([]any)
			if len(rules) != 3 || rules[0].(obj)["edit"] != nil || rules[2].(obj)["edit"] != nil || rules[1].(obj)["number"] != float64(2) {
				t.Fatal("order or edit boundary", rules)
			}
			return rules[1].(obj)["edit"].(obj)
		}
		t.Fatal("missing iptables-nft rules")
		return nil
	}
	edit := findEdit()
	edit["port"] = 8080
	request := obj{"password": password, "edit": edit, "revision": base}
	api("live", request, 409)
	edit["port"] = 23653
	edit["action"] = "drop"
	attempt := api("live", request, 200)
	if findEdit()["port"] != float64(23653) {
		t.Fatal("live edit")
	}
	api("cancel", obj{"revision": attempt["revision"], "password": password}, 200)
	if findEdit()["port"] != float64(23651) {
		t.Fatal("live undo")
	}
	attempt = api("live", request, 200)
	api("confirm", obj{"revision": attempt["revision"], "password": password}, 200)
	base = attempt["revision"]
	request["revision"] = base
	api("live", request, 409)
	if findEdit()["port"] != float64(23653) {
		t.Fatal("stale edit")
	}
	t.Log("live INPUT order, protected ports, stale request, cancel and confirm OK")

	cmd(t, "nft", "add", "table", "ip6", "nat")
	cmd(t, "nft", "add", "chain", "ip6", "nat", "PREROUTING", "{ type nat hook prerouting priority dstnat; policy accept; }")
	cmd(t, "nft", "add", "rule", "ip6", "nat", "PREROUTING", "udp", "dport", "19653", "counter", "dnat", "to", "[2001:db8::9]:53")
	var nat obj
	for _, item := range api("live", nil, 200)["chains"].([]any) {
		c := item.(obj)
		if c["family"] == "ip6" && c["table"] == "nat" && c["name"] == "PREROUTING" {
			nat = c["rules"].([]any)[0].(obj)["edit"].(obj)
		}
	}
	if nat == nil {
		t.Fatal("no IPv6 DNAT")
	}
	nat["addr"] = "2001:0DB8:0::10"
	attempt = api("live", obj{"revision": base, "password": password, "edit": nat}, 200)
	api("cancel", obj{"revision": attempt["revision"], "password": password}, 200)
	if !strings.Contains(cmd(t, "nft", "list", "chain", "ip6", "nat", "PREROUTING"), "2001:db8::9") {
		t.Fatal("restore IPv6 DNAT")
	}
	t.Log("live IPv6 DNAT cancel OK")

	sys := func(path string) string {
		b, err := os.ReadFile("/proc/sys/net/" + path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	before := sys("ipv6/conf/all/forwarding")
	ra := sys("ipv6/conf/default/accept_ra")
	for _, f := range []string{"ipv6", "ipv4"} {
		before4 := sys("ipv4/ip_forward")
		attempt = api("ipforward", obj{"revision": base, "password": password, "family": f}, 200)
		if f == "ipv6" && (sys("ipv6/conf/all/forwarding") != "1" || ra == "1" && sys("ipv6/conf/default/accept_ra") != "2") {
			t.Fatal("RA")
		}
		if f == "ipv4" && sys("ipv4/ip_forward") != "1" {
			t.Fatal("ip_forward")
		}
		api("cancel", obj{"revision": attempt["revision"], "password": password}, 200)
		if sys("ipv6/conf/all/forwarding") != before || sys("ipv6/conf/default/accept_ra") != ra || sys("ipv4/ip_forward") != before4 {
			t.Fatal("sysctl rollback")
		}
	}
	attempt = api("ipforward", obj{"revision": base, "password": password, "family": "ipv6"}, 200)
	api("confirm", obj{"revision": attempt["revision"], "password": password}, 200)
	base = attempt["revision"]
	if api("state", nil, 200)["managed6"] != true {
		t.Fatal("persistence")
	}
	t.Log("IPv4 + IPv6 forwarding, RA and rollback OK")

	// A crash must undo just the unconfirmed edit and recover the previously
	// confirmed forwarding preference, even if the runtime flag was reset.
	pendingEdit := findEdit()
	pendingEdit["port"] = 24613
	api("live", obj{"password": password, "revision": base, "edit": pendingEdit}, 200)
	if err := daemon.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	daemon.Wait()
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	restarted := exec.Command("firewall404d")
	restarted.Stderr = os.Stderr
	start(restarted)
	for until := time.Now().Add(20 * time.Second); ; {
		if sys("ipv6/conf/all/forwarding") == "1" {
			break
		}
		if time.Now().After(until) {
			t.Fatal("daemon restart")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if api("state", nil, 200)["revision"] != base || findEdit()["port"] != float64(23653) {
		t.Fatal("lost revision on restart")
	}
	t.Log("daemon crash recovery of live edit and persistent IPv6 OK")
	probe := api("preview", obj{"revision": base, "name": "conflict", "family": "ipv4", "type": "redirect", "dport": "8080", "dest_port": "10443", "proto": "tcp", "enabled": true}, 200)
	w := fmt.Sprint(probe["warnings"])
	if !strings.Contains(w, "management") || !strings.Contains(w, "listen") {
		t.Fatal("listener warning", w)
	}
	t.Log("management and listener conflict OK")

	q := obj{"name": "lab", "revision": base, "type": "filter", "chain": "input", "action": "accept", "proto": "tcp", "dport": "18555", "family": "both", "enabled": true, "priority": 1000, "rate": 12, "connections": 5, "logging": 2}
	preview := api("preview", q, 200)
	if !strings.Contains(preview["script"].(string), "18555") {
		t.Fatal("preview")
	}
	q["previewRevision"] = base
	q["password"] = password
	rev := api("rules", q, 200)["revision"]
	verify := func(count int, active bool) {
		t.Helper()
		db, e := storage.Open(identity.Database)
		if e != nil {
			t.Fatal(e)
		}
		defer db.Close()
		var n int
		if e = db.QueryRow("SELECT count(*) FROM rules").Scan(&n); e != nil || n != count {
			t.Fatal(n, e)
		}
		rules := cmd(t, "nft", "list", "ruleset")
		if strings.Contains(rules, "18555") != active || !strings.Contains(rules, "admin_test") {
			t.Fatal("unexpected kernel state")
		}
	}
	verify(0, true)
	api("confirm", obj{"password": password, "revision": rev}, 200)
	verify(1, true)
	t.Log("preview, apply and confirm OK")
	peer := zonePeer(t, "2", "logwan")
	zoneListener(t, "18555")
	first := api("dashboard", nil, 200)
	peer("hold 192.0.2.1:18555", "echo")
	flows := api("conntrack", nil, 200)
	tracked := false
	if flows["available"] == true {
		for _, v := range flows["rows"].([]any) {
			row := v.(obj)
			if row["destination"] == "192.0.2.1:18555" && row["state"] == "ESTABLISHED" {
				tracked = true
			}
		}
	}
	if !tracked {
		t.Fatal("conntrack", flows)
	}
	peer("reuse", "echo")
	time.Sleep(2100 * time.Millisecond)
	sample := api("dashboard", nil, 200)
	if sample["time"] == first["time"] || sample["cpu"] == nil || sample["memory"] == nil || sample["uptime"] == nil || sample["liveLog"] != true {
		t.Fatal("incomplete dashboard", sample)
	}
	traffic := false
	for _, v := range sample["links"].([]any) {
		link := v.(obj)
		if link["name"] == "logwan" && link["in"] != nil && link["out"] != nil && link["in"].(float64) > 0 && link["out"].(float64) > 0 {
			traffic = true
		}
	}
	if !traffic {
		t.Fatal("missing RX/TX", sample)
	}
	t.Log("dashboard CPU, memory, uptime, RX/TX, NFLOG and conntrack over HTTP OK")
	deadline := time.Now().Add(4 * time.Second)
	for {
		report := api("packets", nil, 200)
		found := false
		for _, raw := range report["events"].([]any) {
			row := raw.(obj)
			if row["action"] == "accept" && row["in"] == "logwan" && row["dport"] == float64(18555) && row["source"] == "192.0.2.2" {
				found = true
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing live packet", report)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Log("live packet over HTTP OK")
	remove := obj{"id": 1, "password": password, "revision": rev}
	trial := api("delete", remove, 200)
	verify(1, false)
	api("cancel", obj{"revision": trial["revision"], "password": password}, 200)
	verify(1, true)
	trial = api("delete", remove, 200)
	verify(1, false)
	t.Log("waiting for 120-second rollback")
	time.Sleep(122 * time.Second)
	st := api("state", nil, 200)
	if st["revision"] != rev || st["pending"] != false {
		t.Fatal(fmt.Sprint("rollback failed ", trial["revision"]))
	}
	verify(1, true)
	t.Log("cancel and watchdog rollback OK, admin_test retained")
	if os.Getenv("FIREWALL404_DNS_VM") == "yes" {
		lan := zonePeer(t, "3", "svc0")
		pool := obj{"start": "192.0.3.100", "end": "192.0.3.120", "gateway": "192.0.3.1", "servers": []string{"192.0.3.1"}, "static": []obj{{"mac": "02:00:00:00:00:01", "ip": "192.0.3.20"}}}
		services := obj{"scopes": []obj{{"device": "svc0", "address": "192.0.3.1/24", "dns": true, "dhcp": pool}}, "hosts": []obj{{"name": "test.home", "ip": "192.0.3.15"}}, "forwarders": []string{"192.0.2.2"}}
		proposal := obj{"revision": rev, "password": password, "zones": obj{"enabled": true, "groups": []obj{{"name": "DMZ", "interfaces": []string{"svc0"}}}, "services": services}}
		proposal["zoneProof"] = api("zones/preview", proposal, 200)["zoneProof"]
		next := api("zones/apply", proposal, 200)["revision"]
		lan("dns", "192.0.3.15")
		lan("dhcp", "192.0.3.20")
		status := api("services", nil, 200)
		if status["Running"] != true || len(status["Leases"].([]any)) != 1 {
			t.Fatal(status)
		}
		api("confirm", obj{"revision": next, "password": password}, 200)
		if api("backup", nil, 200)["zones"].(obj)["services"] == nil {
			t.Fatal("services missing from backup")
		}
		t.Log("DMZ dnsmasq over HTTP, active lease and backup OK")
		proposal["revision"] = next
		delete(proposal, "zoneProof")
		proposal["zones"].(obj)["protection"] = obj{"ip": "off", "lan": "off", "dmz": "block", "apps": []string{"peer.home"}}
		proposal["zoneProof"] = api("zones/preview", proposal, 200)["zoneProof"]
		protected := api("zones/apply", proposal, 200)["revision"]
		lan("blocked", "NXDOMAIN")
		lan("dns", "192.0.3.15")
		time.Sleep(200 * time.Millisecond)
		if len(api("protection", nil, 200)["Events"].([]any)) == 0 {
			t.Fatal("no DNS match")
		}
		api("cancel", obj{"revision": protected, "password": password}, 200)
		delete(proposal["zones"].(obj), "protection")
		lan("dns", "192.0.3.15")
		if len(api("services", nil, 200)["Leases"].([]any)) != 1 {
			t.Fatal("lost lease")
		}
		t.Log("DMZ app block, logging and rollback via HTTP OK")
		key, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		api("backups/schedule", obj{"enabled": true, "hour": 0, "recipient": key.Recipient().String(), "password": password}, 200)
		var names []any
		for range 30 {
			names = api("history", nil, 200)["files"].([]any)
			if len(names) > 0 {
				break
			}
			time.Sleep(time.Second)
		}
		if len(names) != 1 {
			t.Fatal("expected one scheduled backup")
		}
		download := api("backups/download", obj{"name": names[0]}, 200)
		raw, err := base64.StdEncoding.DecodeString(download["file"].(string))
		if err != nil {
			t.Fatal(err)
		}
		decrypted, err := age.Decrypt(bytes.NewReader(raw), key)
		if err != nil {
			t.Fatal(err)
		}
		clear, err := io.ReadAll(decrypted)
		if err != nil {
			t.Fatal(err)
		}
		var copyConfig obj
		if json.Unmarshal(clear, &copyConfig) != nil || copyConfig["zones"].(obj)["services"] == nil {
			t.Fatal("invalid encrypted snapshot")
		}
		t.Log("scheduled age backup, HTTP download and offline decryption OK")
		// Disable the managed listeners before the peer namespace disappears.
		delete(proposal["zones"].(obj), "services")
		delete(proposal, "zoneProof")
		proposal["revision"] = next
		proposal["zoneProof"] = api("zones/preview", proposal, 200)["zoneProof"]
		off := api("zones/apply", proposal, 200)["revision"]
		api("confirm", obj{"revision": off, "password": password}, 200)
		if api("services", nil, 200)["Running"] != false {
			t.Fatal("listeners still running")
		}
		lan("dns", "none")
		t.Log("confirmed shutdown before interface removal OK")
		entries := api("history", nil, 200)["entries"].([]any)
		saved := api("history/read", obj{"id": entries[1].(obj)["id"]}, 200)
		if saved["version"] != float64(6) || saved["zones"].(obj)["services"] == nil {
			t.Fatal("missing confirmed service history")
		}
		if !reflect.DeepEqual(saved, copyConfig) {
			t.Fatal("encrypted backup differs from history")
		}
		saved["revision"] = off
		saved["password"] = password
		api("restore", saved, 409)
		review := api("restore/preview", saved, 200)
		if review["comparison"] == nil {
			t.Fatal("missing diff")
		}
		saved["network"].(obj)["proof"] = review["proof"]
		saved["zoneProof"] = review["zoneProof"]
		trial := api("restore", saved, 200)
		lan("dns", "192.0.3.15")
		api("cancel", obj{"revision": trial["revision"], "password": password}, 200)
		lan("dns", "none")
		if len(api("history", nil, 200)["entries"].([]any)) != len(entries) {
			t.Fatal("cancel created history")
		}
		t.Log("v6 history preview, restored DNS traffic and cancellation OK")
		if os.Getenv("FIREWALL404_WG_VM") == "yes" {
			server := api("wg/new", obj{}, 200)["key"]
			peer := api("wg/new", obj{"server": server}, 200)["key"]
			proposal["revision"] = off
			delete(proposal, "zoneProof")
			proposal["zones"].(obj)["groups"] = []obj{{"name": "DMZ", "interfaces": []string{"svc0"}}, {"name": "VPN", "interfaces": []string{"wg404a"}}}
			proposal["zones"].(obj)["wireguard"] = []obj{{"key": server, "name": "wg404a", "port": 51820, "endpoint": "vpn.example.org", "ipv4": "10.88.0.1/24", "enabled": true, "peers": []obj{{"key": peer, "name": "phone", "enabled": true, "ipv4": "10.88.0.2"}}}}
			proposal["zoneProof"] = api("zones/preview", proposal, 200)["zoneProof"]
			pending := api("zones/apply", proposal, 200)["revision"]
			api("confirm", obj{"revision": pending, "password": password}, 200)
			api("backup", nil, 409)
			api("wg/status", obj{}, 200)
			export := obj{"server": server, "peer": peer}
			api("wg/client", export, 403)
			export["password"] = password
			result := api("wg/client", export, 200)
			if !strings.Contains(result["profile"].(string), "PrivateKey = ") || !strings.HasPrefix(result["qr"].(string), "iVBOR") {
				t.Fatal("client export")
			}
			name := api("backups/run", obj{"password": password}, 200)["name"]
			readAge := func(field any) []byte {
				data, err := base64.StdEncoding.DecodeString(field.(string))
				if err != nil {
					t.Fatal(err)
				}
				reader, err := age.Decrypt(bytes.NewReader(data), key)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := io.ReadAll(reader)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			backup := readAge(api("backups/download", obj{"name": name}, 200)["file"])
			var bundle obj
			if json.Unmarshal(backup, &bundle) != nil || !bytes.Contains(readAge(bundle["wireguardKeys"]), []byte(server.(string))) {
				t.Fatal("missing encrypted keys")
			}
			t.Log("WireGuard web preview, confirm, export, QR and nested encrypted backup OK")
		}
	}
}
