package web

import (
	"strings"
	"testing"

	"firewall404/internal/policy"
)

func TestConflictScope(t *testing.T) {
	a := policy.Rule{ID: 4, Type: "dnat", Family: "both", Proto: "tcp", In: "eth0", DPort: "2100-2150", Sources: "192.0.2.0/24", Expires: 5000}
	b := policy.Rule{ID: 9, Type: "redirect", Family: "ipv4", Proto: "both", DPort: "53,2110", Sources: "192.0.2.25", Starts: 4999}
	conflictsFor := func(b policy.Rule) string { return strings.Join(conflicts([]policy.Rule{a, b}, nil, 3000, nil), " ") }
	if got := conflictsFor(b); !strings.Contains(got, "#4 → #9 · IPv4/tcp 2110") {
		t.Fatal(got)
	}
	for _, change := range []func(*policy.Rule){
		func(r *policy.Rule) { r.Starts = 5000 },
		func(r *policy.Rule) { r.In = "eth1" },
		func(r *policy.Rule) { r.Sources = "198.51.100.0/24" },
		func(r *policy.Rule) { r.Proto = "udp" },
		func(r *policy.Rule) { r.DPort = "2151-2160" },
	} {
		r := b
		change(&r)
		if got := conflictsFor(r); got != "" {
			t.Fatal(got)
		}
	}
}

func TestLocalSockets(t *testing.T) {
	sockets := map[socketKey]bool{}
	raw := "0: 00000000000000000000000000000000:1F90 0:0 0A\n1: 0:1F91 0:0 01\n"
	if err := scanSockets(strings.NewReader(raw), "IPv6", "tcp", sockets); err != nil {
		t.Fatal(err)
	}
	if err := scanSockets(strings.NewReader("0: 0:0035 0:0 07\n"), "IPv4", "udp", sockets); err != nil {
		t.Fatal(err)
	}
	if len(sockets) != 3 || !sockets[socketKey{"IPv4", "udp", 53}] {
		t.Fatal(sockets)
	}
	r := policy.Rule{ID: 4, Type: "redirect", Family: "ipv4", Proto: "tcp", DPort: "8080"}
	w := strings.Join(conflicts([]policy.Rule{r}, []int{8080}, 1, sockets), ",")
	if !strings.Contains(w, "listen") || !strings.Contains(w, "management") {
		t.Fatal(w)
	}
}

func TestAdminActions(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	b.call("users/create", object{"username": "viewer", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	v := browser{T: t, s: b.s}
	v.login("viewer", "", 200)
	v.call("live", nil, 403)
	for _, op := range []string{"live", "ipforward"} {
		v.call(op, object{"password": pass}, 403)
		b.call(op, object{"password": "invalid"}, 403)
	}
	rev := b.call("state", nil, 200)["revision"]
	b.call("ipforward", object{"family": "ipv5", "password": pass, "revision": rev}, 400)
	b.call("live", object{"revision": rev, "password": pass, "raw": "invalid"}, 400)
	next := b.call("ipforward", object{"family": "ipv6", "password": pass, "revision": rev}, 200)
	b.call("confirm", object{"revision": next["revision"], "password": pass}, 200)
	b.call("rollback", object{"password": pass, "revision": next["revision"]}, 400)
}

func TestOrderAliasAndSchedule(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	rev := b.call("state", nil, 200)["revision"]
	apply := func(op string, x object) {
		t.Helper()
		x["password"] = pass
		x["revision"] = rev
		if op == "rules" {
			x["previewRevision"] = rev
		}
		next := b.call(op, x, 200)["revision"]
		b.call("confirm", object{"password": pass, "revision": next}, 200)
		rev = next
	}
	apply("aliases", object{"name": "office", "sources": "192.0.2.0/24", "sources6": "2001:db8::/64", "ports": "443,8443", "operation": "create"})
	for _, name := range []string{"alpha", "beta"} {
		apply("rules", object{"name": name, "type": "filter", "chain": "input", "action": "accept", "proto": "tcp", "family": "both", "source_alias": "office", "port_alias": "office", "enabled": true, "priority": 5, "logging": 1, "rate": 20, "connections": 4, "starts": 5, "expires": 2000000000000})
	}
	apply("move", object{"direction": "up", "id": 2})
	rows := b.call("state", nil, 200)["rules"].([]any)
	first := rows[0].(object)
	if first["name"] != "beta" || first["source_alias"] != "office" || first["logging"] != float64(1) || first["rate"] != float64(20) || first["connections"] != float64(4) {
		t.Fatal(rows)
	}
	b.call("aliases", object{"operation": "delete", "name": "office", "password": pass, "revision": rev}, 400)
}
