package web

import (
	"bytes"
	"strings"
	"testing"
)

func TestConsoleRestore(t *testing.T) {
	for _, full := range []bool{false, true} {
		b := fixture(t)
		b.login("admin", "", 200)
		base := b.call("state", nil, 200)["revision"]
		q := object{"revision": base, "name": "first", "type": "filter", "family": "ipv4", "proto": "tcp", "chain": "input", "action": "drop", "dport": "9448", "enabled": true}
		q["previewRevision"] = b.call("preview", q, 200)["revision"]
		q["password"] = pass
		next := b.call("rules", q, 200)["revision"]
		b.call("confirm", object{"revision": next}, 200)
		for _, confirm := range []bool{false, true} {
			in := "1\n"
			if full {
				in = "127.0.0.1\n" + in
			}
			if confirm {
				in += "1\n"
			} else {
				in += "0\n"
			}
			var out bytes.Buffer
			if err := b.s.ConsoleRestore(full, strings.NewReader(in), &out); err != nil {
				t.Fatal(full, err, out.String())
			}
			st, p, err := b.s.current()
			if err != nil || st.Pending != "" || confirm != (len(p.Config.Rules) == 0) {
				t.Fatal(err, out.String())
			}
		}
	}
}
func TestConsoleExistingPasswordOnly(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	b.call("users/create", object{"username": "read", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	if ResetExisting(b.s.db, "typo", pass) == nil {
		t.Fatal("created unknown admin")
	}
	for _, name := range []string{"read", "admin"} {
		if err := ResetExisting(b.s.db, name, "local-test-3343"); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := b.s.db.QueryRow("SELECT count(*) FROM users WHERE role='viewer' AND username='read'").Scan(&count); err != nil || count != 1 {
		t.Fatal(err, count)
	}
	b.call("me", nil, 401)
}
