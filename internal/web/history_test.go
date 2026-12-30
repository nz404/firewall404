package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
)

func TestHistoryReview(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	list := func() []any { return b.call("history", nil, 200)["entries"].([]any) }
	if len(list()) != 1 {
		t.Fatal("missing baseline")
	}
	initial := b.call("history/read", object{"id": 1}, 200)
	b.call("policy", object{"password": pass, "minutes": 80, "attempts": 4, "retention": 0}, 200)
	rev := b.call("state", nil, 200)["revision"]
	initial["password"] = pass
	initial["revision"] = rev
	b.call("restore", initial, 409)
	b.call("restore/preview", initial, 200)
	other := browser{T: t, s: b.s}
	other.login("admin", "", 200)
	other.call("restore", initial, 409)
	backend := initial["backend"]
	initial["backend"] = "iptables"
	b.call("restore", initial, 409)
	initial["backend"] = backend
	result := b.call("restore", initial, 200)
	if len(list()) != 2 {
		t.Fatal("pending snapshot")
	}
	b.call("confirm", object{"revision": result["revision"], "password": pass}, 200)
	if len(list()) != 3 {
		t.Fatal("missing confirmed snapshot")
	}
	restored := b.call("history/read", object{"id": 3}, 200)
	if restored["policy"].(object)["minutes"] != initial["policy"].(object)["minutes"] {
		t.Fatal("policy not restored")
	}
	initial["revision"] = result["revision"]
	b.call("restore/preview", initial, 200)
	b.s.reviewUntil = b.s.now()
	b.call("restore", initial, 409)
	b.call("history/read", object{"id": 999}, 404)
	b.call("users/create", object{"username": "viewer", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	other.login("viewer", "", 200)
	other.call("history", nil, 403)
	for _, op := range []string{"history/read", "backups/run", "backups/schedule", "backups/download"} {
		other.call(op, object{}, 403)
	}
}

func TestEncryptedSchedule(t *testing.T) {
	b := fixture(t)
	dir := filepath.Join(t.TempDir(), "backups")
	b.s.opts.BackupDir = dir
	b.login("admin", "", 200)
	key, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	maintain := func() {
		t.Helper()
		if e := b.s.Maintain(); e != nil {
			t.Fatal(e)
		}
	}
	files := func() []string {
		t.Helper()
		names, e := b.s.filesList()
		if e != nil {
			t.Fatal(e)
		}
		return names
	}
	maintain()
	if len(files()) != 0 {
		t.Fatal("default should be off")
	}
	q := object{"enabled": true, "hour": b.s.now().UTC().Hour(), "recipient": key.String(), "password": pass}
	b.call("backups/schedule", q, 400)
	q["recipient"] = key.Recipient().String()
	b.call("backups/schedule", q, 200)
	rev := b.call("state", nil, 200)["revision"]
	change := b.call("aliases", object{"revision": rev, "name": "dns", "ports": "53", "operation": "create", "password": pass}, 200)
	maintain()
	b.call("backups/run", object{"password": pass}, 409)
	if len(files()) != 0 {
		t.Fatal("pending backup")
	}
	b.call("confirm", object{"revision": change["revision"], "password": pass}, 200)
	maintain()
	maintain()
	if len(files()) != 1 {
		t.Fatal("expected one scheduled backup")
	}
	b.call("backups/download", object{"name": "../firewall404.db"}, 403)
	reply := b.call("backups/download", object{"name": files()[0]}, 200)
	raw, err := base64.StdEncoding.DecodeString(reply["file"].(string))
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = age.Decrypt(bytes.NewReader(raw), wrong); err == nil {
		t.Fatal("wrong key accepted")
	}
	corrupt := bytes.Clone(raw)
	corrupt[len(corrupt)-1] ^= 1
	if r, e := age.Decrypt(bytes.NewReader(corrupt), key); e == nil {
		if _, e = io.ReadAll(r); e == nil {
			t.Fatal("damaged archive accepted")
		}
	}
	reader, err := age.Decrypt(bytes.NewReader(raw), key)
	if err != nil {
		t.Fatal(err)
	}
	clear, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	var data object
	if json.Unmarshal(clear, &data) != nil || len(data["aliases"].([]any)) != 1 || bytes.Contains(clear, []byte(pass)) {
		t.Fatal("wrong payload")
	}
	data["revision"] = change["revision"]
	b.call("restore/preview", data, 200)
	data["password"] = pass
	pending := b.call("restore", data, 200)
	b.call("cancel", object{"revision": pending["revision"], "password": pass}, 200)
	foreign := filepath.Join(dir, "admin.age")
	if err = os.WriteFile(foreign, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	b.call("backups/run", object{"password": pass}, 200)
	now := b.s.now()
	b.s.now = func() time.Time { return now }
	for range 16 {
		now = now.Add(24 * time.Hour)
		maintain()
	}
	if len(files()) != 14 {
		t.Fatal("rotation failed")
	}
	if _, err = os.Stat(foreign); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotRecoveryAndRetention(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	rev := b.call("state", nil, 200)["revision"]
	trial := b.call("aliases", object{"revision": rev, "name": "dns", "ports": "53", "operation": "create", "password": pass}, 200)
	// The daemon committed but the panel did not receive its reply.
	st := &b.s.fw.(*fake).st
	st.Revision = trial["revision"].(string)
	st.Pending = ""
	if err := Initialize(b.s.db); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := b.s.Maintain(); err != nil {
			t.Fatal(err)
		}
	}
	entries := b.call("history", nil, 200)["entries"].([]any)
	if len(entries) != 2 || entries[0].(object)["revision"] != st.Revision {
		t.Fatal(entries)
	}
	tx, err := b.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for range 101 {
		if err = snapshot(tx, *st, "admin", "policy"); err != nil {
			t.Fatal(err)
		}
	}
	var count, first int
	if err = tx.QueryRow("SELECT count(*),min(id) FROM configuration_history").Scan(&count, &first); err != nil || count != 100 || first != 4 {
		t.Fatal(count, first, err)
	}
}

func TestBackupFailureAndRetry(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	key, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	b.call("backups/schedule", object{"enabled": true, "recipient": key.Recipient().String(), "password": pass}, 200)
	parent := t.TempDir()
	b.s.opts.BackupDir = filepath.Join(parent, "absent", "backups")
	if err = b.s.Maintain(); err != nil || !b.s.backupFailed {
		t.Fatal("backup failure must leave panel available", err)
	}
	b.s.opts.BackupDir = filepath.Join(parent, "backups")
	if err = b.s.Maintain(); err != nil || !b.s.backupFailed {
		t.Fatal("missing backoff", err)
	}
	later := b.s.now().Add(6 * time.Minute)
	b.s.now = func() time.Time { return later }
	if err = b.s.Maintain(); err != nil || b.s.backupFailed {
		t.Fatal("retry failed", err)
	}
	if list, e := b.s.filesList(); e != nil || len(list) != 1 {
		t.Fatal(list, e)
	}
}
