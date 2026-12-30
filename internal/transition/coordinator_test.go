package transition

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"firewall404/internal/firewall"
	"firewall404/internal/policy"
	"firewall404/internal/storage"
)

type daemon struct {
	s    firewall.Reply
	lose string
}

func (d *daemon) Call(q firewall.Request) (firewall.Reply, error) {
	switch q.Op {
	case "apply":
		d.s.Pending = q.Config.Revision
		d.s.Deadline = 120001
	case "confirm":
		d.s.Revision = d.s.Pending
		d.s.Pending = ""
	case "cancel":
		d.s.Pending = ""
	}
	if q.Op == d.lose {
		return firewall.Reply{}, errors.New("response lost")
	}
	return d.s, nil
}
func TestSQLiteRecovery(t *testing.T) {
	for _, op := range []string{"apply", "confirm", "cancel", "sql"} {
		t.Run(op, func(t *testing.T) {
			db, err := storage.Open(t.TempDir() + "/test.db")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err = db.Exec(storage.Schema); err != nil {
				t.Fatal(err)
			}
			base := strings.Repeat("a", 32)
			if _, err = db.Exec("INSERT INTO meta VALUES('fw_revision',?)", base); err != nil {
				t.Fatal(err)
			}
			d := &daemon{s: firewall.Reply{Revision: base}, lose: op}
			reject := false
			save := func(tx *sql.Tx, d Draft) error {
				_, err := tx.Exec("INSERT INTO rules(id,type,proto,dport) VALUES(5,'filter','tcp','443')")
				if reject {
					return errors.New("SQL failure")
				}
				return err
			}
			c := New(db, d, save)
			rules := []policy.Rule{{ID: 5, Family: "ipv4", Type: "filter", Proto: "tcp", Chain: "input", Action: "accept", DPort: "443"}}
			_, err = c.Apply(base, "nft", rules, json.RawMessage("{}"))
			if op == "apply" {
				if err == nil {
					t.Fatal("missing failure")
				}
				d.s.Pending = "" // offline watchdog reverted
			} else {
				if err != nil {
					t.Fatal(err)
				}
				reject = op == "sql"
				if _, err = c.Settle(d.s.Pending, op != "cancel"); err == nil {
					t.Fatal("missing failure")
				}
				reject = false
			}
			d.lose = ""
			c = New(db, d, save)
			if _, err = c.Sync(); err != nil {
				t.Fatal(err)
			}
			if _, err = c.Sync(); err != nil {
				t.Fatal(err)
			}
			var n int
			if err = db.QueryRow("SELECT count(*) FROM rules").Scan(&n); err != nil {
				t.Fatal(err)
			}
			rev, intent, err := c.state()
			if err != nil || rev != d.s.Revision || intent != nil || (n == 1) != (op == "confirm" || op == "sql") {
				t.Fatal(n, rev, err)
			}
		})
	}
}
