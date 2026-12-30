package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/network"
	"firewall404/internal/transition"
)

const historySchema = `
CREATE TABLE IF NOT EXISTS configuration_history(
 id INTEGER PRIMARY KEY AUTOINCREMENT, revision TEXT NOT NULL,
 at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, actor TEXT NOT NULL,
 operation TEXT NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS backup_plan(
 id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL,
 hour INTEGER NOT NULL, recipient TEXT NOT NULL, last TEXT NOT NULL);
INSERT OR IGNORE INTO backup_plan VALUES(1,0,2,'','');`

type accessPolicy struct {
	Minutes   int `json:"minutes"`
	Attempts  int `json:"attempts"`
	Retention int `json:"retention"`
}

func (p accessPolicy) valid() bool {
	return p.Minutes >= 5 && p.Minutes <= 10080 && p.Attempts >= 3 && p.Attempts <= 20 && p.Retention >= 0 && p.Retention <= 3650
}

func (p accessPolicy) save(tx *sql.Tx) error {
	if !p.valid() {
		return bad("Kebijakan tidak valid")
	}
	if err := one(tx.Exec("UPDATE settings SET minutes=?,attempts=?,retention=? WHERE id=1", p.Minutes, p.Attempts, p.Retention)); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE sessions SET expires=min(expires,created+?)", p.Minutes*60000); err != nil {
		return err
	}
	_, err := tx.Exec(pruneAudit)
	return err
}

type archive struct {
	WGKeys  []byte `json:"wireguardKeys,omitempty"`
	Version int    `json:"version"`
	configuration
	Network  *network.Change `json:"network,omitempty"`
	Policy   accessPolicy    `json:"policy"`
	Forward4 bool            `json:"forward4"`
	Forward6 bool            `json:"forward6"`
}

func currentArchive(tx *sql.Tx, st firewall.Reply) (archive, error) {
	a := archive{Version: 6, Forward4: st.Managed.IPv4, Forward6: st.Managed.IPv6}
	if st.Allow != "" {
		a.Network = &network.Change{Replace: true, Steps: network.Desired(st.Managed.Network), Allow: st.Allow}
	}
	var err error
	if a.configuration, err = loadConfig(tx); err != nil {
		return a, err
	}
	err = tx.QueryRow("SELECT minutes,attempts,retention FROM settings WHERE id=1").Scan(&a.Policy.Minutes, &a.Policy.Attempts, &a.Policy.Retention)
	return a, err
}

func snapshot(tx *sql.Tx, st firewall.Reply, actor, op string) error {
	a, err := currentArchive(tx, st)
	if err != nil {
		return err
	}
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO configuration_history(revision,actor,operation,data) VALUES(?,?,?,?)", st.Revision, actor, op, data); err != nil {
		return err
	}
	// Keep the newest even if a single configuration exceeds the size budget.
	_, err = tx.Exec(`DELETE FROM configuration_history WHERE id IN (
 SELECT id FROM (SELECT id,row_number() OVER (ORDER BY id DESC) AS n,
 sum(length(data)) OVER (ORDER BY id DESC) AS bytes FROM configuration_history)
 WHERE n>100 OR (n>1 AND bytes>67108864))`)
	return err
}

func baseline(tx *sql.Tx, st firewall.Reply) error {
	var exists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM configuration_history)").Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	return snapshot(tx, st, "system", "baseline")
}

func confirmedHistory(tx *sql.Tx, d transition.Draft, st firewall.Reply) error {
	var p proposal
	if err := json.Unmarshal(d.Data, &p); err != nil {
		return err
	}
	if p.Operation == "rollback" {
		queueNotification(tx, "rollback", st.Now/1000)
	}
	return snapshot(tx, st, p.Username, p.Operation)
}

func (s *Server) archive(st firewall.Reply) (archive, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return archive{}, err
	}
	defer tx.Rollback()
	return currentArchive(tx, st)
}

// Bind normalized input to this session and the full starting configuration.
// Proofs are returned by the daemon after preview and checked independently.
func (s *Server) reviewRestore(a actor, st firewall.Reply, c configuration, q change, preview bool) (object, error) {
	before, err := s.archive(st)
	if err != nil {
		return nil, err
	}
	after := before
	after.configuration = c
	if q.Policy != nil {
		after.Policy = *q.Policy
	}
	if q.Network != nil {
		n := *q.Network
		n.Proof = ""
		after.Network = &n
	}
	pair := object{"before": before, "after": after}
	raw, err := json.Marshal([]any{a.SID, st.Revision, q.Version, pair})
	if err != nil {
		return nil, err
	}
	key := digest(string(raw))
	if preview {
		s.review = key
		s.reviewUntil = s.now().Add(5 * time.Minute)
		return pair, nil
	}
	if key != s.review || !s.now().Before(s.reviewUntil) {
		return nil, fault{409, "Tinjau kembali backup di sesi ini"}
	}
	s.review = ""
	return nil, nil
}

func (s *Server) history() (any, error) {
	if _, _, err := s.current(); err != nil {
		return nil, err
	}
	plan, err := s.plan()
	if err != nil {
		return nil, err
	}
	files, fileErr := s.filesList()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := query(tx, "SELECT id,revision,at,actor,operation FROM configuration_history ORDER BY id DESC")
	return object{"entries": rows, "plan": plan, "files": files, "failed": s.backupFailed || fileErr != nil}, err
}

func (s *Server) readHistory(id int64) (any, error) {
	var raw []byte
	err := s.db.QueryRow("SELECT data FROM configuration_history WHERE id=?", id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fault{404, "Tidak ditemukan"}
	}
	return json.RawMessage(raw), err
}
