package migration

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"firewall404/internal/storage"
)

// Only names from this list are interpolated into SQL. Never copy sqlite_schema,
// triggers, extensions or credentials for old web sessions into the new database.
type tableSpec struct {
	name     string
	since    int
	required string
	added    map[int]string
}

var tables = []tableSpec{
	{"users", 0, "id username pass_hash totp_secret totp_enabled totp_step", map[int]string{3: "role lang theme"}},
	{"recovery_codes", 0, "id user_id code_hash", nil},
	{"rules", 0, "id type proto in_if out_if sources dport dest_ip dest_port to_source name grp note enabled", map[int]string{
		2: "family sources6 dest_ip6 to_source6",
		4: "chain action priority starts expires rate connections logging source_alias port_alias",
	}},
	{"audit_logs", 0, "id at username ip action detail", nil},
	{"meta", 0, "key value", nil},
	{"settings", 3, "id minutes attempts retention backend", nil},
	{"login_limits", 3, "key count expires", nil},
	{"aliases", 4, "name sources sources6 ports", nil},
}

func scalar[T any](tx *sql.Tx, q string, args ...any) (T, error) {
	var v T
	err := tx.QueryRow(q, args...).Scan(&v)
	return v, err
}

func copyTable(tx *sql.Tx, spec tableSpec, version int) error {
	rows, err := tx.Query("SELECT name FROM pragma_table_info(?, 'old')", spec.name)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := map[string]bool{}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return err
		}
		found[key] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(found) == 0 && version < spec.since {
		return nil
	}
	fields := strings.Fields(spec.required)
	for _, key := range fields {
		if !found[key] {
			return fmt.Errorf("kolom wajib %s.%s hilang", spec.name, key)
		}
	}
	for since := 2; since <= 4; since++ {
		for _, key := range strings.Fields(spec.added[since]) {
			if found[key] {
				fields = append(fields, key)
			} else if version >= since {
				return fmt.Errorf("skema v%d kehilangan %s.%s", version, spec.name, key)
			}
		}
	}
	if len(found) != len(fields) {
		return fmt.Errorf("kolom tambahan tidak dikenali pada %s", spec.name)
	}
	if spec.name == "settings" {
		if _, err := tx.Exec("DELETE FROM main.settings"); err != nil {
			return err
		}
	}
	columns := strings.Join(fields, ",")
	_, err = tx.Exec("INSERT INTO main." + spec.name + "(" + columns + ") SELECT " + columns + " FROM old." + spec.name)
	if err != nil {
		return fmt.Errorf("salin %s: %w", spec.name, err)
	}
	return nil
}

func checkDB(tx *sql.Tx, name string) error {
	status, err := scalar[string](tx, "PRAGMA "+name+".integrity_check")
	if err != nil {
		return err
	}
	if status != "ok" {
		return errors.New("integritas SQLite gagal")
	}
	rows, err := tx.Query("PRAGMA " + name + ".foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("foreign key tidak valid")
	}
	return rows.Err()
}

type counts struct {
	Version   int `json:"schema_from"`
	Users     int `json:"users"`
	TwoFactor int `json:"two_factor"`
	Recovery  int `json:"recovery_codes"`
	Rules     int `json:"rules"`
	Aliases   int `json:"aliases"`
	Audit     int `json:"audit"`
}

func importDB(src, dst string, raw []byte) (report counts, state snapshot, err error) {
	db, err := storage.Open(dst)
	if err != nil {
		return report, state, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	uri, err := storage.URI(src, "ro")
	if err != nil {
		return report, state, err
	}
	if _, err = db.Exec("ATTACH DATABASE ? AS old", uri); err != nil {
		return report, state, err
	}
	tx, err := db.Begin()
	if err != nil {
		return report, state, err
	}
	defer tx.Rollback()
	report.Version, err = scalar[int](tx, "PRAGMA old.user_version")
	if err != nil {
		return report, state, err
	}
	if report.Version < 0 || report.Version > 4 {
		return report, state, fmt.Errorf("versi sumber %d tidak didukung", report.Version)
	}
	n, err := scalar[int](tx, `SELECT count(*) FROM pragma_table_list WHERE schema='old'
 AND (type!='table' OR name NOT IN ('users','recovery_codes','rules','audit_logs','meta','settings','sessions','login_limits','aliases'))
 AND name NOT GLOB 'sqlite_*'`)
	if err != nil {
		return report, state, err
	}
	if n != 0 {
		return report, state, errors.New("tabel tambahan atau virtual tidak didukung")
	}
	n, err = scalar[int](tx, "SELECT count(*) FROM old.sqlite_schema WHERE type IN ('trigger','view')")
	if err != nil {
		return report, state, err
	}
	if n != 0 {
		return report, state, errors.New("trigger dan view sumber tidak diizinkan")
	}
	if err = checkDB(tx, "old"); err != nil {
		return report, state, err
	}
	if _, err = tx.Exec(storage.Schema); err != nil {
		return report, state, err
	}
	for _, t := range tables {
		if err = copyTable(tx, t, report.Version); err != nil {
			return report, state, err
		}
	}
	if report.Version < 2 {
		_, err = tx.Exec(`UPDATE rules SET type='redirect' WHERE family='ipv4' AND type='dnat'
    AND coalesce(dest_ip,'')='' AND coalesce(dest_port,'')<>''`)
		if err != nil {
			return report, state, err
		}
	}
	n, err = scalar[int](tx, "SELECT count(*) FROM main.meta WHERE key='pending'")
	if err != nil {
		return report, state, err
	}
	if n > 0 {
		return report, state, errors.New("konfirmasi atau pulihkan transaksi SQLite yang tertunda")
	}
	var admins, settings int
	err = tx.QueryRow(`SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM users WHERE totp_enabled=1),
 (SELECT count(*) FROM recovery_codes),(SELECT count(*) FROM rules),(SELECT count(*) FROM aliases),
 (SELECT count(*) FROM audit_logs),(SELECT count(*) FROM users WHERE role='admin'),(SELECT count(*) FROM settings)`).
		Scan(&report.Users, &report.TwoFactor, &report.Recovery, &report.Rules, &report.Aliases, &report.Audit, &admins, &settings)
	if err != nil {
		return report, state, err
	}
	if admins == 0 || settings != 1 {
		return report, state, errors.New("admin atau pengaturan tidak lengkap")
	}
	if report.Rules > 500 || report.Aliases > 100 {
		return report, state, errors.New("batas konfigurasi asal terlampaui")
	}
	if state, err = reconcile(tx, raw); err != nil {
		return report, state, err
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO main.meta(key,value) VALUES('fw_revision',?)", state.Revision); err != nil {
		return report, state, err
	}
	if err = checkDB(tx, "main"); err != nil {
		return report, state, err
	}
	return report, state, tx.Commit()
}
