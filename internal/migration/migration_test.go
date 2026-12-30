package migration

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"firewall404/internal/storage"
)

const v1 = `CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,pass_hash TEXT,
 totp_secret TEXT,totp_enabled INTEGER,totp_step INTEGER);
CREATE TABLE recovery_codes(id INTEGER PRIMARY KEY,user_id INTEGER,code_hash TEXT);
CREATE TABLE rules(id INTEGER PRIMARY KEY,type TEXT,proto TEXT,in_if TEXT,out_if TEXT,
 sources TEXT,dport TEXT,dest_ip TEXT,dest_port TEXT,to_source TEXT,name TEXT,grp TEXT,note TEXT,enabled INTEGER);
CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE audit_logs(id INTEGER PRIMARY KEY,at TEXT,username TEXT,ip TEXT,action TEXT,detail TEXT);`

const account = `INSERT INTO users(id,username,pass_hash,totp_secret,totp_enabled,totp_step)
 VALUES(9,'operator','$2b$12$fixture','JBSWY3DPEHPK3PXP',1,741);
 INSERT INTO recovery_codes VALUES(6,9,'fixture-hash');
 INSERT INTO audit_logs VALUES(7,'2025-06-22','operator','localhost','rule.create','test');
 INSERT INTO meta VALUES('previous','[]');`

const initial = `INSERT INTO rules(id,type,proto,dport,dest_port,sources,enabled)
 VALUES(8,'dnat','tcp','4444','44','192.0.2.0/24',1),(12,'masquerade','all','','','',0);`
const raw1 = `[{"type":"dnat","proto":"tcp","dport":"4444","dest_ip":"","dest_port":"44","sources":["192.0.2.0/24"]}]`
const current = `PRAGMA user_version=4;
 UPDATE users SET theme='dark',lang='en';
 INSERT INTO users(id,username,pass_hash,role) VALUES(15,'reader','fixture','viewer');
 INSERT INTO aliases VALUES('office','192.0.2.0/24','2001:db8::/64','443');
 INSERT INTO rules(id,type,proto,family,chain,action,priority,source_alias,port_alias,logging)
 VALUES(77,'filter','tcp','both','input','accept',21,'office','office',1);
 INSERT INTO meta VALUES('fw_revision','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
 INSERT INTO sessions(id,sid_hash,user_id,csrf,ip,agent,created,expires) VALUES('id','sid',9,'csrf','localhost','browser',1,100);
 UPDATE settings SET attempts=8,minutes=91,retention=20;
 INSERT INTO login_limits VALUES('login-user:operator',3,100);`
const raw4 = `{"backend":"iptables","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","rules":[
 {"type":"filter","id":77,"proto":"tcp","family":"both","chain":"input","action":"accept",
 "sources":"192.0.2.0/24","sources6":"2001:db8::/64","dport":"443","priority":21,"enabled":1,"logging":1}]}`

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func put(t *testing.T, root, name, contents string) {
	t.Helper()
	path := filepath.Join(root, name)
	must(t, os.MkdirAll(filepath.Dir(path), 0700))
	must(t, os.WriteFile(path, []byte(contents), 0600))
}
func fixture(t *testing.T, schema, extra, journal string) (string, string) {
	t.Helper()
	parent := t.TempDir()
	root := filepath.Join(parent, "source #1")
	path := filepath.Join(root, oldDB)
	must(t, os.MkdirAll(filepath.Dir(path), 0700))
	db, err := storage.Open(path)
	must(t, err)
	_, err = db.Exec(schema + account + extra)
	must(t, err)
	must(t, db.Close())
	if journal != "" {
		put(t, root, oldState, journal)
	}
	return root, filepath.Join(parent, "new")
}

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	must(t, err)
	return b
}

func TestInitial(t *testing.T) {
	src, out := fixture(t, v1, initial, raw1)
	orig := read(t, filepath.Join(src, oldDB))
	check, err := Run(src, "")
	must(t, err)
	if check.Published || check.Enabled != 1 || check.Rules != 2 || check.TwoFactor != 1 {
		t.Fatal(check)
	}
	result, err := Run(src, out)
	must(t, err)
	if !result.Published || result.Revision != check.Revision {
		t.Fatal(result)
	}
	if !bytes.Equal(orig, read(t, filepath.Join(src, oldDB))) {
		t.Fatal("source modified")
	}
	file := filepath.Join(out, "web", "firewall404.db")
	db, err := storage.Open(file)
	must(t, err)
	defer db.Close()
	var n int
	must(t, db.QueryRow(`SELECT count(*) FROM users u JOIN recovery_codes c ON c.user_id=u.id
 WHERE u.role='admin' AND u.username='operator' AND u.pass_hash='$2b$12$fixture'
 AND u.totp_enabled=1 AND u.totp_secret='JBSWY3DPEHPK3PXP' AND u.totp_step=741 AND c.code_hash='fixture-hash'
 AND (SELECT type FROM rules WHERE id=8)='redirect' AND (SELECT enabled FROM rules WHERE id=12)=0
 AND (SELECT value FROM meta WHERE key='previous')='[]' AND (SELECT count(*) FROM audit_logs)=1`).Scan(&n))
	if n != 1 {
		t.Fatal("incomplete account, undo or rules")
	}
	must(t, db.QueryRow("PRAGMA user_version").Scan(&n))
	if n != storage.Version {
		t.Fatal(n)
	}
	stat, err := os.Stat(file)
	must(t, err)
	if runtime.GOOS != "windows" && stat.Mode().Perm() != 0600 {
		t.Fatal("database permissions")
	}
	if _, err := Run(src, out); err == nil {
		t.Fatal("overwrote destination")
	}
}

func TestCurrent(t *testing.T) {
	src, out := fixture(t, storage.Schema, current, raw4)
	put(t, src, oldEnv, "HOST=192.0.2.10\nPORT=8091\nPROTECTED_PORTS=443, 2222\nCOOKIE_SECURE=0\n")
	put(t, src, oldSysctl, "# Managed by NATPanel v2\nnet/ipv6/conf/eth0/accept_ra=2\nnet.ipv6.conf.all.forwarding=1\n")
	report, err := Run(src, out)
	must(t, err)
	if report.Users != 2 || report.Aliases != 1 || report.Recovery != 1 || report.Audit != 1 || report.Backend != "iptables" {
		t.Fatal(report)
	}
	db, err := storage.Open(filepath.Join(out, "web", "firewall404.db"))
	must(t, err)
	defer db.Close()
	var n int
	must(t, db.QueryRow(`SELECT count(*) FROM rules WHERE id=77 AND source_alias='office' AND port_alias='office'
 AND (SELECT role FROM users WHERE id=15)='viewer' AND (SELECT theme FROM users WHERE id=9)='dark'
 AND (SELECT count(*) FROM sessions)=0 AND (SELECT attempts FROM settings)=8
 AND (SELECT count(*) FROM login_limits)=1 AND (SELECT value FROM meta WHERE key='fw_revision')=?`, report.Revision).Scan(&n))
	if n != 1 {
		t.Fatal("settings, references or revision changed")
	}
	raw := read(t, filepath.Join(out, "daemon", "rules.json"))
	var s snapshot
	must(t, json.Unmarshal(raw, &s))
	if len(s.Rules) != 1 || s.Rules[0].Sources6 != "2001:db8::/64" || s.Rules[0].DPort != "443" || s.Revision != report.Revision {
		t.Fatal("wrong projection")
	}
	env := string(read(t, filepath.Join(out, "config", "firewall404.env")))
	if !strings.Contains(env, "FIREWALL404_PROTECTED_PORTS=443,2222") || !strings.Contains(env, "FIREWALL404_HOST=192.0.2.10") {
		t.Fatal("env lost")
	}
	if !bytes.Contains(read(t, filepath.Join(out, "config", "99-firewall404.conf")), []byte("eth0/accept_ra=2")) {
		t.Fatal("RA lost")
	}
	b, _ := json.Marshal(report)
	for _, s := range [][]byte{raw, b} {
		if bytes.Contains(s, []byte("fixture")) || bytes.Contains(s, []byte("JBSW")) {
			t.Fatal("credential leak")
		}
	}
}

func TestRefuseUnsafeImport(t *testing.T) {
	for _, tc := range []struct{ name, sql, raw string }{
		{"future", "PRAGMA user_version=9;", raw4},
		{"sql pending", "INSERT INTO meta VALUES('pending','{}');", raw4},
		{"pending", "", strings.Replace(raw4, "{", `{"previous":{},`, 1)},
		{"bad json", "", "{"},
		{"missing", "", ""},
		{"revision", "", strings.ReplaceAll(raw4, "aaaa", "bbbb")},
		{"same revision changed port", "", strings.Replace(raw4, "443", "80", 1)},
		{"different order", "UPDATE rules SET priority=42;", raw4},
		{"alias missing", "DELETE FROM aliases;", raw4},
		{"no admin", "UPDATE users SET role='viewer';", raw4},
		{"trigger", "CREATE TRIGGER surprise AFTER DELETE ON rules BEGIN SELECT 1; END;", raw4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, out := fixture(t, storage.Schema, current+tc.sql, tc.raw)
			if _, err := Run(src, out); err == nil {
				t.Fatal("unexpected success")
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("partial output")
			}
			paths, err := os.ReadDir(filepath.Dir(out))
			must(t, err)
			if len(paths) != 1 {
				t.Fatal("leftover private files")
			}
		})
	}
}

func TestEmptyAndConfig(t *testing.T) {
	root, out := fixture(t, v1, "", "")
	if _, err := Run(root, filepath.Join(root, "nested")); err == nil {
		t.Fatal("nested destination accepted")
	}
	if _, err := Run(root, out); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"HOST=$(id)", "PORT=0", "DB=/../escape", "PORT=80\nPORT=90", "EXTRA=unsafe", "COOKIE_SECURE=-1"} {
		if _, _, err := config([]byte(bad)); err == nil {
			t.Fatal("bad config accepted")
		}
	}
	if _, err := forwarding([]byte("net.ipv4.conf.all.accept_redirects=1")); err == nil {
		t.Fatal("unexpected sysctl")
	}
}

func TestReadCommittedWAL(t *testing.T) {
	src, out := fixture(t, v1, "", "")
	db, err := storage.Open(filepath.Join(src, oldDB))
	must(t, err)
	defer db.Close()
	_, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;" + initial)
	must(t, err)
	put(t, src, oldState, raw1)
	res, err := Run(src, out)
	must(t, err)
	if res.Rules != 2 {
		t.Fatal("committed WAL data missing")
	}
}
