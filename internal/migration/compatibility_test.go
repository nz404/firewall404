package migration

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIntermediateVersions(t *testing.T) {
	const family = `ALTER TABLE rules ADD COLUMN family TEXT NOT NULL DEFAULT 'ipv4';
 ALTER TABLE rules ADD COLUMN sources6 TEXT NOT NULL DEFAULT '';
 ALTER TABLE rules ADD COLUMN dest_ip6 TEXT NOT NULL DEFAULT '';
 ALTER TABLE rules ADD COLUMN to_source6 TEXT NOT NULL DEFAULT '';
 UPDATE rules SET type='redirect' WHERE id=8; PRAGMA user_version=2;`
	const settings = `ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin';
 ALTER TABLE users ADD COLUMN lang TEXT NOT NULL DEFAULT 'id';
 ALTER TABLE users ADD COLUMN theme TEXT NOT NULL DEFAULT 'light';
 CREATE TABLE settings(id INTEGER PRIMARY KEY,minutes INTEGER,attempts INTEGER,retention INTEGER,backend TEXT);
 INSERT INTO settings VALUES(1,60,5,0,'auto');
 CREATE TABLE login_limits(key TEXT PRIMARY KEY,count INTEGER,expires INTEGER);
 PRAGMA user_version=3;`
	const journal = `{"revision":"legacy","backend":"nft","rules":[{"family":"ipv4","type":"redirect","proto":"tcp","dport":"4444","dest_port":"44","sources":"192.0.2.0/24","enabled":1}]}`
	for version, extra := range map[int]string{2: family, 3: family + settings} {
		src, dst := fixture(t, v1, initial+extra, journal)
		r, err := Run(src, dst)
		must(t, err)
		if r.Version != version || r.Enabled != 1 || r.Rules != 2 || r.Backend != "nft" {
			t.Fatal(r)
		}
	}
}

func TestCustomDBAndSourceIsolation(t *testing.T) {
	src, out := fixture(t, v1, initial, raw1)
	put(t, src, oldEnv, "DB=/var/lib/local.sqlite\n")
	must(t, os.Rename(filepath.Join(src, oldDB), filepath.Join(src, "var", "lib", "local.sqlite")))
	_, err := Run(src, out)
	must(t, err)
	// Content must be interpreted as configuration, never as a path outside the snapshot.
	put(t, src, oldEnv, "DB=/../../untrusted\n")
	if _, err = Run(src, ""); err == nil {
		t.Fatal("traversal accepted")
	}
}

func TestPlanIncludesAllGenerations(t *testing.T) {
	seen := map[string]string{}
	for _, item := range Plan() {
		if _, ok := seen[item.Source]; ok {
			t.Fatalf("duplicate candidate %s", item.Source)
		}
		seen[item.Source] = item.Destination
	}
	for _, name := range []string{"natpanel.service", "natpanel-fw.service", "firewall404-watch.service", "ip natpanel", "ip6 natpanel", "NATPANEL_PRE", "NATPANEL_FWD_A", "NATPANEL_IN_B"} {
		if seen[name] == "" {
			t.Fatal(name)
		}
	}
}
