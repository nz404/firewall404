package web

import (
	"path/filepath"
	"strings"
	"testing"

	"firewall404/internal/storage"
)

func TestUpgradeFrom201(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "upgrade.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := strings.Replace(storage.Schema, "DEFAULT 'en' CHECK(lang", "DEFAULT 'id' CHECK(lang", 1)
	if _, err = db.Exec(old); err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO users(id,username,pass_hash,totp_secret,totp_enabled,theme) VALUES(7,'owner','oldhash','SECRET',1,'dark');
 INSERT INTO users(id,username,pass_hash,theme) VALUES(8,'reader','oldhash','light');
 INSERT INTO recovery_codes(user_id,code_hash) VALUES(7,'oldcode');
 INSERT INTO rules(id,type,proto,enabled) VALUES(12,'masquerade','all',0);
 INSERT INTO meta(key,value) VALUES('fw_revision','00112233445566778899aabbccddeeff');`)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = Initialize(db); err != nil {
			t.Fatal(err)
		}
	}
	if err = SetPassword(db, "other", "12345678"); err != nil {
		t.Fatal(err)
	}
	var preserved bool
	err = db.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE id=7 AND pass_hash='oldhash' AND totp_enabled=1 AND totp_secret='SECRET' AND lang='id' AND theme='dark' AND theme_auto=0)
 AND EXISTS(SELECT 1 FROM users WHERE id=8 AND theme='light' AND theme_auto=0)
 AND EXISTS(SELECT 1 FROM users WHERE username='other' AND lang='en' AND theme_auto=1)
 AND EXISTS(SELECT 1 FROM recovery_codes WHERE user_id=7 AND code_hash='oldcode')
 AND EXISTS(SELECT 1 FROM rules WHERE id=12 AND enabled=0)
 AND EXISTS(SELECT 1 FROM meta WHERE key='fw_revision' AND value='00112233445566778899aabbccddeeff')`).Scan(&preserved)
	if err != nil || !preserved {
		t.Fatal(err, preserved)
	}
}
