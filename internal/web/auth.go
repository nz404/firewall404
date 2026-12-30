package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"firewall404/internal/storage"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const passwordCost = 12

var username = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")

func token(n int) string     { b := make([]byte, n); rand.Read(b); return hex.EncodeToString(b) }
func digest(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func hashPassword(p string, cost int) (string, error) {
	if !utf8.ValidString(p) || utf8.RuneCountInString(p) < 8 || len(p) > 72 || strings.ContainsRune(p, 0) {
		return "", bad("Password minimal 8 karakter dan maksimal 72 byte")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(p), cost)
	return string(h), err
}

func Initialize(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version, tables int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err = tx.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table'").Scan(&tables); err != nil {
		return err
	}
	if version == 0 && tables == 0 {
		if _, err = tx.Exec(storage.Schema); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO meta(key,value) VALUES('fw_revision',?)", strings.Repeat("0", 32)); err != nil {
			return err
		}
	} else if version != storage.Version {
		return errors.New("versi database berbeda, jalankan migrasi offline")
	}
	// The v5 theme constraint only allows light and dark. Keep each user's
	// manual choice and opt new accounts into system colors on creation.
	var hasAutoTheme bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('users') WHERE name='theme_auto')").Scan(&hasAutoTheme); err != nil {
		return err
	}
	if !hasAutoTheme {
		if _, err = tx.Exec("ALTER TABLE users ADD COLUMN theme_auto INTEGER NOT NULL DEFAULT 0 CHECK(theme_auto IN (0,1))"); err != nil {
			return err
		}
	}
	// Additive for existing v5 databases. Revocation cascades with the session.
	if _, err = tx.Exec("CREATE TABLE IF NOT EXISTS reauth (sid TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE, valid_until INTEGER NOT NULL)"); err != nil {
		return err
	}
	if _, err = tx.Exec("CREATE TABLE IF NOT EXISTS feed_attempts(key TEXT PRIMARY KEY,at INTEGER NOT NULL)"); err != nil {
		return err
	}
	if _, err = tx.Exec(notificationSchema); err != nil {
		return err
	}
	if _, err = tx.Exec(historySchema); err != nil {
		return err
	}
	return tx.Commit()
}

// AdminFactorsReady checks the current enrollment state without reading secrets.
func AdminFactorsReady(db *sql.DB) bool {
	var ready bool
	err := db.QueryRow("SELECT count(*) > 0 AND min(totp_enabled) = 1 FROM users WHERE role='admin'").Scan(&ready)
	return err == nil && ready
}

// SetPassword is a local account recovery operation. Keep role and factor.
func SetPassword(db *sql.DB, name, p string) error   { return setPassword(db, name, p, false) }
func ResetExisting(db *sql.DB, name, p string) error { return setPassword(db, name, p, true) }
func setPassword(db *sql.DB, name, p string, existing bool) error {
	if !username.MatchString(name) {
		return bad("Nama pengguna tidak valid")
	}
	hash, err := hashPassword(p, passwordCost)
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	if existing {
		err = tx.QueryRow("UPDATE users SET pass_hash=? WHERE username=? RETURNING id", hash, name).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("unknown account. No user created")
		}
	} else {
		err = tx.QueryRow("INSERT INTO users(username,pass_hash,role,lang,theme_auto) VALUES(?,?,'admin','en',1) ON CONFLICT(username) DO UPDATE SET pass_hash=excluded.pass_hash RETURNING id", name, hash).Scan(&id)
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM sessions WHERE user_id=?", id); err != nil {
		return err
	}
	if err = (actor{Name: name, IP: "local"}).audit(tx, "passwd", "console"); err != nil {
		return err
	}
	return tx.Commit()
}

type actor struct {
	ID                                    int64
	Name, Role, Lang, Theme, Hash, Secret string
	TOTP                                  bool
	IP, SID, CSRF                         string
	Expires                               int64
}

func (a actor) admin() bool { return a.Role == "admin" }
func (a actor) audit(tx *sql.Tx, op, detail string) error {
	_, err := tx.Exec("INSERT INTO audit_logs(username,ip,action,detail) VALUES(?,?,?,?)", a.Name, a.IP, op, detail)
	return err
}

func session(tx *sql.Tx, r *http.Request, ip string, now time.Time) (actor, error) {
	a := actor{IP: ip}
	c, err := r.Cookie("sid")
	if err != nil || len(c.Value) != 64 {
		return a, unauth
	}
	err = tx.QueryRow(`SELECT u.id,u.username,u.role,u.lang,CASE WHEN u.theme_auto THEN 'auto' ELSE u.theme END,
 u.pass_hash,coalesce(u.totp_secret,''),u.totp_enabled,s.id,s.csrf,s.expires
 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.sid_hash=? AND s.expires>?`, digest(c.Value), now.UnixMilli()).Scan(&a.ID, &a.Name, &a.Role, &a.Lang, &a.Theme, &a.Hash, &a.Secret, &a.TOTP, &a.SID, &a.CSRF, &a.Expires)
	if errors.Is(err, sql.ErrNoRows) || err == nil && len(a.CSRF) < 32 {
		return a, unauth
	}
	return a, err
}

type throttle struct {
	keys [2]string
	now  int64
}

func limits(tx *sql.Tx, a actor, scope string, now time.Time) (throttle, error) {
	t := throttle{[2]string{scope + "-ip:" + a.IP, scope + "-user:" + a.Name}, now.UnixMilli()}
	var blocked bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM login_limits WHERE key IN (?,?) AND expires>? AND count>=(SELECT attempts FROM settings WHERE id=1))`, t.keys[0], t.keys[1], t.now).Scan(&blocked)
	if err != nil {
		return t, err
	}
	if blocked {
		return t, fault{429, "Terlalu banyak percobaan. Coba lagi setelah 15 menit."}
	}
	return t, nil
}

// Commit only rate-limit bookkeeping and the failed attempt. No session or
// account change may precede this call.
func (t throttle) fail(tx *sql.Tx, a actor, scope string, result error) error {
	for _, key := range t.keys {
		_, err := tx.Exec(`INSERT INTO login_limits(key,count,expires) VALUES(?,1,?)
  ON CONFLICT(key) DO UPDATE SET count=CASE WHEN expires<=? THEN 1 ELSE count+1 END,
  expires=CASE WHEN expires<=? THEN excluded.expires ELSE expires END`, key, t.now+900000, t.now, t.now)
		if err != nil {
			return err
		}
	}
	if scope == "login" {
		var crossed bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM login_limits WHERE key IN (?,?) AND count=3)", t.keys[0], t.keys[1]).Scan(&crossed) == nil && crossed {
			queueNotification(tx, "login", t.now/1000)
		}
	}
	if err := a.audit(tx, scope+".failed", ""); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return result
}

func (t throttle) clear(tx *sql.Tx) error {
	_, err := tx.Exec("DELETE FROM login_limits WHERE key IN (?,?)", t.keys[0], t.keys[1])
	return err
}

func matches(hash, p string) bool {
	return utf8.ValidString(p) && utf8.RuneCountInString(p) >= 8 && !strings.ContainsRune(p, 0) && len(p) <= 72 && bcrypt.CompareHashAndPassword([]byte(hash), []byte(p)) == nil
}

func validUntil(tx *sql.Tx, a actor) (int64, error) {
	var until int64
	err := tx.QueryRow("SELECT coalesce((SELECT valid_until FROM reauth WHERE sid=?),0)", a.SID).Scan(&until)
	return min(a.Expires, until), err
}

func checkPassword(tx *sql.Tx, a actor, p string, now time.Time) error {
	if p == "" {
		until, err := validUntil(tx, a)
		if err != nil {
			return err
		}
		if until > now.UnixMilli() {
			return nil
		}
		return fault{403, "Password required"}
	}
	t, err := limits(tx, a, "reauth", now)
	if err != nil {
		return err
	}
	if !matches(a.Hash, p) {
		return t.fail(tx, a, "reauth", fault{403, "Password salah"})
	}
	if err = t.clear(tx); err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO reauth(sid,valid_until) VALUES(?,?) ON CONFLICT(sid) DO UPDATE SET valid_until=excluded.valid_until WHERE valid_until<=?", a.SID, now.Add(10*time.Minute).UnixMilli(), now.UnixMilli())
	return err
}

func stepFor(secret, code string, now time.Time) int64 {
	if len(code) != 6 || secret == "" {
		return 0
	}
	for _, delta := range []int64{0, -1, 1} {
		step := now.Unix()/30 + delta
		want, err := totp.GenerateCode(secret, time.Unix(step*30, 0))
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step
		}
	}
	return 0
}

func consume(tx *sql.Tx, a actor, code string, now time.Time) (bool, error) {
	var res sql.Result
	var err error
	if step := stepFor(a.Secret, code, now); step > 0 {
		res, err = tx.Exec("UPDATE users SET totp_step=? WHERE id=? AND totp_step<?", step, a.ID, step)
	} else if len(code) == 16 {
		res, err = tx.Exec("DELETE FROM recovery_codes WHERE user_id=? AND code_hash=?", a.ID, digest(strings.ToLower(code)))
	} else {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Server) login(tx *sql.Tx, w http.ResponseWriter, r *http.Request, raw []byte, ip string, now time.Time) (any, error) {
	var q struct{ Username, Password, Code string }
	if err := decode(raw, &q); err != nil {
		return nil, err
	}
	a := actor{IP: ip, Name: q.Username}
	if !username.MatchString(a.Name) {
		return nil, bad("Nama pengguna tidak valid")
	}
	t, err := limits(tx, a, "login", now)
	if err != nil {
		return nil, err
	}
	err = tx.QueryRow("SELECT id,pass_hash,totp_enabled,coalesce(totp_secret,'') FROM users WHERE username=?", a.Name).Scan(&a.ID, &a.Hash, &a.TOTP, &a.Secret)
	missing := errors.Is(err, sql.ErrNoRows)
	if missing {
		a.Hash = string(s.dummy)
	} else if err != nil {
		return nil, err
	}
	reject := fault{401, "Login atau kode tidak valid"}
	if !matches(a.Hash, q.Password) || missing {
		return nil, t.fail(tx, a, "login", reject)
	}
	if a.TOTP {
		if q.Code == "" {
			return nil, fault{401, "Masukkan kode 2FA"}
		}
		valid, err := consume(tx, a, strings.TrimSpace(q.Code), now)
		if err != nil {
			return nil, err
		}
		if !valid {
			return nil, t.fail(tx, a, "login", reject)
		}
	}
	if err = t.clear(tx); err != nil {
		return nil, err
	}
	var minutes int
	if err = tx.QueryRow("SELECT minutes FROM settings WHERE id=1").Scan(&minutes); err != nil {
		return nil, err
	}
	sid := token(32)
	agent := r.UserAgent()
	if len(agent) > 300 {
		agent = agent[:300]
	}
	if old, err := r.Cookie("sid"); err == nil {
		if _, err = tx.Exec("DELETE FROM sessions WHERE sid_hash=?", digest(old.Value)); err != nil {
			return nil, err
		}
	}
	_, err = tx.Exec("INSERT INTO sessions(id,sid_hash,user_id,csrf,ip,agent,created,expires) VALUES(?,?,?,?,?,?,?,?)", token(16), digest(sid), a.ID, token(32), ip, agent, now.UnixMilli(), now.Add(time.Duration(minutes)*time.Minute).UnixMilli())
	if err != nil {
		return nil, err
	}
	if err = a.audit(tx, "login", ""); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	s.cookie(w, sid, minutes*60)
	return object{}, nil
}
