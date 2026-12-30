package web

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"strconv"
	"strings"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/identity"
	"github.com/pquerna/otp/totp"
)

type accountRequest struct {
	ID                                                               json.RawMessage
	Username, Role, Action, Lang, Theme, Password, NewPassword, Code string
	Minutes, Attempts, Retention                                     int
}

type outcome struct {
	data      object
	detail    string
	signedOut bool
}

func settings(tx *sql.Tx, a actor, now time.Time) (any, error) {
	sessions, err := query(tx, `SELECT s.id,u.username,s.ip,s.agent,s.created,s.expires FROM sessions s
 JOIN users u ON u.id=s.user_id WHERE s.expires>? AND (s.user_id=? OR ?) ORDER BY s.created DESC`, now.UnixMilli(), a.ID, a.admin())
	if err != nil {
		return nil, err
	}
	for _, row := range sessions {
		row["current"] = row["id"] == a.SID
	}
	var remaining int
	if err = tx.QueryRow("SELECT count(*) FROM recovery_codes WHERE user_id=?", a.ID).Scan(&remaining); err != nil {
		return nil, err
	}
	out := object{"sessions": sessions, "remaining": remaining}
	if a.admin() {
		targets, err := query(tx, "SELECT provider,status,updated FROM notification_targets ORDER BY provider")
		if err != nil {
			return nil, err
		}
		out["notifications"] = targets
		users, err := query(tx, "SELECT id,username,role,totp_enabled FROM users ORDER BY username")
		if err != nil {
			return nil, err
		}
		p, err := query(tx, "SELECT minutes,attempts,retention,backend FROM settings WHERE id=1")
		if err != nil {
			return nil, err
		}
		if len(p) != 1 {
			return nil, bad("Kebijakan tidak tersedia")
		}
		out["users"] = users
		out["policy"] = p[0]
	}
	return out, nil
}

func one(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fault{409, "Data sudah berubah atau tidak tersedia"}
	}
	return nil
}

func (s *Server) account(tx *sql.Tx, a actor, op string, q accountRequest, now time.Time) (outcome, error) {
	out := outcome{data: object{}}
	var err error
	switch op {
	case "preferences":
		if (q.Lang != "id" && q.Lang != "en") || (q.Theme != "auto" && q.Theme != "light" && q.Theme != "dark") {
			return out, bad("Tampilan tidak valid")
		}
		out.data = object{"lang": q.Lang, "theme": q.Theme}
		if q.Theme == "auto" {
			err = one(tx.Exec("UPDATE users SET lang=?,theme_auto=1 WHERE id=?", q.Lang, a.ID))
		} else {
			err = one(tx.Exec("UPDATE users SET lang=?,theme=?,theme_auto=0 WHERE id=?", q.Lang, q.Theme, a.ID))
		}
	case "logout", "sessions/revoke":
		sid := a.SID
		if op != "logout" && (json.Unmarshal(q.ID, &sid) != nil || len(sid) != 32) {
			return out, bad("ID sesi tidak valid")
		}
		err = one(tx.Exec("DELETE FROM sessions WHERE id=? AND (user_id=? OR ?)", sid, a.ID, a.admin()))
		out.signedOut = sid == a.SID
	case "policy":
		st, e := s.fw.Call(firewall.Request{Op: "status"})
		if e != nil {
			return out, unavailable(e)
		}
		var rev string
		if err = tx.QueryRow("SELECT value FROM meta WHERE key='fw_revision'").Scan(&rev); err != nil {
			return out, err
		}
		if st.Pending != "" || st.Revision != rev {
			return out, fault{409, "Selesaikan perubahan terlebih dahulu"}
		}
		if err = baseline(tx, st); err != nil {
			return out, err
		}
		err = (accessPolicy{q.Minutes, q.Attempts, q.Retention}).save(tx)
		if err == nil {
			err = snapshot(tx, st, a.Name, op)
		}
		if err == nil {
			var expires int64
			err = tx.QueryRow("SELECT expires FROM sessions WHERE id=?", a.SID).Scan(&expires)
			out.signedOut = expires <= now.UnixMilli()
		}
		out.detail = "minutes=" + strconv.Itoa(q.Minutes) + " attempts=" + strconv.Itoa(q.Attempts) + " retention=" + strconv.Itoa(q.Retention)
	case "users/create":
		if !username.MatchString(q.Username) || !role(q.Role) {
			return out, bad("Akun tidak valid")
		}
		hash, e := hashPassword(q.NewPassword, s.cost)
		if e != nil {
			return out, e
		}
		err = one(tx.Exec("INSERT INTO users(username,pass_hash,role,lang,theme_auto) VALUES(?,?,?,'en',1) ON CONFLICT(username) DO NOTHING", q.Username, hash, q.Role))
		out.detail = q.Username + " " + q.Role
	case "password", "users/update":
		id, action := a.ID, "reset"
		if op == "users/update" {
			if json.Unmarshal(q.ID, &id) != nil || id <= 0 || id == a.ID {
				return out, denied
			}
			action = q.Action
		}
		out.detail = action + " " + strconv.FormatInt(id, 10)
		switch action {
		case "role":
			if !role(q.Role) {
				return out, bad("Role tidak valid")
			}
			err = one(tx.Exec("UPDATE users SET role=? WHERE id=?", q.Role, id))
		case "delete":
			err = one(tx.Exec("DELETE FROM users WHERE id=?", id))
		case "reset":
			hash, e := hashPassword(q.NewPassword, s.cost)
			if e != nil {
				return out, e
			}
			err = one(tx.Exec("UPDATE users SET pass_hash=? WHERE id=?", hash, id))
		default:
			return out, bad("Operasi akun tidak valid")
		}
		if err == nil {
			_, err = tx.Exec("DELETE FROM sessions WHERE user_id=?", id)
		}
		out.signedOut = id == a.ID
	case "2fa/setup", "2fa/enable", "2fa/recovery", "2fa/disable":
		out.data, err = factor(tx, a, op, strings.TrimSpace(q.Code), now)
	default:
		return out, denied
	}
	return out, err
}

func role(v string) bool { return v == "admin" || v == "viewer" }

func factor(tx *sql.Tx, a actor, op, code string, now time.Time) (object, error) {
	if a.TOTP != (op == "2fa/recovery" || op == "2fa/disable") {
		return nil, bad("Status 2FA sudah berubah")
	}
	t, err := limits(tx, a, "factor", now)
	if err != nil {
		return nil, err
	}
	invalid := fault{403, "Kode 2FA tidak valid atau sudah dipakai"}
	switch op {
	case "2fa/setup":
		key, err := totp.Generate(totp.GenerateOpts{Issuer: identity.Issuer, AccountName: a.Name})
		if err != nil {
			return nil, err
		}
		image, err := key.Image(240, 240)
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		if err = png.Encode(&b, image); err != nil {
			return nil, err
		}
		err = one(tx.Exec("UPDATE sessions SET pending=?,pending_until=? WHERE id=?", key.Secret(), now.Add(10*time.Minute).UnixMilli(), a.SID))
		return object{"secret": key.Secret(), "qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes())}, err
	case "2fa/enable":
		var secret string
		err = tx.QueryRow("SELECT pending FROM sessions WHERE id=? AND pending_until>?", a.SID, now.UnixMilli()).Scan(&secret)
		if err == sql.ErrNoRows {
			return nil, bad("Buat QR baru")
		}
		if err != nil {
			return nil, err
		}
		step := stepFor(secret, code, now)
		if step == 0 {
			return nil, t.fail(tx, a, "factor", invalid)
		}
		err = one(tx.Exec("UPDATE users SET totp_enabled=1,totp_secret=?,totp_step=? WHERE id=?", secret, step, a.ID))
	case "2fa/disable":
		ok, e := consume(tx, a, code, now)
		if e != nil {
			return nil, e
		}
		if !ok {
			return nil, t.fail(tx, a, "factor", invalid)
		}
		err = one(tx.Exec("UPDATE users SET totp_enabled=0,totp_secret=NULL,totp_step=0 WHERE id=?", a.ID))
	}
	if err != nil {
		return nil, err
	}
	if err = t.clear(tx); err != nil {
		return nil, err
	}
	if _, err = tx.Exec("DELETE FROM sessions WHERE user_id=? AND id<>?", a.ID, a.SID); err != nil {
		return nil, err
	}
	if _, err = tx.Exec("UPDATE sessions SET pending=NULL,pending_until=NULL WHERE id=?", a.SID); err != nil {
		return nil, err
	}
	if _, err = tx.Exec("DELETE FROM recovery_codes WHERE user_id=?", a.ID); err != nil {
		return nil, err
	}
	if op == "2fa/disable" {
		return object{}, nil
	}
	codes := make([]string, 8)
	for i := range codes {
		codes[i] = token(8)
		if _, err = tx.Exec("INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)", a.ID, digest(codes[i])); err != nil {
			return nil, err
		}
	}
	return object{"codes": codes}, nil
}
