package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/identity"
	"firewall404/internal/storage"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const pass = "example-ADMIN-74"

type fake struct{ st firewall.Reply }

func (f *fake) Call(q firewall.Request) (firewall.Reply, error) {
	switch q.Op {
	case "preview":
		f.st.Preview = "preview"
	case "apply":
		if q.Action != nil {
			f.st.Pending = q.Next
		} else {
			f.st.Pending = q.Config.Revision
		}
		f.st.Deadline = f.st.Now + 120000
	case "confirm":
		f.st.Revision = f.st.Pending
		fallthrough
	case "cancel":
		f.st.Pending = ""
		f.st.Deadline = 0
	case "live":
		return firewall.Reply{Chains: []firewall.LiveChain{{Backend: "nft", Family: "ip", Table: "filter", Name: "INPUT", Rules: []firewall.LiveRule{
			{Number: 1, Handle: 7, Comment: "read only", Expr: []map[string]json.RawMessage{{"accept": json.RawMessage("null")}}},
			{Number: 2, Handle: 8, Edit: &firewall.Edit{Key: strings.Repeat("a", 64), Port: 14444, Action: "drop"}, Expr: []map[string]json.RawMessage{{"drop": json.RawMessage("null")}}},
		}}}}, nil
	case "access", "status", "counters", "dashboard":
	default:
		return f.st, errors.New("operation")
	}
	return f.st, nil
}

type browser struct {
	*testing.T
	s      *Server
	cookie *http.Cookie
	csrf   string
}

func fixture(t *testing.T) *browser {
	t.Helper()
	db, e := storage.Open(filepath.Join(t.TempDir(), "web.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	if e = Initialize(db); e != nil {
		t.Fatal(e)
	}
	hash, e := hashPassword(pass, bcrypt.MinCost)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("INSERT INTO users(username,pass_hash) VALUES('admin',?)", hash); e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1800000000, 0)
	s, e := New(db, &fake{firewall.Reply{Allow: "0.0.0.0/0,::/0", Revision: strings.Repeat("0", 32), Now: now.UnixMilli(), Backend: "auto"}}, Options{Secure: true})
	if e != nil {
		t.Fatal(e)
	}
	s.now = func() time.Time { return now }
	s.cost = bcrypt.MinCost
	return &browser{T: t, s: s}
}

func (b *browser) call(path string, p object, status int) object {
	b.Helper()
	method := "GET"
	if p != nil {
		method = "POST"
	}
	raw, _ := json.Marshal(p)
	r := httptest.NewRequest(method, "https://localhost/api/"+path, strings.NewReader(string(raw)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", b.csrf)
	if b.cookie != nil {
		r.AddCookie(b.cookie)
	}
	rr := httptest.NewRecorder()
	b.s.ServeHTTP(rr, r)
	if rr.Code != status {
		b.Fatalf("%s got %d want %d %s", path, rr.Code, status, rr.Body.String())
	}
	if cookies := rr.Result().Cookies(); len(cookies) > 0 {
		b.cookie = cookies[0]
		if !b.cookie.Secure || !b.cookie.HttpOnly || b.cookie.SameSite != http.SameSiteStrictMode {
			b.Fatal("insecure cookie")
		}
	}
	var result object
	if err := json.Unmarshal(rr.Body.Bytes(), &result); err != nil {
		b.Fatal(err)
	}
	return result
}

func (b *browser) login(name, code string, status int) {
	b.Helper()
	b.call("login", object{"username": name, "password": pass, "code": code}, status)
	if status == 200 {
		me := b.call("me", nil, 200)
		if me["appVersion"] != identity.Version() || me["appVersion"] == "" {
			b.Fatal("unexpected application version")
		}
		b.csrf = me["csrf"].(string)
	}
}

func TestSecurity(t *testing.T) {
	b := fixture(t)
	b.call("me", nil, 401)
	b.login("admin", "", 200)
	var stored string
	if e := b.s.db.QueryRow("SELECT sid_hash FROM sessions").Scan(&stored); e != nil || stored != digest(b.cookie.Value) {
		t.Fatal(e)
	}
	good := b.csrf
	b.csrf = "bad"
	b.call("logout", object{}, 403)
	b.csrf = good
	b.call("users/create", object{"username": "viewer", "role": "viewer", "newPassword": pass}, 403)
	b.call("users/create", object{"username": "viewer", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	v := browser{T: t, s: b.s}
	v.login("viewer", "", 200)
	v.call("backup", nil, 403)
	v.call("uplinks", nil, 403)
	v.call("ipstatus", nil, 403)
	v.call("preview", object{}, 403)
	v.call("policy", object{"password": pass}, 403)
	vs := v.call("settings", nil, 200)
	if vs["users"] != nil || len(vs["sessions"].([]any)) != 1 {
		t.Fatal(vs)
	}
	id := vs["sessions"].([]any)[0].(object)["id"]
	b.call("sessions/revoke", object{"id": id, "password": pass}, 200)
	v.call("me", nil, 401)
	b.call("password", object{"password": pass, "newPassword": "new-secure-password"}, 200)
	b.call("me", nil, 401)
	b.login("admin", "", 401)
}

func TestFactorReplay(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	body := object{"password": pass}
	setup := b.call("2fa/setup", body, 200)
	if !strings.HasPrefix(setup["qr"].(string), "data:image/png;base64,") {
		t.Fatal("QR missing")
	}
	code, e := totp.GenerateCode(setup["secret"].(string), b.s.now())
	if e != nil {
		t.Fatal(e)
	}
	codes := b.call("2fa/enable", object{"password": pass, "code": code}, 200)["codes"].([]any)
	b.call("logout", object{}, 200)
	b.login("admin", code, 401)
	b.login("admin", codes[0].(string), 200)
	b.login("admin", codes[0].(string), 401)
	if b.call("settings", nil, 200)["remaining"] != float64(7) {
		t.Fatal("remaining")
	}
	now := b.s.now().Add(time.Minute)
	b.s.now = func() time.Time { return now }
	code, _ = totp.GenerateCode(setup["secret"].(string), now)
	b.login("admin", code, 200)
	b.login("admin", code, 401)
	b.call("2fa/recovery", body, 200)
	b.login("admin", codes[1].(string), 401)
}

func TestLimitsAndExpiry(t *testing.T) {
	b := fixture(t)
	for i := 0; i < 5; i++ {
		b.login("absent", "", 401)
	}
	b.login("admin", "", 429)
	now := b.s.now().Add(16 * time.Minute)
	b.s.now = func() time.Time { return now }
	b.login("admin", "", 200)
	now = now.Add(9 * time.Hour)
	b.call("me", nil, 401)
	if e := b.s.Maintain(); e != nil {
		t.Fatal(e)
	}
}

func TestOrigins(t *testing.T) {
	b := fixture(t)
	r := httptest.NewRequest("POST", "https://localhost/api/login", strings.NewReader("{}"))
	r.Header.Set("Origin", "https://other.test")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-For", "192.0.2.5, 192.0.2.6")
	r.RemoteAddr = "127.0.0.1:1010"
	if b.s.ip(r) != "127.0.0.1" {
		t.Fatal("proxy spoof")
	}
	b.s.opts.Proxy = netip.MustParseAddr("127.0.0.1")
	if b.s.ip(r) != "192.0.2.6" {
		t.Fatal("bad proxy")
	}
	rr := httptest.NewRecorder()
	b.s.ServeHTTP(rr, r)
	if rr.Code != 403 {
		t.Fatal(rr.Code)
	}
}

func TestPanelExposure(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	f := b.s.fw.(*fake)
	f.st.Public = true
	f.st.Allow = "192.0.2.1"
	request := func(allow string) object {
		return object{"revision": f.st.Revision, "network": object{"allow": allow}}
	}
	if AdminFactorsReady(b.s.db) {
		t.Fatal("new administrator has no second factor")
	}
	for _, raw := range []string{"0.0.0.0/0", "192.0.2.1,::/0", "0.0.0.0/1,128.0.0.0/1", "192.0.2.0/24"} {
		q := request(raw)
		b.call("network/preview", q, 400)
		q["password"] = pass
		b.call("network/apply", q, 400)
		if f.st.Pending != "" || f.st.Preview != "" {
			t.Fatal("broad change reached the daemon")
		}
	}
	b.call("network/preview", request("192.0.2.1,10.0.0.0/8,fd00::/8"), 200)
	f.st.Allow = "0.0.0.0/0,::/0"
	b.call("network/preview", request("192.0.2.0/24"), 200)
	f.st.Allow = "192.0.2.1"
	if _, err := b.s.db.Exec("UPDATE users SET totp_enabled=1,totp_secret='test' WHERE role='admin'"); err != nil {
		t.Fatal(err)
	}
	b.call("network/preview", request("0.0.0.0/0"), 200)
	if _, err := b.s.db.Exec("INSERT INTO users(username,pass_hash,role) VALUES('other','test','admin')"); err != nil {
		t.Fatal(err)
	}
	b.call("network/preview", request("0.0.0.0/0"), 400)
	if _, err := b.s.db.Exec("UPDATE users SET role='viewer' WHERE username='other'"); err != nil {
		t.Fatal(err)
	}
	b.call("network/preview", request("0.0.0.0/0"), 200)
}

func TestTransaction(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	other := browser{T: t, s: b.s}
	other.login("admin", "", 200)
	base := b.call("state", nil, 200)["revision"]
	q := object{"revision": base, "name": "test", "type": "dnat", "family": "ipv6", "proto": "tcp", "dport": "10443", "dest_ip6": "[2001:db8::1]:443", "enabled": true}
	q["previewRevision"] = b.call("preview", q, 200)["revision"]
	q["password"] = pass
	next := b.call("rules", q, 200)["revision"]
	st := b.call("state", nil, 200)
	if !st["canConfirm"].(bool) || st["revision"] != next || len(st["rules"].([]any)) != 1 {
		t.Fatal(st)
	}
	count := func(expected int) {
		t.Helper()
		var n int
		if e := b.s.db.QueryRow("SELECT count(*) FROM rules").Scan(&n); e != nil || n != expected {
			t.Fatal(n, e)
		}
	}
	count(0)
	settle := object{"password": pass, "revision": next}
	other.call("confirm", settle, 403)
	b.call("confirm", settle, 200)
	count(1)
	b.call("rules", q, 409)
	backup := b.call("backup", nil, 200)
	if backup["version"] != float64(4) || backup["network"].(object)["allow"] == nil {
		t.Fatal("network missing from backup")
	}
	undo := b.call("rollback", settle, 200)
	settle["revision"] = undo["revision"]
	b.call("confirm", settle, 200)
	count(0)
	backup["revision"] = settle["revision"]
	backup["password"] = pass
	b.call("restore/preview", backup, 200)
	settle["revision"] = b.call("restore", backup, 200)["revision"]
	b.call("cancel", settle, 200)
	count(0)
}

func TestMigratedAuth(t *testing.T) {
	b := fixture(t)
	// Fixed lab vectors made with bcryptjs 2.4.3 and otpauth 9.3.6.
	const hash = "$2a$04$DLrIIqXMyea4ZOy.XU9GW.U5raS70MS1WKp7hfj4w3COWOjTCVezW"
	_, err := b.s.db.Exec("UPDATE users SET pass_hash=?,totp_secret='JBSWY3DPEHPK3PXP',totp_enabled=1 WHERE username='admin'", hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.s.db.Exec("INSERT INTO login_limits VALUES('login-user:admin',5,?)", b.s.now().UnixMilli()+120000); err != nil {
		t.Fatal(err)
	}
	b.login("admin", "309848", 429)
	if _, err = b.s.db.Exec("DELETE FROM login_limits"); err != nil {
		t.Fatal(err)
	}
	b.login("admin", "309848", 200)
	b.login("admin", "309848", 401)
}

func TestPolicy(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	b.call("policy", object{"password": pass, "attempts": 2, "minutes": 5}, 400)
	b.call("policy", object{"password": pass, "attempts": 3, "minutes": 5, "retention": 1}, 200)
	if b.call("me", nil, 200)["remainingMs"] != float64(300000) {
		t.Fatal("session not shortened")
	}
	for i := 0; i < 3; i++ {
		b.call("users/create", object{"password": "wrong"}, 403)
	}
	b.call("users/create", object{"password": pass}, 429)
}

func TestRefuseOldSchema(t *testing.T) {
	db, e := storage.Open(filepath.Join(t.TempDir(), "old.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if _, e = db.Exec("CREATE TABLE users(id INTEGER)"); e != nil {
		t.Fatal(e)
	}
	if Initialize(db) == nil {
		t.Fatal("unversioned schema accepted")
	}
	var version int
	if e = db.QueryRow("PRAGMA user_version").Scan(&version); e != nil || version != 0 {
		t.Fatal(version, e)
	}
}

func TestDiscardAfterTimeout(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	rev := b.call("state", nil, 200)["revision"]
	b.call("restore", object{"version": 3, "revision": rev, "password": pass, "rules": []object{{"type": "masquerade", "id": 1, "proto": "all", "family": "ipv4", "out_if": "eth0"}}, "aliases": []object{}}, 400)
	result := b.call("aliases", object{"revision": rev, "name": "dns", "ports": "53", "operation": "create", "password": pass}, 200)
	b.s.fw.(*fake).st.Pending = ""
	if err := b.s.Maintain(); err != nil {
		t.Fatal(err)
	}
	var n int
	if e := b.s.db.QueryRow("SELECT count(*) FROM audit_logs WHERE action='firewall.discard' AND detail=?", result["revision"]).Scan(&n); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	if len(b.call("backup", nil, 200)["aliases"].([]any)) != 0 {
		t.Fatal("unconfirmed alias persisted")
	}
}
