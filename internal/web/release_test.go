package web

import (
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestAppearanceAndSessionGrant(t *testing.T) {
	b := fixture(t)
	b.login("admin", "", 200)
	if b.call("me", nil, 200)["lang"] != "en" {
		t.Fatal("default")
	}
	for _, pair := range [][2]string{{"id", "dark"}, {"en", "auto"}, {"en", "light"}, {"id", "auto"}} {
		result := b.call("preferences", object{"lang": pair[0], "theme": pair[1]}, 200)
		if result == nil || result["lang"] != pair[0] || result["theme"] != pair[1] {
			t.Fatal("invalid JSON response", result)
		}
		if b.call("me", nil, 200)["theme"] != pair[1] {
			t.Fatal("not saved")
		}
	}
	if err := Initialize(b.s.db); err != nil {
		t.Fatal(err)
	}
	b.call("preferences", object{"lang": "en", "theme": "invalid"}, 400)
	if me := b.call("me", nil, 200); me["lang"] != "id" || me["theme"] != "auto" {
		t.Fatal("saved choice lost")
	}
	b.call("2fa/setup", object{}, 403)
	b.call("2fa/setup", object{"password": pass}, 200)
	other := browser{T: t, s: b.s}
	other.login("admin", "", 200)
	other.call("2fa/setup", object{}, 403)
	now := b.s.now().Add(599 * time.Second)
	b.s.now = func() time.Time { return now }
	if b.call("users/create", object{"username": "lab", "role": "viewer", "newPassword": "12345678"}, 200) == nil {
		t.Fatal("typed nil response")
	}
	now = now.Add(time.Second)
	b.call("2fa/setup", object{}, 403)
	if b.call("me", nil, 200)["verified"] != false {
		t.Fatal("sliding grant")
	}
	b.call("logout", object{}, 200)
	var n int
	if err := b.s.db.QueryRow("SELECT count(*) FROM reauth").Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

func TestSystemThemePerAccount(t *testing.T) {
	admin := fixture(t)
	rec := httptest.NewRecorder()
	admin.s.ServeHTTP(rec, httptest.NewRequest("GET", "https://localhost/theme.js", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "prefers-color-scheme") {
		t.Fatal("theme script unavailable before login", rec.Code)
	}
	admin.login("admin", "", 200)
	admin.call("preferences", object{"lang": "en", "theme": "dark"}, 200)
	admin.call("users/create", object{"username": "observer", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	viewer := browser{T: t, s: admin.s}
	viewer.login("observer", "", 200)
	if viewer.call("me", nil, 200)["theme"] != "auto" {
		t.Fatal("new account should follow the system")
	}
	viewer.call("preferences", object{"lang": "id", "theme": "light"}, 200)
	viewer.call("logout", object{}, 200)
	viewer.login("observer", "", 200)
	if viewer.call("me", nil, 200)["theme"] != "light" || admin.call("me", nil, 200)["theme"] != "dark" {
		t.Fatal("account preferences changed after sign-in")
	}
}

func TestPasswordBytesAndCharacters(t *testing.T) {
	for _, p := range []string{"12345678", strings.Repeat("a", 72), strings.Repeat("é", 36)} {
		h, err := hashPassword(p, bcrypt.MinCost)
		if err != nil || !matches(h, p) {
			t.Fatal(len(p), err)
		}
	}
	for _, p := range []string{"1234567", strings.Repeat("é", 7), strings.Repeat("a", 73), strings.Repeat("é", 37), "abcdefg\x00"} {
		if _, err := hashPassword(p, bcrypt.MinCost); err == nil {
			t.Fatal("invalid length accepted")
		}
	}
}
func TestAccessChecks(t *testing.T) {
	b := fixture(t)

	b.s.fw.(*fake).st.Allow = "192.0.2.0/24,2001:db8::/48"
	check := func(ip, xff string, status int) {
		t.Helper()
		r := httptest.NewRequest("GET", "https://example.test/", nil)
		r.RemoteAddr = ip
		r.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		b.s.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatal(ip, xff, w.Code)
		}
	}
	check("198.51.100.1:10", "192.0.2.1", 403)
	check("[2001:db8::1]:10", "", 200)
	b.login("admin", "", 200)
	b.call("network/preview", object{"revision": strings.Repeat("0", 32), "network": object{"allow": "203.0.113.1"}}, 400)
	b.s.opts.Proxy = netip.MustParseAddr("127.0.0.1")
	check("127.0.0.1:10", "192.0.2.1, 198.51.100.4", 403)
	check("127.0.0.1:10", "198.51.100.1, 192.0.2.4", 200)
	check("127.0.0.1:10", "", 403)
	check("192.0.2.1:10", "192.0.2.2", 403)
}
func TestViewerNetwork(t *testing.T) {
	b := fixture(t)
	b.call("packets", nil, 401)
	b.call("dashboard", nil, 401)
	b.call("conntrack", nil, 401)
	b.login("admin", "", 200)
	b.call("users/create", object{"username": "viewer", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	b.login("viewer", "", 200)
	b.call("packets", nil, 403)
	b.call("conntrack", nil, 403)
	b.call("services", nil, 403)
	metrics := b.call("dashboard", nil, 200)
	if metrics["links"] == nil || metrics["time"] == nil || metrics["connections"] != nil || metrics["rows"] != nil {
		t.Fatal(metrics)
	}
	for _, op := range []string{"network/apply", "network/preview", "restore/preview", "restore", "confirm", "backend"} {
		b.call(op, object{"password": pass}, 403)
	}
}
