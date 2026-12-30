package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/policy"
)

type notificationMock func(*http.Request) (*http.Response, error)

func (m notificationMock) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }

const fakeBot = "123456789:abcdefghijklmnopqrstuvwxyzABCDE"
const fakeHook = "https://discord.com/api/webhooks/123456789123456789/abcdefghijklmnopqrstuvwxyzABCDEFG"

func notified(t *testing.T) *browser {
	b := fixture(t)
	b.s.opts.NotificationKey = filepath.Join(t.TempDir(), "notifications.key")
	b.login("admin", "", 200)
	b.call("notifications/save", object{"provider": "telegram", "enabled": true, "secret": fakeBot, "chat": "-123456789", "password": pass}, 200)
	return b
}
func jobs(t *testing.T, s *Server, kind string, n int) {
	t.Helper()
	var got int
	if err := s.db.QueryRow("SELECT count(*) FROM notification_jobs WHERE kind=? AND queued>0", kind).Scan(&got); err != nil || got != n {
		t.Fatal(kind, got, n, err)
	}
}
func TestNotificationPrivacy(t *testing.T) {
	b := notified(t)
	s := b.s
	b.call("users/create", object{"username": "read", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	viewer := browser{T: t, s: s}
	viewer.login("read", "", 200)
	viewer.call("notifications/save", object{}, 403)
	viewer.call("notifications/test", object{}, 403)
	if _, found := viewer.call("settings", nil, 200)["notifications"]; found {
		t.Fatal("viewer sees targets")
	}
	if err := Initialize(s.db); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"settings", "backup"} {
		raw, _ := json.Marshal(b.call(endpoint, nil, 200))
		if strings.Contains(string(raw), fakeBot) || strings.Contains(string(raw), "-123456789") {
			t.Fatal("exposed destination")
		}
	}
	var secret string
	if err := s.db.QueryRow("SELECT secret FROM notification_targets").Scan(&secret); err != nil || strings.Contains(secret, fakeBot) {
		t.Fatal("unencrypted", err)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM audit_logs WHERE detail LIKE ?", "%"+fakeBot+"%").Scan(&count); err != nil || count != 0 {
		t.Fatal("audit", err)
	}
	for _, hook := range []string{"http://localhost/", fakeHook + "?x=1", strings.Replace(fakeHook, "discord.com", "discord.com.attacker.invalid", 1)} {
		b.call("notifications/save", object{"provider": "discord", "enabled": true, "secret": hook, "password": pass}, 400)
	}
	test := object{"provider": "telegram", "password": pass}
	b.call("notifications/test", test, 200)
	b.call("notifications/test", test, 409)
	calls := 0
	s.notificationTransport = notificationMock(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "api.telegram.org" || r.URL.Path != "/bot"+fakeBot+"/sendMessage" || r.Method != "POST" {
			t.Fatal("unexpected request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	})
	s.sendNext(t.Context())
	jobs(t, s, "test", 0)
	b.call("notifications/test", test, 409)
	queueNotification(s.db, "wan", s.now().Unix())
	b.call("notifications/save", test, 200)
	jobs(t, s, "wan", 0)
	queueNotification(s.db, "login", s.now().Unix())
	jobs(t, s, "login", 0)
	s.sendNext(t.Context())
	if calls != 1 {
		t.Fatal(calls)
	}
}
func TestNotificationRateLimit(t *testing.T) {
	b := notified(t)
	s := b.s
	b.call("notifications/save", object{"provider": "telegram", "password": pass}, 200)
	b.call("notifications/save", object{"provider": "discord", "enabled": true, "secret": fakeHook, "password": pass}, 200)
	now := s.now()
	s.now = func() time.Time { return now }
	calls := 0
	s.notificationTransport = notificationMock(func(r *http.Request) (*http.Response, error) {
		calls++
		raw, _ := io.ReadAll(r.Body)
		if r.URL.String() != fakeHook || !strings.Contains(string(raw), `"parse":[]`) {
			t.Fatal("unsafe webhook")
		}
		if calls == 1 {
			return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"600"}}, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})
	for range 20 {
		queueNotification(s.db, "wan", now.Unix())
		s.sendNext(t.Context())
	}
	jobs(t, s, "wan", 1)
	now = now.Add(5 * time.Minute)
	s.sendNext(t.Context())
	if calls != 1 {
		t.Fatal(calls)
	}
	now = now.Add(5 * time.Minute)
	s.sendNext(t.Context())
	queueNotification(s.db, "wan", now.Unix())
	jobs(t, s, "wan", 0)
	if calls != 2 {
		t.Fatal(calls)
	}
}
func TestNotificationEvents(t *testing.T) {
	b := notified(t)
	s := b.s
	anonymous := browser{T: t, s: s}
	for i := 1; i <= 3; i++ {
		anonymous.call("login", object{"username": "admin", "password": "wrong-password"}, 401)
		jobs(t, s, "login", i/3)
	}
	c := &scheduledClient{status: firewall.Reply{Revision: "original", WAN: &firewall.WANReport{Links: []firewall.WANLink{{Device: "eth0", Family: 4}}}, Protection: &firewall.ProtectionReport{Feeds: []firewall.FeedStatus{{Source: policy.Catalog()[0]}}}}}
	s.fw = c
	prev := s.checkWAN(nil)
	jobs(t, s, "wan", 0)
	c.status.WAN.Links[0].Down = true
	prev = s.checkWAN(prev)
	jobs(t, s, "wan", 1)
	if _, err := s.db.Exec("DELETE FROM notification_jobs WHERE kind='wan'"); err != nil {
		t.Fatal(err)
	}
	s.checkWAN(prev)
	jobs(t, s, "wan", 0)
	if err := s.refreshFeeds(t.Context(), func(context.Context, policy.Source) (string, error) { return "", errors.New("offline") }); err != nil {
		t.Fatal(err)
	}
	jobs(t, s, "feed", 1)
}
func TestNotificationRollback(t *testing.T) {
	for _, rolled := range []bool{false, true} {
		b := notified(t)
		q := object{"revision": b.call("state", nil, 200)["revision"], "name": "test", "type": "dnat", "family": "ipv6", "proto": "tcp", "dport": "10443", "dest_ip6": "[2001:db8::1]:443", "enabled": true}
		q["previewRevision"] = b.call("preview", q, 200)["revision"]
		q["password"] = pass
		b.call("rules", q, 200)
		f := b.s.fw.(*fake)
		want := 0
		if rolled {
			f.st.RolledBack = f.st.Pending
			want = 1
		}
		f.st.Pending = ""
		f.st.Deadline = 0
		if err := b.s.Maintain(); err != nil {
			t.Fatal(err)
		}
		jobs(t, b.s, "rollback", want)
	}
}

func TestNotificationFailure(t *testing.T) {
	b := notified(t)
	s := b.s
	now := s.now()
	s.now = func() time.Time { return now }
	calls := 0
	s.notificationTransport = notificationMock(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "api.telegram.org" {
			t.Fatal("followed redirect")
		}
		if calls == 1 {
			return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://example.org/" + fakeBot}}, Body: http.NoBody}, nil
		}
		return nil, errors.New(fakeBot)
	})
	queueNotification(s.db, "wan", now.Unix())
	for range 4 {
		s.sendNext(t.Context())
		now = now.Add(5 * time.Minute)
	}
	if calls != 3 {
		t.Fatal(calls)
	}
	jobs(t, s, "wan", 0)
	var status string
	if err := s.db.QueryRow("SELECT status FROM notification_targets").Scan(&status); err != nil || status != "wan failed" {
		t.Fatal("unsafe error status")
	}
	s.opts.NotificationKey = filepath.Join(t.TempDir(), "missing")
	queueNotification(s.db, "feed", now.Unix())
	s.sendNext(t.Context())
	if calls != 3 {
		t.Fatal("used missing key")
	}
}
