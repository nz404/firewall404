package web

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"time"

	"net"
	"runtime"

	"firewall404/internal/firewall"
)

const notificationSchema = `
CREATE TABLE IF NOT EXISTS notification_targets (
 provider TEXT PRIMARY KEY, secret BLOB NOT NULL, generation TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'ready', updated INTEGER NOT NULL DEFAULT 0,
 pause INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS notification_jobs (
 provider TEXT NOT NULL, kind TEXT NOT NULL, queued INTEGER NOT NULL,
 due INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(provider,kind));`

var messages = map[string]string{
	"test":     "Test notification.",
	"wan":      "A monitored WAN link is down. Check Multi-WAN.",
	"login":    "Three failed login attempts for an account or source within 15 minutes.",
	"feed":     "A list update failed. Check the gateway.",
	"rollback": "A firewall change was rolled back.",
}

var botPattern = regexp.MustCompile(`^[1-9][0-9]{4,19}:[A-Za-z0-9_-]{20,128}$`)
var chatPattern = regexp.MustCompile(`^-?[1-9][0-9]{0,19}$`)
var hookPattern = regexp.MustCompile(`^https://discord\.com/api/webhooks/[1-9][0-9]{14,19}/[A-Za-z0-9_-]{30,150}$`)

type destination struct{ Secret, Chat string }

func (d destination) valid(provider string) bool {
	return provider == "telegram" && botPattern.MatchString(d.Secret) && chatPattern.MatchString(d.Chat) ||
		provider == "discord" && hookPattern.MatchString(d.Secret) && d.Chat == ""
}

type notificationInput struct {
	Provider, Password string
	Enabled            bool
	destination
}

// The key is local to the web service and excluded from configuration exports.
func (s *Server) notificationCipher(create bool) (cipher.AEAD, error) {
	path := s.opts.NotificationKey
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && create {
		key := make([]byte, 32)
		rand.Read(key)
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return nil, e
		}
		_, e = f.Write(key)
		if e == nil {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e != nil || closeErr != nil {
			os.Remove(path)
			return nil, errors.New("key write failed")
		}
		info, err = os.Lstat(path)
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != 32 || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("invalid notification key")
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (s *Server) configureNotification(tx *sql.Tx, a actor, op string, q notificationInput, now time.Time) (any, error) {
	p := q.Provider
	if p != "telegram" && p != "discord" {
		return nil, bad("Invalid provider")
	}
	if err := checkPassword(tx, a, q.Password, now); err != nil {
		return nil, err
	}
	var err error
	switch {
	case op == "notifications/test":
		res, e := tx.Exec(`INSERT INTO notification_jobs(provider,kind,queued)
SELECT provider,'test',? FROM notification_targets WHERE provider=? AND pause<=?
ON CONFLICT(provider,kind) DO UPDATE SET queued=excluded.queued,attempts=0
WHERE queued=0 AND due<=?`, now.Unix(), p, now.Unix(), now.Unix())
		if e != nil {
			return nil, e
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, fault{409, "Enable the destination or wait before testing again"}
		}
		_, err = tx.Exec("UPDATE notification_targets SET status='queued',updated=? WHERE provider=?", now.Unix(), p)
	case !q.Enabled:
		_, err = tx.Exec("DELETE FROM notification_targets WHERE provider=?", p)
	default:
		if !q.valid(p) {
			return nil, bad("Invalid bot token, numeric chat ID or Discord webhook")
		}
		var n int
		if err = tx.QueryRow("SELECT count(*) FROM notification_targets").Scan(&n); err != nil {
			return nil, err
		}
		c, e := s.notificationCipher(n == 0)
		if e != nil {
			return nil, bad("Notification key unavailable")
		}
		raw, _ := json.Marshal(q.destination)
		_, err = tx.Exec(`INSERT INTO notification_targets(provider,secret,generation) VALUES(?,?,?)
ON CONFLICT(provider) DO UPDATE SET secret=excluded.secret,generation=excluded.generation,status='ready',updated=0`, p, c.Seal(nil, nil, raw, []byte(p)), token(16))
	}
	if err == nil && op == "notifications/save" {
		_, err = tx.Exec("UPDATE notification_jobs SET queued=0,attempts=0 WHERE provider=?", p)
	}
	if err == nil {
		err = a.audit(tx, op, p)
	}
	if err != nil {
		return nil, err
	}
	return object{"ok": true}, tx.Commit()
}

// Best effort only. A notification must never veto a firewall or login decision.
func queueNotification(db interface {
	Exec(string, ...any) (sql.Result, error)
}, kind string, at int64) {
	_, _ = db.Exec(`INSERT INTO notification_jobs(provider,kind,queued)
SELECT provider,?,? FROM notification_targets WHERE true
ON CONFLICT(provider,kind) DO UPDATE SET queued=excluded.queued
WHERE queued=0 AND due<=excluded.queued`, kind, at)
}

func (s *Server) deliver(ctx context.Context, p, kind string, secret []byte) (bool, int64) {
	c, err := s.notificationCipher(false)
	if err != nil {
		return false, 0
	}
	raw, err := c.Open(nil, nil, secret, []byte(p))
	var d destination
	if err != nil || json.Unmarshal(raw, &d) != nil || !d.valid(p) || messages[kind] == "" {
		return false, 0
	}
	msg := "Firewall 404: " + messages[kind]
	url := d.Secret
	payload := object{"content": msg, "allowed_mentions": object{"parse": []string{}}}
	if p == "telegram" {
		url = "https://api.telegram.org/bot" + d.Secret + "/sendMessage"
		payload = object{"chat_id": d.Chat, "text": msg}
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, 0
	}
	req.Header.Set("Content-Type", "application/json")
	transport := s.notificationTransport
	if transport == nil {
		transport = &http.Transport{DialContext: feedDial, DisableKeepAlives: true, DisableCompression: true}
	}
	client := http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Errors and response bodies may contain the full request URL.
	resp, err := client.Do(req)
	if err != nil {
		return false, 0
	}
	defer resp.Body.Close()
	var result struct {
		OK         bool
		Parameters struct {
			Retry int64 `json:"retry_after"`
		}
	}
	if resp.StatusCode == 429 {
		wait, _ := strconv.ParseInt(resp.Header.Get("Retry-After"), 10, 64)
		_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&result)
		return false, min(86400, max(60, wait, result.Parameters.Retry))
	}
	if p == "discord" {
		return resp.StatusCode == 204 || resp.StatusCode == 200, 0
	}
	return resp.StatusCode == 200 && json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&result) == nil && result.OK, 0
}

func (s *Server) sendNext(ctx context.Context) {
	now := s.now().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	var p, kind, generation string
	var encrypted []byte
	var attempts int
	err = tx.QueryRow(`SELECT provider,kind,generation,secret,attempts FROM notification_jobs JOIN notification_targets USING(provider)
WHERE queued>0 AND due<=? AND pause<=? ORDER BY kind='test' DESC,queued LIMIT 1`, now, now).Scan(&p, &kind, &generation, &encrypted, &attempts)
	if err != nil {
		return
	}
	delay := int64(300)
	if kind == "test" {
		delay = 60
	}
	if _, err = tx.Exec("UPDATE notification_jobs SET due=?,attempts=attempts+1 WHERE provider=? AND kind=?", now+delay, p, kind); err != nil || tx.Commit() != nil {
		return
	}
	ok, pause := s.deliver(ctx, p, kind, encrypted)
	status := "failed"
	if ok {
		status = "sent"
	}
	tx2, err := s.db.Begin()
	if err != nil {
		return
	}
	defer tx2.Rollback()
	res, err := tx2.Exec("UPDATE notification_targets SET status=?,updated=?,pause=? WHERE provider=? AND generation=?", kind+" "+status, now, now+pause, p, generation)
	if err != nil {
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return
	}
	if ok || kind == "test" || attempts >= 2 {
		if _, err = tx2.Exec("UPDATE notification_jobs SET queued=0,attempts=0 WHERE provider=? AND kind=?", p, kind); err != nil {
			return
		}
	}
	_ = tx2.Commit()
}

type wanKey struct {
	device string
	family int
}

func (s *Server) checkWAN(previous map[wanKey]bool) map[wanKey]bool {
	r, err := s.fw.Call(firewall.Request{Op: "multiwan"})
	if err != nil || r.WAN == nil {
		return previous
	}
	next := map[wanKey]bool{}
	down := false
	for _, l := range r.WAN.Links {
		k := wanKey{l.Device, l.Family}
		next[k] = l.Down
		if l.Down && !previous[k] {
			down = true
		}
	}
	// Interfaces without active probes can still report local link loss.
	if len(r.WANDevices) > 0 {
		if interfaces, err := net.Interfaces(); err == nil {
			running := map[string]bool{}
			for _, dev := range interfaces {
				running[dev.Name] = dev.Flags&net.FlagUp != 0 && dev.Flags&net.FlagRunning != 0
			}
			for _, dev := range r.WANDevices {
				_, v4 := next[wanKey{dev, 4}]
				_, v6 := next[wanKey{dev, 6}]
				if v4 || v6 {
					continue
				}
				k := wanKey{dev, 0}
				next[k] = !running[dev]
				if next[k] && !previous[k] {
					down = true
				}
			}
		}
	}
	if down {
		queueNotification(s.db, "wan", s.now().Unix())
	}
	return next
}

func (s *Server) Notifications(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var previous map[wanKey]bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			var enabled bool
			if s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM notification_targets)").Scan(&enabled) != nil || !enabled {
				previous = nil
				continue
			}
			previous = s.checkWAN(previous)
			s.sendNext(ctx)
		}
	}
}
