// Package web serves the embedded UI and owns the unprivileged SQLite connection.
package web

import (
	"bytes"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"firewall404/internal/dashboard"
	"firewall404/internal/diagnostic"
	"firewall404/internal/firewall"
	"firewall404/internal/identity"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
	"firewall404/internal/transition"
	"firewall404/internal/webui"
)

type object = map[string]any
type fault struct {
	status  int
	message string
}

func (f fault) Error() string { return f.message }
func bad(msg string) error    { return fault{400, msg} }

var denied = fault{403, "Akses ditolak"}
var unauth = fault{401, "Sesi tidak valid atau kedaluwarsa"}

type Options struct {
	NotificationKey string
	BackupDir       string
	Secure          bool
	Proxy           netip.Addr
}

type Server struct {
	lastListFailure          int64
	notificationTransport    http.RoundTripper
	haDraft                  haReview
	pullHA                   func(*policy.HA) (sharedPolicy, error)
	geo                      geoCache
	updateCheck              time.Time
	diagnostics              diagnostic.Gate
	review                   string
	reviewUntil, retryBackup time.Time
	backupFailed             bool
	monitor                  dashboard.Monitor
	zoneSID, zoneProof       string
	db                       *sql.DB
	fw                       transition.Client
	coord                    *transition.Coordinator
	opts                     Options
	// Serialize session revocation, reauthentication and mutation in one process.
	mu     sync.Mutex
	slots  chan struct{}
	origin *http.CrossOriginProtection
	files  fs.FS
	now    func() time.Time
	cost   int
	dummy  []byte
}

func New(db *sql.DB, fw transition.Client, o Options) (*Server, error) {
	dummy, err := hashPassword(token(16), passwordCost)
	if err != nil {
		return nil, err
	}
	coord := transition.New(db, fw, persist)
	coord.OnCommit(confirmedHistory)
	coord.OnDiscard(func(tx *sql.Tx, d transition.Draft, st firewall.Reply) error {
		if st.RolledBack == d.Config.Revision {
			queueNotification(tx, "rollback", st.Now/1000)
		}
		return (actor{Name: "system", IP: "local"}).audit(tx, "firewall.discard", d.Config.Revision)
	})
	return &Server{pullHA: fetchShared,
		db: db, fw: fw, coord: coord, opts: o, slots: make(chan struct{}, 12),
		origin: http.NewCrossOriginProtection(), files: webui.Assets(),
		now: time.Now, cost: passwordCost, dummy: []byte(dummy),
	}, nil
}

const pruneAudit = "DELETE FROM audit_logs WHERE at < (SELECT datetime('now', '-' || retention || ' days') FROM settings WHERE id=1 AND retention>0)"

func (s *Server) Maintain() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UnixMilli()
	for _, q := range []string{
		"DELETE FROM sessions WHERE expires<=?",
		"UPDATE sessions SET pending=NULL,pending_until=NULL WHERE pending_until<=?",
		"DELETE FROM login_limits WHERE expires<=?",
	} {
		if _, err := s.db.Exec(q, now); err != nil {
			return err
		}
	}
	if _, err := s.db.Exec(pruneAudit); err != nil {
		return err
	}
	st, err := s.coord.Sync()
	if err == nil && st.ListFailure > s.lastListFailure {
		s.lastListFailure = st.ListFailure
		queueNotification(s.db, "feed", now/1000)
	}
	if err == nil && st.Pending == "" {
		s.scheduled(st)
	}
	return err
}

func (s *Server) ip(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	if s.opts.Proxy.IsValid() {
		if a.Unmap() != s.opts.Proxy.Unmap() {
			return "unknown"
		}
		chain := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
		if peer, e := netip.ParseAddr(strings.TrimSpace(chain[strings.LastIndex(chain, ",")+1:])); e == nil && peer.Zone() == "" {
			a = peer
		} else {
			return "unknown"
		}
	}
	return a.Unmap().String()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	// Check every request, including existing keep-alive connections and assets.
	{
		st, err := s.fw.Call(firewall.Request{Op: "access"})
		if err != nil || !panel.Allows(st.Allow, s.ip(r)) {
			h.Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(object{"error": "Access denied"})
			return
		}
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" {
			name = "index.html"
		}
		switch name {
		case "index.html", "theme.js", "app.js", "diagnostic.js", "language.js", "linux.js", "network.js", "zones.js", "packets.js", "dashboard.js", "services.js", "history.js", "protection.js", "wireguard.js", "geo.js", "multiwan.js", "ha.js", "routing.js", "inspection.js", "shaping.js", "app.css":
			if r.Method != "GET" && r.Method != "HEAD" {
				http.Error(w, "Method", 405)
				return
			}
			data, err := fs.ReadFile(s.files, name)
			if err == nil {
				h.Set("Content-Type", map[string]string{"html": "text/html; charset=utf-8", "js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8"}[name[strings.LastIndex(name, ".")+1:]])
				http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	h.Set("Content-Type", "application/json; charset=utf-8")
	reply, err := s.request(w, r, strings.TrimPrefix(r.URL.Path, "/api/"))
	if err != nil {
		var f fault
		if !errors.As(err, &f) {
			log.Printf("web: %v", err)
			f = fault{500, "Operasi gagal. Periksa log layanan."}
		}
		w.WriteHeader(f.status)
		reply = object{"error": f.message}
	}
	if reply == nil {
		reply = object{}
	}
	json.NewEncoder(w).Encode(reply)
}

func decode(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) == 0 || raw[0] != '{' || d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return bad("JSON tidak valid")
	}
	return nil
}

func (s *Server) request(w http.ResponseWriter, r *http.Request, op string) (any, error) {
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return nil, fault{503, "Server sibuk"}
	}
	var raw []byte
	switch r.Method {
	case "GET":
		switch op {
		case "me", "state", "settings", "audit", "history", "backup", "live", "uplinks", "ipstatus", "inventory", "packets", "dashboard", "conntrack", "protection", "services", "multiwan", "ha", "routing", "inspection", "shaping":
		default:
			return nil, fault{404, "Tidak ditemukan"}
		}
	case "POST":
		if s.origin.Check(r) != nil {
			return nil, denied
		}
		typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || typ != "application/json" {
			return nil, fault{415, "Gunakan JSON"}
		}
		limit := int64(16384)
		if op == "restore" || op == "restore/preview" {
			limit = 8 << 20
		}
		if op == "zones/preview" || op == "zones/apply" {
			limit = 512 << 10
		}
		raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			return nil, fault{413, "Payload terlalu besar"}
		}
		raw = bytes.TrimSpace(raw)
	default:
		return nil, fault{405, "Metode tidak diizinkan"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	ip := s.ip(r)
	now := s.now()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if op == "login" {
		return s.login(tx, w, r, raw, ip, now)
	}
	a, err := session(tx, r, ip, now)
	if err != nil {
		return nil, err
	}
	if r.Method == "GET" {
		switch op {
		case "uplinks", "ipstatus":
			if !a.admin() {
				return nil, denied
			}
			if err = tx.Commit(); err != nil {
				return nil, err
			}
			reply, e := s.fw.Call(firewall.Request{Op: op})
			if e != nil || reply.Uplinks == nil {
				return nil, unavailable(e)
			}
			return reply.Uplinks, nil
		case "inventory":
			if err = tx.Commit(); err != nil {
				return nil, err
			}
			reply, e := s.fw.Call(firewall.Request{Op: "inventory"})
			if e != nil || reply.View == nil {
				return nil, unavailable(e)
			}
			return reply.View, nil
		case "me":
			until, e := validUntil(tx, a)
			if e != nil {
				return nil, e
			}
			return object{"verified": until > now.UnixMilli(), "appVersion": identity.Version(), "user": a.Name, "role": a.Role, "lang": a.Lang, "theme": a.Theme, "csrf": a.CSRF, "totp": a.TOTP, "expires": a.Expires, "remainingMs": a.Expires - now.UnixMilli()}, nil
		case "settings":
			return settings(tx, a, now)
		case "audit":
			if !a.admin() {
				return nil, denied
			}
			return query(tx, "SELECT at,username,ip,action,detail FROM audit_logs ORDER BY id DESC LIMIT 300")
		case "dashboard":
			if err = tx.Commit(); err != nil {
				return nil, err
			}
			status, err := s.fw.Call(firewall.Request{Op: "dashboard"})
			if err != nil {
				return nil, unavailable(err)
			}
			metrics := s.monitor.Read(now)
			metrics.LiveLog = status.LiveLog
			return struct {
				dashboard.Metrics
				IP *firewall.IPSample `json:"ip"`
			}{metrics, status.IP}, nil
		case "live", "packets", "conntrack", "protection", "services", "multiwan", "ha", "routing", "inspection", "shaping":
			if !a.admin() {
				return nil, denied
			}
			if err = tx.Commit(); err != nil {
				return nil, err
			}
			res, err := s.fw.Call(firewall.Request{Op: op})
			if err != nil {
				return nil, unavailable(err)
			}
			if op == "ha" {
				return res.HA, nil
			}
			if op == "routing" {
				return res.Routing, nil
			}
			if op == "inspection" {
				return res.Inspection, nil
			}
			if op == "shaping" {
				return res.Shaping, nil
			}
			if op == "multiwan" {
				return res.WAN, nil
			}
			if op == "protection" {
				return res.Protection, nil
			}
			if op == "services" {
				if res.Services == nil {
					return nil, unavailable(errors.New("missing service report"))
				}
				return res.Services, nil
			}
			if op == "conntrack" {
				if res.Connections == nil {
					return nil, unavailable(errors.New("missing conntrack report"))
				}
				return res.Connections, nil
			}
			if op == "packets" {
				if res.Packets == nil {
					return nil, unavailable(errors.New("missing packet report"))
				}
				return res.Packets, nil
			}
			if res.Chains == nil {
				res.Chains = []firewall.LiveChain{}
			}
			return object{"chains": res.Chains, "warnings": []string{}}, nil
		case "history":
			if !a.admin() {
				return nil, denied
			}
			if err = tx.Commit(); err != nil {
				return nil, err
			}
			return s.history()
		case "backup", "state":
			if op == "backup" && !a.admin() {
				return nil, denied
			}
			if err = tx.Commit(); err != nil {
				return nil, err
			}
			return s.state(a, op)
		}
	}
	if subtle.ConstantTimeCompare([]byte(a.CSRF), []byte(r.Header.Get("X-CSRF-Token"))) != 1 {
		return nil, denied
	}
	switch op {
	case "logout", "preferences", "password", "sessions/revoke", "2fa/setup", "2fa/enable", "2fa/disable", "2fa/recovery":
	case "users/create", "users/update", "policy":
		if !a.admin() {
			return nil, denied
		}
	case "diagnostic":
		if !a.admin() {
			return nil, denied
		}
		return s.diagnose(r.Context(), tx, a, raw, now)
	case "software/check", "software/install":
		if !a.admin() {
			return nil, denied
		}
		return s.software(r.Context(), tx, a, op, raw, now)
	case "notifications/save", "notifications/test":
		if !a.admin() {
			return nil, denied
		}
		var q notificationInput
		if err = decode(raw, &q); err != nil {
			return nil, err
		}
		return s.configureNotification(tx, a, op, q, now)
	case "inspection/update":
		if !a.admin() {
			return nil, denied
		}
		if err = decode(raw, &struct{}{}); err != nil {
			return nil, err
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		result, err := s.fw.Call(firewall.Request{Op: op})
		if err != nil {
			return nil, unavailable(err)
		}
		return result.Inspection, nil
	case "geo/prepare":
		if !a.admin() {
			return nil, denied
		}
		var input struct{ Countries string }
		if err = decode(raw, &input); err != nil {
			return nil, err
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		return s.prepareGeo(r.Context(), a, input.Countries, fetchGeo)
	case "wg/client", "wg/new", "wg/status":
		if !a.admin() {
			return nil, denied
		}
		var q struct{ Password, Server, Peer string }
		if err = decode(raw, &q); err != nil {
			return nil, err
		}
		if op == "wg/client" {
			addr, _ := netip.ParseAddr(ip)
			if q.Password == "" || (r.TLS == nil && !addr.IsLoopback() && !(s.opts.Proxy.IsValid() && s.opts.Secure && addr.IsValid())) {
				return nil, denied
			}
			if err = checkPassword(tx, a, q.Password, now); err != nil {
				return nil, err
			}
		}
		if op != "wg/status" {
			if err = a.audit(tx, op, "WireGuard"); err != nil {
				return nil, err
			}
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		return s.wireGuard(op, firewall.WGRequest{Server: q.Server, Peer: q.Peer})
	case "history/read", "backups/run", "backups/schedule", "backups/download":
		if !a.admin() {
			return nil, denied
		}
		var q backupRequest
		if err = decode(raw, &q); err != nil {
			return nil, err
		}
		if op == "backups/run" || op == "backups/schedule" {
			if err = checkPassword(tx, a, q.Password, now); err != nil {
				return nil, err
			}
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		return s.backups(a, op, q)
	case "ha/sync/preview", "ha/sync", "zones/preview", "zones/apply", "rollback/preview", "network/preview", "network/apply", "restore/preview", "live", "ipforward", "rules", "preview", "aliases", "delete", "move", "confirm", "cancel", "backend", "restore", "rollback":
		if !a.admin() {
			return nil, denied
		}
		var q change
		if err = decode(raw, &q); err != nil {
			return nil, err
		}
		if op != "preview" && !strings.HasSuffix(op, "/preview") {
			if err = checkPassword(tx, a, q.Password, now); err != nil {
				return nil, err
			}
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		return s.network(a, op, q)
	default:
		return nil, fault{404, "Tidak ditemukan"}
	}
	var q accountRequest
	if err = decode(raw, &q); err != nil {
		return nil, err
	}
	if op != "logout" && op != "preferences" {
		if err = checkPassword(tx, a, q.Password, now); err != nil {
			return nil, err
		}
	}
	out, err := s.account(tx, a, op, q, now)
	if err != nil {
		return nil, err
	}
	if err = a.audit(tx, op, out.detail); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if out.signedOut {
		s.cookie(w, "", -1)
		return object{"signedOut": true}, nil
	}
	return out.data, nil
}

func query(tx *sql.Tx, q string, args ...any) ([]object, error) {
	rows, err := tx.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	result := []object{}
	for rows.Next() {
		v := make([]any, len(cols))
		dest := make([]any, len(cols))
		for i := range v {
			dest[i] = &v[i]
		}
		if err = rows.Scan(dest...); err != nil {
			return nil, err
		}
		row := object{}
		for i, k := range cols {
			row[k] = v[i]
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

func (s *Server) cookie(w http.ResponseWriter, sid string, age int) {
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true, Secure: s.opts.Secure, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

func unavailable(err error) error {
	log.Print(fmt.Errorf("daemon: %w", err))
	return fault{503, "Daemon atau revisi firewall belum siap. Periksa log dan muat ulang."}
}
