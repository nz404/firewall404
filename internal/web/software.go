package web

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"net"
	"os"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/identity"
	"firewall404/internal/update"
)

// The console must explicitly open a one-use window. No package manager,
// command line, trust anchor or download URL is exposed to the web service.
func (s *Server) software(ctx context.Context, tx *sql.Tx, a actor, op string, raw []byte, now time.Time) (any, error) {
	if op == "software/check" {
		if err := decode(raw, &struct{}{}); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		if now.Before(s.updateCheck) {
			return nil, fault{429, "Tunggu 10 detik sebelum memeriksa lagi"}
		}
		s.updateCheck = now.Add(10 * time.Second)
		// No session mutation after this point. A slow network must not block confirmation.
		s.mu.Unlock()
		defer s.mu.Lock()
		versions, err := update.List(ctx, identity.Version())
		if err != nil {
			return nil, fault{503, "Daftar rilis tidak tersedia"}
		}
		info, err := os.Lstat(update.Socket)
		return object{"versions": versions, "armed": err == nil && info.Mode()&os.ModeSocket != 0}, nil
	}
	var q struct{ Version, Password string }
	if err := decode(raw, &q); err != nil {
		return nil, err
	}
	if !update.Allowed(identity.Version(), q.Version) {
		return nil, bad("Versi tidak kompatibel")
	}
	if q.Password == "" {
		return nil, fault{403, "Password required"}
	}
	if err := checkPassword(tx, a, q.Password, now); err != nil {
		return nil, err
	}
	st, err := s.fw.Call(firewall.Request{Op: "status"})
	if err != nil || st.Pending != "" || st.Paused || st.Deadline != 0 {
		return nil, fault{409, "Selesaikan perubahan dan aktifkan firewall terlebih dahulu"}
	}
	if err = a.audit(tx, "software/request", q.Version); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("unix", update.Socket, time.Second)
	if err != nil {
		return nil, fault{409, "Buka izin pembaruan dari konsol"}
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = fmt.Fprintln(c, q.Version); err != nil {
		return nil, fault{409, "Permintaan pembaruan gagal"}
	}
	response, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || response != "accepted\n" {
		return nil, fault{409, "Permintaan pembaruan gagal"}
	}
	return object{"accepted": true}, nil
}
