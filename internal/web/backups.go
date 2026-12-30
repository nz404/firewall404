package web

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"filippo.io/age"
	"firewall404/internal/firewall"
)

type backupPlan struct {
	Enabled   bool   `json:"enabled"`
	Hour      int    `json:"hour"`
	Recipient string `json:"recipient"`
	Last      string `json:"last"`
}
type backupRequest struct {
	ID                        int64
	Password, Name, Recipient string
	Enabled                   bool
	Hour                      int
}

func (s *Server) plan() (backupPlan, error) {
	var p backupPlan
	err := s.db.QueryRow("SELECT enabled,hour,recipient,last FROM backup_plan WHERE id=1").Scan(&p.Enabled, &p.Hour, &p.Recipient, &p.Last)
	return p, err
}

func (s *Server) backups(a actor, op string, q backupRequest) (any, error) {
	switch op {
	case "history/read":
		return s.readHistory(q.ID)
	case "backups/download":
		if !backupName.MatchString(q.Name) {
			return nil, denied
		}
		root, err := os.OpenRoot(s.opts.BackupDir)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		info, err := root.Lstat(q.Name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 32<<20 {
			return nil, fault{404, "Tidak ditemukan"}
		}
		data, err := root.ReadFile(q.Name)
		if err != nil {
			return nil, err
		}
		return object{"file": data}, s.record(a, op, q.Name)
	case "backups/schedule":
		if q.Hour < 0 || q.Hour > 23 {
			return nil, bad("Jam UTC tidak valid")
		}
		if q.Recipient != "" || q.Enabled {
			if _, err := age.ParseX25519Recipient(q.Recipient); err != nil {
				return nil, bad("Kunci publik age tidak valid")
			}
		}
		tx, err := s.db.Begin()
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		if err = one(tx.Exec("UPDATE backup_plan SET enabled=?,hour=?,recipient=?,last=CASE WHEN recipient=? THEN last ELSE '' END WHERE id=1", q.Enabled, q.Hour, q.Recipient, q.Recipient)); err != nil {
			return nil, err
		}
		if err = a.audit(tx, op, q.Recipient); err != nil {
			return nil, err
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
		s.retryBackup = time.Time{}
		s.backupFailed = false
		return object{}, nil
	case "backups/run":
		st, _, err := s.current()
		if err != nil {
			return nil, err
		}
		if st.Pending != "" {
			return nil, fault{409, "Selesaikan perubahan terlebih dahulu"}
		}
		plan, err := s.plan()
		if err != nil {
			return nil, err
		}
		if plan.Recipient == "" {
			return nil, bad("Kunci publik age tidak valid")
		}
		name, err := s.writeBackup(st, plan.Recipient)
		if err != nil {
			return nil, err
		}
		return object{"name": name}, s.record(a, op, name)
	}
	return nil, denied
}

func (s *Server) scheduled(st firewall.Reply) {
	now := s.now().UTC()
	if now.Before(s.retryBackup) {
		return
	}
	plan, err := s.plan()
	if err == nil {
		today := now.Format(time.DateOnly)
		if !plan.Enabled || now.Hour() < plan.Hour || plan.Last >= today {
			return
		}
		var name string
		name, err = s.writeBackup(st, plan.Recipient)
		if err == nil {
			_, err = s.db.Exec("UPDATE backup_plan SET last=? WHERE id=1", today)
			log.Print("scheduled backup ", name)
		}
	}
	s.backupFailed = err != nil
	if err != nil {
		log.Print("scheduled backup failed: ", err)
		s.retryBackup = now.Add(5 * time.Minute)
	}
}

var backupName = regexp.MustCompile(`^fw404-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}\.json\.age$`)

func (s *Server) filesList() ([]string, error) {
	files := []string{}
	entries, err := os.ReadDir(s.opts.BackupDir)
	if errors.Is(err, os.ErrNotExist) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && backupName.MatchString(entry.Name()) {
			files = append(files, entry.Name())
		}
	}
	slices.Reverse(files)
	return files, nil
}

func (s *Server) writeBackup(st firewall.Reply, key string) (string, error) {
	recipient, err := age.ParseX25519Recipient(key)
	if err != nil {
		return "", err
	}
	a, err := s.archive(st)
	if err != nil {
		return "", err
	}
	if len(a.Zones.Tunnels()) > 0 {
		res, err := s.fw.Call(firewall.Request{Op: "wg/backup", WG: &firewall.WGRequest{Recipient: key}})
		if err != nil || len(res.WGBackup) == 0 {
			return "", errors.New("encrypted WireGuard backup failed")
		}
		a.WGKeys = res.WGBackup
	}
	dir := s.opts.BackupDir
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return "", errors.New("invalid backup directory")
	}
	// A broken rotation must not leave a new file on every retry.
	existing, err := s.filesList()
	if err != nil {
		return "", err
	}
	if len(existing) > 14 {
		return "", errors.New("backup rotation needs attention")
	}
	f, err := os.CreateTemp(dir, ".fw404-")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	err = encryptArchive(f, recipient, a)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return "", err
	}
	name := "fw404-" + s.now().UTC().Format("20060102T150405Z") + "-" + token(16) + ".json.age"
	if err = os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return "", err
	}
	files, err := s.filesList()
	if err != nil {
		return "", err
	}
	kept := 1
	for _, old := range files {
		if old == name {
			continue
		}
		if kept < 14 {
			kept++
			continue
		}
		if err = os.Remove(filepath.Join(dir, old)); err != nil {
			return "", err
		}
	}
	return name, nil
}

func encryptArchive(dst io.Writer, r age.Recipient, a archive) error {
	w, err := age.Encrypt(dst, r)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(w).Encode(a); err != nil {
		return err
	}
	return w.Close()
}
