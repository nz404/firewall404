//go:build linux

// Command firewall404 serves the panel as the dedicated unprivileged user.
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"firewall404/internal/control"
	"firewall404/internal/firewall"
	"firewall404/internal/identity"
	"firewall404/internal/panel"
	"firewall404/internal/storage"
	"firewall404/internal/web"
)

func run() error {
	u, err := user.Lookup(identity.User)
	if err != nil {
		return err
	}
	if os.Geteuid() == 0 || strconv.Itoa(os.Geteuid()) != u.Uid || strconv.Itoa(os.Getegid()) != u.Gid || os.Getegid() == 0 {
		return errors.New("jalankan sebagai user sistem firewall404")
	}
	syscall.Umask(0077)
	bootstrap := len(os.Args) == 2 && os.Args[1] == "bootstrap"
	dir := filepath.Dir(identity.Database)
	for _, path := range []string{dir, identity.Database} {
		info, e := os.Lstat(path)
		if path == identity.Database && os.IsNotExist(e) && (bootstrap || len(os.Args) == 3 && os.Args[1] == "passwd") {
			continue
		}
		if e != nil {
			return e
		}
		if (path == dir && !info.IsDir()) || (path != dir && !info.Mode().IsRegular()) || info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return fmt.Errorf("pemilik atau izin tidak aman %s", path)
		}
	}
	// The activation helper runs this as the web account. Check a live
	// installation read-only without taking the exclusive recovery lock.
	if len(os.Args) == 2 && os.Args[1] == "check-admin-2fa" {
		uri, err := storage.URI(identity.Database, "ro")
		if err != nil {
			return err
		}
		db, err := sql.Open("sqlite", uri)
		if err != nil {
			return err
		}
		defer db.Close()
		if !web.AdminFactorsReady(db) {
			return errors.New("unable to confirm 2FA for all administrators")
		}
		return nil
	}
	lock, err := os.OpenFile(filepath.Join(dir, "web.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("web sedang berjalan, hentikan sebelum pemulihan password")
	}
	path := identity.Database
	if bootstrap {
		// Publish only a closed, fully initialized SQLite database. A retry
		// can never replace an existing account or a concurrent installation.
		if _, err = os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("database already exists")
		}
		tmp, e := os.MkdirTemp(dir, ".bootstrap-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(tmp)
		path = filepath.Join(tmp, "new.db")
	}
	db, err := storage.Open(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if err = web.Initialize(db); err != nil {
		return err
	}
	if len(os.Args) == 2 && (os.Args[1] == "recover-policy" || os.Args[1] == "recover-history") {
		handler, err := web.New(db, control.Client{}, web.Options{})
		if err != nil {
			return err
		}
		return handler.ConsoleRestore(os.Args[1] == "recover-history", os.Stdin, os.Stdout)
	}
	reset := len(os.Args) == 3 && os.Args[1] == "reset-existing"
	if bootstrap || reset || len(os.Args) == 3 && os.Args[1] == "passwd" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 75))
		if err != nil {
			return err
		}
		p := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		if strings.ContainsAny(p, "\r\n") {
			return errors.New("password harus satu baris")
		}
		if bootstrap {
			if err = web.SetPassword(db, "admin", p); err != nil {
				return err
			}
			if err = db.Close(); err != nil {
				return err
			}
			return os.Link(path, identity.Database)
		}
		if reset {
			return web.ResetExisting(db, os.Args[2], p)
		}
		return web.SetPassword(db, os.Args[2], p)
	}
	if len(os.Args) != 1 {
		return errors.New("gunakan firewall404 atau firewall404 passwd USER")
	}
	cfg, err := panel.Environment()
	if err != nil {
		return err
	}
	host, port := cfg.Host.String(), strconv.Itoa(cfg.Port)
	cert, key := os.Getenv("FIREWALL404_TLS_CERT"), os.Getenv("FIREWALL404_TLS_KEY")
	if (cert == "") != (key == "") || cert == "" && !cfg.Host.IsLoopback() {
		return errors.New("HTTPS required for a network bind. Run firewall404-activate --access")
	}
	opts := web.Options{NotificationKey: filepath.Join(dir, "notifications.key"), BackupDir: filepath.Join(dir, "backups"), Proxy: cfg.Proxy, Secure: cert != "" || cfg.Proxy.IsValid() || os.Getenv("FIREWALL404_COOKIE_SECURE") != "0"}
	client := control.Client{}
	st, err := client.Call(firewall.Request{Op: "status"})
	if err != nil {
		return err
	}
	n, _ := strconv.Atoi(port)
	if !slices.Contains(st.Protected, n) {
		return errors.New("port web belum dilindungi daemon")
	}
	handler, err := web.New(db, client, opts)
	if err != nil {
		return err
	}
	if err = handler.Maintain(); err != nil {
		return err
	}
	server := http.Server{Addr: net.JoinHostPort(host, port), Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 55 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go handler.RefreshFeeds(ctx)
	go handler.Notifications(ctx)
	go handler.ServeHA(ctx)
	done := make(chan error, 1)
	go func() {
		if cert != "" {
			server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			done <- server.ListenAndServeTLS(cert, key)
		} else {
			done <- server.ListenAndServe()
		}
	}()
	log.Printf("Firewall 404 web %s", server.Addr)
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			return server.Shutdown(shutdown)
		case <-ticker.C:
			if err := handler.Maintain(); err != nil {
				log.Printf("sinkronisasi: %v", err)
			}
		}
	}
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(identity.Product, identity.Version())
		return
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
