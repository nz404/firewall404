//go:build linux

// Command firewall404 serves the panel as the dedicated unprivileged user.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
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
	"firewall404/internal/policy"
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
	dir := filepath.Dir(identity.Database)
	for _, path := range []string{dir, identity.Database} {
		info, e := os.Lstat(path)
		if path == identity.Database && os.IsNotExist(e) && len(os.Args) == 3 && os.Args[1] == "passwd" {
			continue
		}
		if e != nil {
			return e
		}
		if (path == dir && !info.IsDir()) || (path != dir && !info.Mode().IsRegular()) || info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return fmt.Errorf("pemilik atau izin tidak aman %s", path)
		}
	}
	lock, err := os.OpenFile(filepath.Join(dir, "web.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("web sedang berjalan, hentikan sebelum pemulihan password")
	}
	db, err := storage.Open(identity.Database)
	if err != nil {
		return err
	}
	defer db.Close()
	if err = web.Initialize(db); err != nil {
		return err
	}
	if len(os.Args) == 3 && os.Args[1] == "passwd" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 75))
		if err != nil {
			return err
		}
		p := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		if strings.ContainsAny(p, "\r\n") {
			return errors.New("password harus satu baris")
		}
		return web.SetPassword(db, os.Args[2], p)
	}
	if len(os.Args) != 1 {
		return errors.New("gunakan firewall404 atau firewall404 passwd USER")
	}
	host := os.Getenv("FIREWALL404_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return errors.New("alamat bind tidak valid")
	}
	port := os.Getenv("FIREWALL404_PORT")
	if port == "" {
		port = "8080"
	}
	if !policy.Port(port) {
		return errors.New("port tidak valid")
	}
	opts := web.Options{Secure: true}
	switch os.Getenv("FIREWALL404_COOKIE_SECURE") {
	case "", "1":
	case "0":
		if !addr.IsLoopback() {
			log.Print("PERINGATAN: HTTP LAN tidak mengenkripsi password, kode 2FA atau cookie")
		}
		opts.Secure = false
	default:
		return errors.New("FIREWALL404_COOKIE_SECURE wajib 0 atau 1")
	}
	if v := os.Getenv("FIREWALL404_TRUSTED_PROXY"); v != "" {
		if opts.Proxy, err = netip.ParseAddr(v); err != nil || opts.Proxy.Zone() != "" {
			return errors.New("alamat proxy tidak valid")
		}
	}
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
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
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
