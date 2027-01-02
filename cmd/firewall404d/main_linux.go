//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"firewall404/internal/control"
	"firewall404/internal/firewall"
	"firewall404/internal/identity"
	"firewall404/internal/packetlog"
	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

func directory(path string, gid int, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("direktori tidak aman %s", path)
	}
	if err = os.Chown(path, 0, gid); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func run() error {
	importKeys := flag.Bool("import-wg-keys", false, "merge decrypted WireGuard keys from stdin while stopped")
	stage := flag.Bool("prepare-access", false, "stage reviewed access for the activation helper")
	setup := flag.Bool("configure", false, "configure panel access")
	initState := flag.Bool("init", false, "inisialisasi jurnal kosong untuk instalasi baru dan keluar")
	cutover := flag.Bool("cutover", false, "peralihan satu kali dengan konfirmasi console")
	flag.Parse()
	if flag.NArg() != 0 || (*initState && *cutover) {
		return errors.New("argumen tidak valid")
	}
	if os.Geteuid() != 0 {
		return errors.New("daemon perlu UID 0")
	}
	syscall.Umask(0077)
	if *setup || *stage {
		if flag.NFlag() != 1 {
			return errors.New("use -configure alone")
		}
		return configure(os.Getenv("FIREWALL404_SETUP_SSH"), *stage)
	}
	dir := filepath.Dir(identity.State)
	if err := directory(dir, 0, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("daemon lain aktif")
	}
	if *importKeys {
		if flag.NFlag() != 1 {
			return errors.New("use -import-wg-keys alone")
		}
		return firewall.ImportWGKeys(filepath.Join(dir, "wireguard.keys"), os.Stdin)
	}
	if *initState {
		f, err := os.CreateTemp(dir, ".initial-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		err = json.NewEncoder(f).Encode(policy.Snapshot{Format: 1, Backend: "auto", Revision: strings.Repeat("0", 32), Rules: []policy.Rule{}})
		if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
			return err
		}
		return os.Link(f.Name(), identity.State)
	}
	st, err := os.Lstat(identity.State)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("jurnal wajib milik root dengan izin privat")
	}
	web, err := user.Lookup(identity.User)
	if err != nil {
		return err
	}
	uid, err := strconv.ParseUint(web.Uid, 10, 32)
	if err != nil || uid == 0 {
		return errors.New("UID web tidak valid")
	}
	gid, err := strconv.ParseUint(web.Gid, 10, 32)
	if err != nil || gid == 0 {
		return errors.New("GID web tidak valid")
	}
	if err = directory(filepath.Dir(identity.Socket), int(gid), 0750); err != nil {
		return err
	}
	ports, err := protected()
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	kernel := firewall.NewKernel(ports)
	if !*cutover {
		kernel.Packets, err = packetlog.Open(ctx)
		if err != nil {
			log.Printf("Live log unavailable (NFLOG group %d): %v", packetlog.Group, err)
		}
	}
	kernel.Panel, err = panel.Environment()
	if err != nil {
		return err
	}
	if err = kernel.RecoverHandoff(); err != nil {
		return err
	}
	if *cutover {
		return kernel.Cutover(identity.State, func(until time.Time) bool {
			fmt.Fprintln(os.Stderr, "Uji koneksi baru. Ketik KEEP dalam 120 detik untuk menyelesaikan peralihan.")
			ch := make(chan bool, 1)
			go func() {
				line, err := bufio.NewReaderSize(os.Stdin, 64).ReadSlice('\n')
				ch <- err == nil && strings.TrimSpace(string(line)) == "KEEP"
			}()
			select {
			case ok := <-ch:
				return ok
			case <-ctx.Done():
				return false
			case <-time.After(time.Until(until)):
				return false
			}
		})
	}
	srv, err := control.Listen(identity.Socket, uint32(uid), uint32(gid))
	if err != nil {
		return err
	}
	defer srv.Close()
	engine, err := firewall.New(identity.State, kernel)
	if err != nil {
		return err
	}
	log.Printf("Firewall 404 siap, port dilindungi %v", ports)
	done := make(chan error, 1)
	go engine.MonitorIP(ctx)
	go func() { done <- srv.Serve(engine) }()
	if err = notify("READY=1"); err != nil {
		srv.Close()
		return errors.Join(err, <-done, engine.Close())
	}
	lastPing := time.Now()
	timer := time.NewTicker(250 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			srv.Close()
			return errors.Join(<-done, engine.Close())
		case err := <-done:
			return errors.Join(err, engine.Close())
		case <-timer.C:
			if err := engine.Tick(); err != nil {
				log.Printf("watchdog: %v", err)
			} else if time.Since(lastPing) >= 10*time.Second {
				if err := notify("WATCHDOG=1"); err != nil {
					log.Printf("systemd: %v", err)
				}
				lastPing = time.Now()
			}
		}
	}
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--modem" {
		if os.Geteuid() != 0 {
			os.Exit(1)
		}
		os.Exit(firewall.RunModem())
	}
	if len(os.Args) == 2 && os.Args[1] == "--pptp" {
		if os.Geteuid() != 0 || firewall.RunPPTP() != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--l2tp" {
		if os.Geteuid() != 0 || firewall.RunL2TP() != nil {
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
