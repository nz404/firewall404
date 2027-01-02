// Command firewall404-update runs independently from the two services it replaces.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/user"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"firewall404/internal/identity"
	"firewall404/internal/update"
)

var input = bufio.NewScanner(os.Stdin)

func ask(prompt string) string {
	fmt.Print(prompt)
	if !input.Scan() {
		return ""
	}
	return strings.TrimSpace(input.Text())
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Firewall 404:", err)
		os.Exit(1)
	}
}

func run() error {
	panel := flag.Bool("panel", false, "allow one administrator version selection for five minutes")
	check := flag.Bool("check", false, "list compatible release candidates without installing")
	flag.Parse()
	if flag.NArg() != 0 || *panel && *check {
		return errors.New("use --check, --panel or no arguments")
	}
	os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	syscall.Umask(0077)
	current := identity.Version()
	fmt.Println("Firewall 404 software update · installed", current)
	list, err := update.List(context.Background(), current)
	if err != nil {
		return err
	}
	for i, v := range list {
		action := "Upgrade"
		if update.Compare(v, current) < 0 {
			action = "Downgrade"
		}
		fmt.Printf("%d) %s to %s\n", i+1, action, v)
	}
	if len(list) == 0 {
		fmt.Println("No compatible alternative release found.")
		return nil
	}
	if *check {
		return nil
	}
	if os.Geteuid() != 0 {
		return errors.New("run with sudo")
	}
	if err = installed(current); err != nil {
		return err
	}
	if err = ready(); err != nil {
		return err
	}
	var target string
	if !*panel {
		n, e := strconv.Atoi(ask("Select a version (0 cancels): "))
		if e != nil || n < 0 || n > len(list) {
			return errors.New("invalid selection")
		}
		if n == 0 {
			return nil
		}
		target = list[n-1]
	}
	fmt.Println("Keep the provider console open. Both services will stop for an encrypted backup and installation.")
	fmt.Println("Downgrading may remove security fixes and the updater itself. Keep a recoverable VPS snapshot.")
	fingerprint := strings.ToUpper(ask("Trusted release signing fingerprint (40 hex digits): "))
	if !regexp.MustCompile("^[A-F0-9]{40}$").MatchString(fingerprint) {
		return errors.New("invalid fingerprint")
	}
	recipient, err := age.ParseX25519Recipient(ask("Backup recipient (public age1 key, keep the private key offline): "))
	if err != nil {
		return errors.New("invalid public age recipient")
	}
	if *panel {
		if ask("Allow one panel administrator to install ANY listed version for 5 minutes? [y/N] ") != "y" {
			return nil
		}
		target, err = fromPanel(list)
		if err != nil {
			return err
		}
	} else if ask("Install "+target+" now? [y/N] ") != "y" {
		return nil
	}
	fmt.Println("Preparing Firewall 404", target)
	return install(current, target, fingerprint, recipient)
}

// A private, short-lived listener. The panel cannot submit paths, keys or options.
func fromPanel(list []string) (string, error) {
	u, err := user.Lookup(identity.User)
	if err != nil {
		return "", err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 {
		return "", errors.New("invalid panel account")
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: update.Socket, Net: "unix"})
	if err != nil {
		return "", err
	}
	defer l.Close()
	if err = os.Chown(update.Socket, uid, -1); err != nil {
		return "", err
	}
	if err = os.Chmod(update.Socket, 0600); err != nil {
		return "", err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); l.Close() }()
	fmt.Println("Choose System > Update in the panel. Keep this console open.")
	l.SetDeadline(time.Now().Add(5 * time.Minute))
	c, err := l.AcceptUnix()
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	raw, err := c.SyscallConn()
	if err != nil {
		return "", err
	}
	var peer *syscall.Ucred
	if err = raw.Control(func(fd uintptr) { peer, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) }); err != nil || peer == nil || int(peer.Uid) != uid {
		return "", errors.New("unexpected peer")
	}
	line, err := bufio.NewReader(io.LimitReader(c, 48)).ReadString('\n')
	target := strings.TrimSuffix(line, "\n")
	if err != nil || !slices.Contains(list, target) {
		return "", errors.New("target not listed")
	}
	if _, err = io.WriteString(c, "accepted\n"); err != nil {
		return "", err
	}
	return target, nil
}
