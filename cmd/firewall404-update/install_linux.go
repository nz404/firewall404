package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"filippo.io/age"
	"firewall404/internal/identity"
	"firewall404/internal/update"
)

func command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C", "DEBIAN_FRONTEND=noninteractive"}
	cmd.Stderr = os.Stderr
	return cmd
}
func execute(name string, args ...string) error {
	c := command(name, args...)
	c.Stdout = os.Stdout
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s failed: %w", name, err)
	}
	return nil
}
func installed(v string) error {
	c := command("rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", "firewall404")
	if update.Format() == "deb" {
		c = command("dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", "firewall404")
		v = "installed " + v
	}
	b, err := c.Output()
	if err != nil || strings.TrimSpace(string(b)) != v+"-1" {
		return errors.New("native package does not match expected version " + v)
	}
	return nil
}
func ready() error {
	b, err := command("runuser", "-u", "firewall404", "--", "/usr/bin/firewall404ctl", "status").Output()
	var st struct {
		Pending, Revision string
		Paused            bool
		Deadline          int64
	}
	if err != nil || json.Unmarshal(b, &st) != nil || st.Revision == "" || st.Paused || st.Pending != "" || st.Deadline != 0 {
		return errors.New("check daemon health, resume protection and resolve pending changes first")
	}
	return nil
}

func download(dir, target, fingerprint string) (string, error) {
	asset := update.Asset(target, update.Format())
	for _, name := range []string{"firewall404.asc", "SHA256SUMS", "SHA256SUMS.asc", asset} {
		limit := int64(1 << 20)
		if name == asset {
			limit = 128 << 20
		}
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return "", err
		}
		err = update.Fetch(context.Background(), update.Releases+target+"/"+name, f, limit)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return "", fmt.Errorf("download failed for %s: %w", name, errors.Join(err, closeErr))
		}
	}
	path := filepath.Join(dir, asset)
	err := execute("/usr/lib/firewall404/verify-release", "--fingerprint", fingerprint, "--verify", path)
	return path, err
}

func backup(current string, recipient age.Recipient) error {
	dir, err := os.MkdirTemp("/root", "firewall404-"+current+"-")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "system.tar.age")
	f, err := os.OpenFile(path+".partial", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	w, err := age.Encrypt(f, recipient)
	if err != nil {
		return err
	}
	tar := command("tar", "-C", "/", "-cf", "-", "etc/firewall404", "var/lib/firewall404", "var/lib/firewall404d")
	tar.Stdout = w
	if err = tar.Run(); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(path+".partial", path); err != nil {
		return err
	}
	fmt.Println("Encrypted backup:", path)
	return nil
}

func transaction(format, path string, down bool) []string {
	if format == "deb" {
		args := []string{"apt-get", "-y", "--no-remove", "-o", "Dpkg::Options::=--force-confold"}
		if down {
			args = append(args, "--allow-downgrades")
		}
		return append(args, "install", path)
	}
	action := "upgrade"
	if down {
		action = "downgrade"
	}
	return []string{"dnf", "-y", action, path}
}

func install(current, target, fingerprint string, recipient age.Recipient) (err error) {
	if !update.Allowed(current, target) {
		return errors.New("incompatible version")
	}
	for _, tool := range []string{"gpg", "tar", "sha256sum", "awk", "bash", "runuser", "systemctl"} {
		if _, err = exec.LookPath(tool); err != nil {
			return err
		}
	}
	dir, err := os.MkdirTemp("/var/tmp", "firewall404-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path, err := download(dir, target, fingerprint)
	if err != nil {
		return err
	}
	args := transaction(update.Format(), path, update.Compare(target, current) < 0)
	if _, err = exec.LookPath(args[0]); err != nil {
		return err
	}
	lock, err := os.Open(identity.Config)
	if err != nil {
		return err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("activation or update in progress")
	}
	if err = installed(current); err != nil {
		return err
	}
	if err = ready(); err != nil {
		return err
	}
	if err = execute("systemctl", "is-active", "--quiet", identity.WebUnit); err != nil {
		return err
	}
	// Do not abandon the offline transaction on a terminal disconnect or Ctrl+C.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer signal.Stop(signals)
	// Avoid leaving a healthy installation stopped after a backup or package failure.
	defer func() {
		if err != nil {
			fmt.Fprintln(os.Stderr, "Update incomplete. Check the package state, service logs and console access before retrying.")
			err = errors.Join(err, execute("systemctl", "start", identity.DaemonUnit, identity.WebUnit))
		}
	}()
	if err = execute("systemctl", "stop", identity.WebUnit); err != nil {
		return err
	}
	if err = ready(); err != nil {
		return err
	}
	if err = execute("systemctl", "stop", identity.DaemonUnit); err != nil {
		return err
	}
	b, err := os.ReadFile(identity.State)
	var st struct {
		Pending, Trial *json.RawMessage
		Deadline       int64
		Revision       string
	}
	if err != nil || json.Unmarshal(b, &st) != nil || st.Revision == "" || st.Pending != nil || st.Trial != nil || st.Deadline != 0 {
		return errors.New("unstable firewall journal")
	}
	if err = backup(current, recipient); err != nil {
		return err
	}
	if err = execute(args[0], args[1:]...); err != nil {
		return err
	}
	if err = installed(target); err != nil {
		return err
	}
	lock.Close()
	if err = execute("/usr/sbin/firewall404-activate", "--resume"); err != nil {
		return err
	}
	if err = ready(); err != nil {
		return err
	}
	fmt.Println("Firewall 404", target, "is active. Verify a new SSH session and dashboard login.")
	return nil
}
