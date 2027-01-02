package firewall

import (
	"bufio"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"strconv"
	"testing"
)

func TestModemLab(t *testing.T) {
	if os.Getenv("FIREWALL404_MODEM_LAB") != "yes" {
		t.Skip("isolated serial lab only")
	}
	runPPPLab(t, "", "modem")
}

// Emulate a serial data port. After CONNECT a real second pppd terminates
// the PPP link in the provider network namespace.
func modemLab(t *testing.T, cmd *exec.Cmd, locked bool) func() {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "master")
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil || unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0) != nil {
		t.Fatal("pty")
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmd.ExtraFiles = []*os.File{slave}
	done := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(master)
		for _, s := range []string{"ATE0", "AT+CPIN?", "AT+CPIN=613829", "check-ready", "AT+CGDCONT=1,\"IP\",\"isp.lab\"", "ATD*99***1#"} {
			if !locked && (s == "AT+CPIN=613829" || s == "check-ready") {
				continue
			}
			if s == "check-ready" {
				locked = false
				s = "AT+CPIN?"
			}
			got, err := reader.ReadString('\r')
			if err != nil || got != s+"\r" {
				done <- unix.EPROTO
				return
			}
			resp := "OK"
			if s == "AT+CPIN?" {
				resp = "+CPIN: READY\r\nOK"
				if locked {
					resp = "+CPIN: SIM PIN\r\nOK"
				}
			}
			if s == "ATD*99***1#" {
				resp = "CONNECT 115200"
			}
			if _, err := master.WriteString("\r\n" + resp + "\r\n"); err != nil {
				done <- err
				return
			}
		}
		peer := exec.Command("ip", "netns", "exec", "provider", "/usr/sbin/pppd", "notty", "nodetach", "noauth", "noipv6", "nodefaultroute", "ms-dns", "192.0.2.53", "192.0.2.1:192.0.2.10")
		peer.Stdin = master
		peer.Stdout = master
		peer.Stderr = os.Stderr
		if err := peer.Start(); err != nil {
			done <- err
			return
		}
		done <- nil
		_ = peer.Wait()
	}()
	return func() {
		slave.Close()
		master.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}
