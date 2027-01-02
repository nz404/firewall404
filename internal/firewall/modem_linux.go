package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"firewall404/internal/network"
	"golang.org/x/sys/unix"
)

// Never transmit AT commands to a console or a port held by another process.
func modemFree(path string) bool {
	consoles, err := os.ReadFile("/sys/class/tty/console/active")
	if err != nil {
		return false
	}
	for _, c := range strings.Fields(string(consoles)) {
		if path == "/dev/"+c {
			return false
		}
	}
	var dev unix.Stat_t
	if unix.Lstat(path, &dev) != nil || dev.Mode&unix.S_IFMT != unix.S_IFCHR {
		return false
	}
	major := unix.Major(dev.Rdev)
	if !(major == 188 && strings.HasPrefix(path, "/dev/ttyUSB") || major == 166 && strings.HasPrefix(path, "/dev/ttyACM") || major == 4 && unix.Minor(dev.Rdev) >= 64 && strings.HasPrefix(path, "/dev/ttyS")) {
		return false
	}
	files, err := filepath.Glob("/proc/[0-9]*/fd/*")
	if err != nil {
		return false
	}
	for _, f := range files {
		var s unix.Stat_t
		if unix.Stat(f, &s) == nil && s.Mode&unix.S_IFMT == unix.S_IFCHR && s.Rdev == dev.Rdev {
			return false
		}
	}
	return true
}

// Consume before opening the port. Automatic retries must never reuse a PIN.
func takePIN(dir string) (string, bool) {
	path := filepath.Join(dir, "sim-pin")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", true
	}
	if err != nil || os.Remove(path) != nil {
		return "", false
	}
	d, err := os.Open(dir)
	if err != nil {
		return "", false
	}
	defer d.Close()
	return string(raw), d.Sync() == nil && validPIN.Match(raw)
}

// RunModem is invoked in the unit's private /etc/ppp mount.
func RunModem() int {
	pin, ok := takePIN("/etc/ppp")
	if !ok {
		return 71
	}
	raw, err := os.ReadFile("/etc/ppp/modem")
	f := strings.Split(string(raw), " ")
	if err != nil || len(f) != 3 || !network.ValidModem(f[0], f[1], f[2]) || !modemFree(f[0]) {
		return 70
	}
	fd, err := unix.Open(f[0], unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 70
	}
	defer unix.Close(fd)
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || unix.IoctlSetInt(fd, unix.TIOCEXCL, 0) != nil {
		return 70
	}
	return startModem(fd, f[1], f[2], pin)
}

func startModem(fd int, apn, dial, pin string) int {
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return 70
	}
	t.Iflag = unix.IGNPAR
	t.Cflag = unix.B115200 | unix.CS8 | unix.CREAD | unix.CLOCAL | unix.HUPCL
	t.Lflag = 0
	t.Oflag = 0
	t.Cc[unix.VMIN] = 1
	t.Cc[unix.VTIME] = 0
	if unix.IoctlSetTermios(fd, unix.TCSETSF, t) != nil {
		return 70
	}
	if !modemAT(fd, "ATE0", 5) {
		return 70
	}
	switch modemResponse(fd, "AT+CPIN?", 5) {
	case "READY":
	case "SIM PIN":
		if !validPIN.MatchString(pin) || !modemAT(fd, "AT+CPIN="+pin, 15) {
			return 71
		}
		// Wait for the SIM to become ready without sending the PIN again.
		for attempt := 0; ; attempt++ {
			time.Sleep(time.Second)
			if modemResponse(fd, "AT+CPIN?", 3) == "READY" {
				break
			}
			if attempt >= 3 {
				return 71
			}
		}
	default:
		return 71
	}
	cid := "1"
	if strings.HasPrefix(dial, "*99***") {
		cid = strings.TrimSuffix(dial[6:], "#")
	}
	if !modemAT(fd, "AT+CGDCONT="+cid+",\"IP\",\""+apn+"\"", 10) || !modemAT(fd, "ATD"+dial, 40) {
		return 72
	}
	if unix.SetNonblock(fd, false) != nil || unix.Dup3(fd, 0, 0) != nil {
		return 70
	}
	// Inherit the already open tty as stdin, so pppd never runs a shell.
	_ = unix.Exec("/usr/sbin/pppd", []string{"pppd", "nodetach"}, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"})
	return 70
}

func modemAT(fd int, cmd string, seconds int) bool {
	return modemResponse(fd, cmd, seconds) == "OK"
}

func modemResponse(fd int, cmd string, seconds int) string {
	data := []byte(cmd + "\r")
	if n, err := unix.Write(fd, data); err != nil || n != len(data) {
		return ""
	}
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	var line strings.Builder
	state := ""
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for i := 0; i < 2048 && time.Now().Before(deadline); i++ {
		n, err := unix.Poll(poll, max(1, int(time.Until(deadline).Milliseconds())))
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return ""
		}
		var buf [1]byte
		if n, err = unix.Read(fd, buf[:]); n != 1 || err != nil {
			return ""
		}
		if buf[0] != '\r' && buf[0] != '\n' {
			line.WriteByte(buf[0])
			continue
		}
		s := strings.TrimSpace(line.String())
		line.Reset()
		if strings.HasPrefix(s, "+CPIN: ") {
			state = strings.TrimPrefix(s, "+CPIN: ")
		}
		if strings.HasPrefix(cmd, "ATD") {
			if s == "CONNECT" || strings.HasPrefix(s, "CONNECT ") {
				return "OK"
			}
		} else if s == "OK" {
			if cmd == "AT+CPIN?" {
				return state
			}
			return "OK"
		}
		if s == "ERROR" || s == "BUSY" || s == "NO CARRIER" || strings.HasPrefix(s, "+CME ERROR") {
			return ""
		}
	}
	return ""
}
