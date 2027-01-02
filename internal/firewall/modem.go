package firewall

import (
	"os"
	"regexp"
)

var validPIN = regexp.MustCompile("^[0-9]{4,8}$")

func modemAvailable() bool {
	_, err := os.Stat("/usr/lib/systemd/system/firewall404-modem@.service")
	return err == nil && installed("/usr/sbin/pppd")
}
