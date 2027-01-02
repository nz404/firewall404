package firewall

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var errL2 = errors.New("L2TP unavailable. Check xl2tpd, pppd, the service unit and optional strongSwan")
var errBase = errors.New("PPP tunnel requires a reachable IPv4 server on the selected WAN and an established PPP session")

func (p uplink) unitName() string {
	if p.Profile.Mode == "modem" {
		return "firewall404-modem@" + p.ID + ".service"
	}
	if p.Profile.Mode == "pptp" {
		return "firewall404-pptp@" + p.ID + ".service"
	}
	if p.Profile.Mode == "l2tp" {
		return "firewall404-l2tp@" + p.ID + ".service"
	}
	return pppUnit + p.ID + ".service"
}
func sameUnit(main, child string) bool {
	if _, err := strconv.ParseUint(child, 10, 32); err != nil {
		return false
	}
	if _, err := strconv.ParseUint(main, 10, 32); err != nil {
		return false
	}
	a, err := os.ReadFile("/proc/" + main + "/cgroup")
	b, e := os.ReadFile("/proc/" + child + "/cgroup")
	return err == nil && e == nil && bytes.Equal(a, b) && bytes.Contains(a, []byte("firewall404-l2tp@"))
}
func installed(path string) bool {
	f, e := os.Stat(path)
	return e == nil && f.Mode().IsRegular() && f.Mode().Perm()&0111 != 0
}
func l2Available() bool {
	_, err := os.Stat("/usr/lib/systemd/system/firewall404-l2tp@.service")
	return err == nil && installed("/usr/sbin/xl2tpd") && installed("/usr/sbin/pppd")
}
func ikeBinary() string {
	if installed("/usr/sbin/swanctl") {
		for _, bin := range []string{"/usr/lib/ipsec/charon", "/usr/libexec/strongswan/charon", "/usr/lib/strongswan/charon"} {
			if installed(bin) {
				return bin
			}
		}
	}
	return ""
}
func (p uplink) port() int { return 41700 + int(p.Profile.Device[len(p.Profile.Device)-1]-'0') }
func privateText(dir, name, text string) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.WriteString(text); err != nil {
		return err
	}
	return f.Sync()
}
func readPSK(root, id string) string {
	if !profileID.MatchString(id) {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(root, id, "swanctl.conf"))
	if err != nil {
		return ""
	}
	_, line, ok := strings.Cut(string(raw), "secret = 0x")
	if !ok {
		return ""
	}
	value, _, _ := strings.Cut(line, "\n")
	b, err := hex.DecodeString(value)
	if err != nil {
		return ""
	}
	return string(b)
}
func writeL2TP(dir string, p uplink, key string) error {
	u := p.Profile
	ip, err := netip.ParseAddr(p.Local)
	if u.Validate() != nil || u.Mode != "l2tp" || err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.String() != p.Local {
		return errBase
	}
	retry := "no"
	if u.Reconnect {
		retry = "yes"
	}
	conf := fmt.Sprintf("[global]\nlisten-addr = %s\nport = %d\n[lac isp]\nlns = %s\nautodial = yes\nredial = %s\nredial timeout = 10\npppoptfile = /dev/null\n", p.Local, p.port(), u.Server, retry)
	if err := privateText(dir, "xl2tpd.conf", conf); err != nil {
		return err
	}
	if err := privateText(dir, "transport", map[bool]string{true: "ipsec", false: "plain"}[u.IPsec]); err != nil {
		return err
	}
	if !u.IPsec {
		if key != "" {
			return stale
		}
		return nil
	}
	if len(key) < 8 || len(key) > 128 || key[0] == '-' || strings.IndexFunc(key, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
		return errors.New("invalid IPsec pre-shared key")
	}
	// A private VICI socket and plugin list keep system connections and secrets
	// outside this instance. Do not let charon add a second routing table.
	if err := privateText(dir, "strongswan.conf", `charon {
 load = aes sha2 sha1 random nonce x509 pem openssl gmp hmac kdf kernel-netlink socket-default vici
 install_routes = no
 plugins {
  vici {
   socket = unix:///run/fw404.vici
  }
 }
}
swanctl {
 load = openssl random
}
`); err != nil {
		return err
	}
	return privateText(dir, "swanctl.conf", fmt.Sprintf(`connections {
 isp {
  version = 1
  local_addrs = %[1]s
  remote_addrs = %[2]s
  local {
   auth = psk
   id = %[1]s
  }
  remote {
   auth = psk
   id = %[2]s
  }
  children {
   l2tp {
    local_ts = %[1]s[udp/%[3]d]
    remote_ts = %[2]s[udp/1701]
    mode = transport
    reqid = %[3]d
    dpd_action = restart
    close_action = restart
   }
  }
 }
}
secrets {
 ike-isp {
  id = %[2]s
  secret = 0x%[4]x
 }
}
`, p.Local, u.Server, p.port(), key))
}
