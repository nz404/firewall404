package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"firewall404/internal/identity"
	"firewall404/internal/policy"
	"firewall404/internal/setup"
)

func generate(ips []net.IP) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	t := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: identity.Product}, NotBefore: now.Add(-time.Minute * 5), NotAfter: now.AddDate(1, 0, 0), IPAddresses: ips, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &t, &t, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), nil
}

func saveFile(path string, data []byte, gid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".setup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil && gid > 0 {
		if err = f.Chown(0, gid); err == nil {
			err = f.Chmod(0640)
		}
	}
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func configure(extra string, stage bool) error {
	dir := filepath.Dir(identity.Config)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe configuration directory")
	}
	ssh := map[int]bool{22: true}
	if err = sshPorts(ssh); err != nil {
		return err
	}
	for _, s := range strings.Split(extra, ",") {
		if s == "" {
			continue
		}
		if !policy.Port(s) {
			return errors.New("invalid SSH port")
		}
		n, _ := strconv.Atoi(s)
		ssh[n] = true
	}
	inv, err := setup.Discover(os.Getenv("SSH_CONNECTION"))
	if err != nil {
		return err
	}
	for n := range ssh {
		inv.SSH = append(inv.SSH, n)
	}
	slices.Sort(inv.SSH)
	if len(inv.SSH) >= 128 {
		return errors.New("too many SSH ports")
	}
	ports := []string{}
	for _, n := range inv.SSH {
		ports = append(ports, strconv.Itoa(n))
	}
	inv.Busy, err = listeningPorts()
	if err != nil {
		return err
	}
	check := func(host, port string) error {
		err := checkBind(host, port)
		if errors.Is(err, syscall.EADDRINUSE) && ownPanelPort(port) {
			return nil
		}
		return err
	}
	wizard := setup.Wizard{Inventory: inv, Lookup: setup.LookupIPv4, CheckPort: check,
		Admin2FA: os.Getenv("FIREWALL404_SETUP_ADMIN_2FA") == "yes"}
	p, err := wizard.Run(os.Stdin, os.Stdout)
	if err != nil {
		return err
	}
	if err = check(p.Host, p.Port); err != nil {
		return fmt.Errorf("panel port changed: %w", err)
	}
	id := rand.Text()
	var certPath, keyPath, fingerprint string
	cookie := "1"
	if p.Mode == "tunnel" {
		cookie = "0"
	}
	if p.TLS() {
		var cert, key []byte
		if p.Cert == "" {
			ips, err := certificateIPs(p)
			if err != nil {
				return err
			}
			cert, key, err = generate(ips)
			if err != nil {
				return err
			}
		} else {
			cert, err = os.ReadFile(p.Cert)
			if err != nil {
				return err
			}
			key, err = os.ReadFile(p.Key)
			if err != nil {
				return err
			}
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return err
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) {
			return errors.New("invalid or expired certificate")
		}
		if p.Mode == "public" && leaf.VerifyHostname(p.Advertise) != nil {
			return errors.New("the certificate must cover the public IP shown in the dashboard URL")
		}
		if p.Cert != "" && p.Mode != "public" && leaf.VerifyHostname(p.Advertise) != nil {
			fmt.Println("Use the DNS name on your custom certificate in the browser.")
		}
		sum := sha256.Sum256(leaf.Raw)
		fingerprint = hex.EncodeToString(sum[:])
		u, err := user.Lookup(identity.User)
		if err != nil {
			return err
		}
		gid, err := strconv.Atoi(u.Gid)
		if err != nil || gid <= 0 {
			return errors.New("invalid web group")
		}
		certPath = filepath.Join(dir, id+".crt")
		keyPath = filepath.Join(dir, id+".key")
		if err = saveFile(certPath, cert, gid); err != nil {
			return err
		}
		if err = saveFile(keyPath, key, gid); err != nil {
			return err
		}
	}
	var out strings.Builder
	for _, kv := range []string{"HOST=" + p.Host, "PORT=" + p.Port, "COOKIE_SECURE=" + cookie, "TRUSTED_PROXY=" + p.Proxy, "TLS_CERT=" + certPath, "TLS_KEY=" + keyPath, "ALLOWLIST=" + p.Allow, "ACCESS_ID=" + id, "SSH_PORTS=" + strings.Join(ports, ","),
		"SETUP_WAN=" + p.WAN, "SETUP_LAN=" + p.LAN, "SETUP_MODE=" + p.Mode, "SETUP_URL=" + p.URL(), "SETUP_FINGERPRINT=" + fingerprint} {
		fmt.Fprintln(&out, "FIREWALL404_"+kv)
	}
	name := "access.env"
	if stage {
		name = "access.next"
	}
	return saveFile(filepath.Join(dir, name), []byte(out.String()), 0)
}

func certificateIPs(p setup.Plan) ([]net.IP, error) {
	if p.Host == "::" {
		var ips []net.IP
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			if ip, ok := addr.(*net.IPNet); ok && ip.IP.IsGlobalUnicast() {
				ips = append(ips, ip.IP)
			}
		}
		if len(ips) == 0 {
			return nil, errors.New("no assigned IP")
		}
		return ips, nil
	}
	ips := []net.IP{net.ParseIP(p.Host)}
	if p.Advertise != p.Host {
		ips = append(ips, net.ParseIP(p.Advertise))
	}
	return ips, nil
}

// Bind without listening so the probe never accepts a client connection.
func checkBind(host, port string) error {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return err
	}
	family := syscall.AF_INET6
	var sa syscall.Sockaddr
	if a.Is4() {
		family = syscall.AF_INET
		sa = &syscall.SockaddrInet4{Port: n, Addr: a.As4()}
	} else {
		sa = &syscall.SockaddrInet6{Port: n, Addr: a.As16()}
	}
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return syscall.Bind(fd, sa)
}

func listeningPorts() ([]int, error) {
	var result []int
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(file)
		if os.IsNotExist(err) && strings.HasSuffix(file, "6") {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			_, s, _ := strings.Cut(fields[1], ":")
			port, err := strconv.ParseUint(s, 16, 16)
			if err != nil {
				return nil, err
			}
			result = append(result, int(port))
		}
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}

// During --access the existing web process stays online. Only permit reuse
// when every listener on this port belongs to the current systemd MainPID.
func ownPanelPort(port string) bool {
	pid, err := strconv.Atoi(os.Getenv("FIREWALL404_PANEL_PID"))
	if err != nil || pid <= 1 {
		return false
	}
	base := filepath.Join("/proc", strconv.Itoa(pid))
	binary, err := os.Readlink(base + "/exe")
	if err != nil || binary != "/usr/bin/firewall404" {
		return false
	}
	fds, err := os.ReadDir(base + "/fd")
	if err != nil {
		return false
	}
	owned := map[string]bool{}
	for _, entry := range fds {
		link, e := os.Readlink(base + "/fd/" + entry.Name())
		if e == nil {
			owned[link] = true
		}
	}
	found := false
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, e := os.ReadFile(file)
		if os.IsNotExist(e) && strings.HasSuffix(file, "6") {
			continue
		}
		if e != nil {
			return false
		}
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" {
				continue
			}
			_, hexPort, _ := strings.Cut(f[1], ":")
			n, e := strconv.ParseUint(hexPort, 16, 16)
			if e != nil {
				return false
			}
			if strconv.Itoa(int(n)) == port {
				if !owned["socket:["+f[9]+"]"] {
					return false
				}
				found = true
			}
		}
	}
	return found
}
