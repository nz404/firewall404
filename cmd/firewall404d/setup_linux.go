package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"firewall404/internal/panel"
	"firewall404/internal/policy"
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

func configure(extra string) error {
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
	ports := []string{}
	for n := range ssh {
		ports = append(ports, strconv.Itoa(n))
	}
	slices.Sort(ports)
	fmt.Println("Protected SSH ports", strings.Join(ports, ","))
	input := bufio.NewScanner(os.Stdin)
	ask := func(label, def string) string {
		fmt.Printf("%s [%s] ", label, def)
		if !input.Scan() {
			return ""
		}
		if v := strings.TrimSpace(input.Text()); v != "" {
			return v
		}
		return def
	}
	port := ask("Panel TCP port", "8080")
	n, _ := strconv.Atoi(port)
	if !policy.Port(port) || n < 1024 || ssh[n] {
		return errors.New("use a free non-SSH port from 1024 to 65535")
	}
	mode := strings.ToLower(ask("Access (local, lan, public, proxy)", "local"))
	host, proxy, cookie := "127.0.0.1", "", "0"
	switch mode {
	case "local":
	case "lan", "public":
		host = ask("Bind IP or * for both IPv4 and IPv6", "*")
	case "proxy":
		host = ask("Proxy upstream bind IP or *", "127.0.0.1")
		proxy = ask("Trusted proxy IP", "127.0.0.1")
		a, e := netip.ParseAddr(proxy)
		if e != nil || a.Zone() != "" || a.Is4In6() || a.IsMulticast() || a.IsUnspecified() {
			return errors.New("invalid proxy IP")
		}
		fmt.Println("Terminate HTTPS at the proxy and overwrite X-Forwarded-For with the client IP.")
	default:
		return errors.New("invalid access mode")
	}
	if host == "*" {
		host = "::"
	}
	addr, e := netip.ParseAddr(host)
	if e != nil || addr.Zone() != "" || addr.Is4In6() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return errors.New("invalid bind IP")
	}
	if addr.IsUnspecified() {
		host = "::"
	}
	if proxy != "" && !addr.IsUnspecified() {
		a := netip.MustParseAddr(proxy)
		if a.Is6() != addr.Is6() || a.IsLoopback() != addr.IsLoopback() {
			return errors.New("proxy and bind addresses are incompatible")
		}
	}
	allow := strings.ReplaceAll(ask("Panel client IPs or CIDRs, comma separated", panel.Open), " ", "")
	if _, err = panel.Parse(allow); err != nil {
		return err
	}
	if mode == "local" && !panel.Allows(allow, "127.0.0.1") {
		return errors.New("allow 127.0.0.1 for the SSH tunnel")
	}
	if mode != "local" && panel.Unrestricted(allow) {
		fmt.Println("WARNING Open allowlist. Restrict access and enable 2FA.")
	}
	id := rand.Text()
	var certPath, keyPath string
	var cert, key []byte
	var gid int
	scheme := "http"
	ips := []net.IP{net.ParseIP(host)}
	if addr.IsUnspecified() {
		ips = nil
		local, e := net.InterfaceAddrs()
		if e != nil {
			return e
		}
		for _, v := range local {
			if a, ok := v.(*net.IPNet); ok && a.IP.IsGlobalUnicast() {
				ips = append(ips, a.IP)
			}
		}
		if len(ips) == 0 {
			return errors.New("no routable address found")
		}
	}
	if !addr.IsUnspecified() {
		local, e := net.InterfaceAddrs()
		if e != nil {
			return e
		}
		if !slices.ContainsFunc(local, func(a net.Addr) bool { ip, _, _ := net.ParseCIDR(a.String()); return ip.Equal(ips[0]) }) {
			return errors.New("bind IP not assigned here")
		}
	}
	if mode != "local" {
		cookie = "1"
	}
	if !addr.IsLoopback() || mode == "lan" || mode == "public" {
		scheme = "https"

		switch ask("TLS (auto or own)", "auto") {
		case "auto":
			cert, key, err = generate(ips)
		case "own":
			cert, err = os.ReadFile(ask("Certificate chain PEM path", ""))
			if err == nil {
				key, err = os.ReadFile(ask("Private key PEM path", ""))
			}
		default:
			return errors.New("choose auto or own")
		}
		if err != nil {
			return err
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return err
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) {
			return errors.New("invalid or expired certificate")
		}
		u, err := user.Lookup(identity.User)
		if err != nil {
			return err
		}
		gid, err = strconv.Atoi(u.Gid)
		if err != nil || gid <= 0 {
			return errors.New("invalid web group")
		}
		certPath = filepath.Join(dir, id+".crt")
		keyPath = filepath.Join(dir, id+".key")
		fmt.Printf("Certificate SHA-256 %X (expires %s)\n", sha256.Sum256(leaf.Raw), leaf.NotAfter.Format(time.DateOnly))
	}
	if mode == "local" {
		fmt.Printf("ssh -N -L 127.0.0.1:%s:127.0.0.1:%s user@server\n", port, port)
	}
	for _, ip := range ips {
		fmt.Printf("Panel %s://%s/\n", scheme, net.JoinHostPort(ip.String(), port))
	}
	if mode == "proxy" {
		fmt.Println("Use the public HTTPS URL at your reverse proxy. The address above is the upstream.")
	}
	var out strings.Builder
	for _, kv := range []string{"HOST=" + host, "PORT=" + port, "COOKIE_SECURE=" + cookie, "TRUSTED_PROXY=" + proxy, "TLS_CERT=" + certPath, "TLS_KEY=" + keyPath, "ALLOWLIST=" + allow, "ACCESS_ID=" + id, "SSH_PORTS=" + strings.Join(ports, ",")} {
		fmt.Fprintln(&out, "FIREWALL404_"+kv)
	}
	if ask("Save these access settings? (yes/no)", "no") != "yes" {
		return errors.New("access unchanged")
	}
	if certPath != "" {
		if err = saveFile(certPath, cert, gid); err != nil {
			return err
		}
		if err = saveFile(keyPath, key, gid); err != nil {
			return err
		}
	}
	return saveFile(filepath.Join(dir, "access.env"), []byte(out.String()), 0)
}
