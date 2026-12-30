package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"slices"
	"strconv"
	"testing"

	"firewall404/internal/setup"
)

func TestSetupCertificate(t *testing.T) {
	p := setup.Plan{Host: "10.10.0.8", Advertise: "1.1.1.1"}
	ips, err := certificateIPs(p)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := generate(ips)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(p.Host) != nil || leaf.VerifyHostname(p.Advertise) != nil {
		t.Fatal("missing IP SAN", err)
	}
}
func TestSetupOccupiedPort(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	ports, err := listeningPorts()
	if err != nil || !slices.Contains(ports, port) || checkBind("127.0.0.1", strconv.Itoa(port)) == nil || ownPanelPort(strconv.Itoa(port)) {
		t.Fatal("missed listener", err)
	}
}
