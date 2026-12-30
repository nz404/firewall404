package firewall

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"
	"firewall404/internal/policy"
)

func TestWGKeyRolesAndEncryptedRecovery(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux daemon requires POSIX file permissions")
	}
	path := filepath.Join(t.TempDir(), "wireguard.keys")
	e := &Engine{keyPath: path}
	request := func(op string, w WGRequest) Reply {
		t.Helper()
		r, err := e.wgRequest(Request{Op: "wg/" + op, WG: &w})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	server := request("new", WGRequest{}).WGPublic
	peer := request("new", WGRequest{Server: server}).WGPublic
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe key mode")
	}
	v, err := loadKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.get(server, server); err == nil {
		t.Fatal("server exported as client")
	}
	if _, err = v.get(peer, ""); err == nil {
		t.Fatal("peer reused as server")
	}
	s := policy.WGServer{Name: "wg404a", Key: server, Port: 51820, Enabled: true, Endpoint: "2001:db8::1", IPv6: "fd99::1/64", Peers: []policy.WGPeer{{Name: "phone", Key: peer, Enabled: true, IPv6: "fd99::2"}}}
	e.current.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "VPN", Interfaces: []string{s.Name}}}, WireGuard: []policy.WGServer{s}}
	if err = e.current.Zones.Validate(); err != nil {
		t.Fatal(err)
	}
	profile := request("client", WGRequest{Server: server, Peer: peer}).WGClient
	if !strings.Contains(profile, "[2001:db8::1]:51820") || strings.Contains(profile, v[server].Private) || !strings.Contains(profile, v[peer].Private) {
		t.Fatal("invalid export")
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := request("backup", WGRequest{Recipient: id.Recipient().String()}).WGBackup
	journal, _ := json.Marshal(e.current)
	for _, entry := range v {
		if bytes.Contains(journal, []byte(entry.Private)) || bytes.Contains(ciphertext, []byte(entry.Private)) {
			t.Fatal("secret in journal or ciphertext")
		}
	}
	plain, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		t.Fatal(err)
	}
	e.keyPath = filepath.Join(t.TempDir(), "restored")
	if err = ImportWGKeys(e.keyPath, plain); err != nil {
		t.Fatal(err)
	}
	if profile != request("client", WGRequest{Server: server, Peer: peer}).WGClient {
		t.Fatal("restored profile differs")
	}
	if err = ImportWGKeys(e.keyPath, strings.NewReader("{}")); err == nil {
		t.Fatal("empty import")
	}
	if _, err = e.wgRequest(Request{Op: "wg/new", WG: &WGRequest{}, Base: "extra"}); err == nil {
		t.Fatal("unexpected argument")
	}
	e.current.Pending = &policy.Snapshot{}
	if _, err = e.wgRequest(Request{Op: "wg/client", WG: &WGRequest{Server: server, Peer: peer}}); err == nil {
		t.Fatal("trial export")
	}
}
