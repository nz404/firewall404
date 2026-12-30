package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"filippo.io/age"
	"firewall404/internal/policy"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type WGRequest struct {
	Server    string `json:"server,omitempty"`
	Peer      string `json:"peer,omitempty"`
	Recipient string `json:"recipient,omitempty"`
}
type WGStat struct {
	Handshake int64 `json:"handshake"`
	RX        int64 `json:"rx"`
	TX        int64 `json:"tx"`
}
type wgSecret struct {
	Server  string
	Private string
}
type keyring map[string]wgSecret

var keyError = errors.New("WireGuard key unavailable or role mismatch. Import the encrypted backup on the gateway")

func (v keyring) get(pub, server string) (wgtypes.Key, error) {
	entry, ok := v[pub]
	k, err := wgtypes.ParseKey(entry.Private)
	if !ok || entry.Server != server || err != nil || k == (wgtypes.Key{}) || k.PublicKey().String() != pub {
		return wgtypes.Key{}, keyError
	}
	return k, nil
}
func loadKeys(path string) (keyring, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return keyring{}, nil
	}
	if err != nil || !privateKeyOwner(info) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 2<<20 {
		return nil, keyError
	}
	b, err := os.ReadFile(path)
	var v keyring
	if err != nil || json.Unmarshal(b, &v) != nil || v == nil {
		return nil, keyError
	}
	return v, nil
}

// ImportWGKeys is available only to the offline, locked root command.
func ImportWGKeys(path string, r io.Reader) error {
	v, err := loadKeys(path)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(r, (2<<20)+1))
	var incoming keyring
	if err != nil || len(b) > 2<<20 || json.Unmarshal(b, &incoming) != nil || len(incoming) == 0 {
		return keyError
	}
	for pub, entry := range incoming {
		if _, err = incoming.get(pub, entry.Server); err != nil {
			return err
		}
		if entry.Server != "" {
			if _, err = incoming.get(entry.Server, ""); err != nil {
				return err
			}
		}
		if old, exists := v[pub]; exists && old != entry {
			return keyError
		}
		v[pub] = entry
	}
	if len(v) > 8192 {
		return errors.New("WireGuard key limit reached")
	}
	return saveJSON(path, v)
}
func (v keyring) subset(z *policy.ZoneConfig) (keyring, error) {
	out := keyring{}
	for _, s := range z.Tunnels() {
		if _, err := v.get(s.Key, ""); err != nil {
			return nil, err
		}
		out[s.Key] = v[s.Key]
		for _, p := range s.Peers {
			if _, err := v.get(p.Key, s.Key); err != nil {
				return nil, err
			}
			out[p.Key] = v[p.Key]
		}
	}
	return out, nil
}
func (e *Engine) wgRequest(q Request) (Reply, error) {
	if q.WG == nil || q != (Request{Op: q.Op, WG: q.WG}) || e.current.Pending != nil || e.keyPath == "" {
		return Reply{}, stale
	}
	w := *q.WG
	v, err := loadKeys(e.keyPath)
	if err != nil {
		return Reply{}, err
	}
	z := e.current.Zones
	switch q.Op {
	case "wg/new":
		if w.Peer != "" || w.Recipient != "" {
			return Reply{}, stale
		}
		if w.Server != "" {
			if _, err = v.get(w.Server, ""); err != nil {
				return Reply{}, err
			}
		}
		if len(v) >= 8192 {
			return Reply{}, errors.New("WireGuard key limit reached")
		}
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return Reply{}, errors.New("WireGuard key generation failed")
		}
		pub := k.PublicKey().String()
		v[pub] = wgSecret{w.Server, k.String()}
		if err = saveJSON(e.keyPath, v); err != nil {
			return Reply{}, err
		}
		return Reply{WGPublic: pub}, nil
	case "wg/status":
		if w != (WGRequest{}) {
			return Reply{}, stale
		}
		stats, err := wgStats(z)
		return Reply{WGStats: stats}, err
	case "wg/backup":
		if w.Server != "" || w.Peer != "" || len(w.Recipient) > 100 || len(z.Tunnels()) == 0 {
			return Reply{}, stale
		}
		recipient, err := age.ParseX25519Recipient(w.Recipient)
		if err != nil {
			return Reply{}, stale
		}
		keys, err := v.subset(z)
		if err != nil {
			return Reply{}, err
		}
		var buf bytes.Buffer
		dst, err := age.Encrypt(&buf, recipient)
		if err != nil {
			return Reply{}, err
		}
		if err = json.NewEncoder(dst).Encode(keys); err != nil {
			return Reply{}, err
		}
		if err = dst.Close(); err != nil {
			return Reply{}, err
		}
		return Reply{WGBackup: buf.Bytes()}, nil
	case "wg/client":
		if w.Recipient != "" {
			return Reply{}, stale
		}
		for _, s := range z.Tunnels() {
			if s.Key == w.Server && s.Enabled {
				for _, p := range s.Peers {
					if p.Key == w.Peer && p.Enabled {
						k, err := v.get(p.Key, s.Key)
						if err != nil {
							return Reply{}, err
						}
						return Reply{WGClient: clientProfile(s, p, k)}, nil
					}
				}
			}
		}
	}
	return Reply{}, stale
}
func clientProfile(s policy.WGServer, p policy.WGPeer, k wgtypes.Key) string {
	var addresses, routes []string
	for i, ip := range []string{p.IPv4, p.IPv6} {
		if ip == "" {
			continue
		}
		mask := []string{"/32", "/128"}[i]
		addresses = append(addresses, ip+mask)
		routes = append(routes, netip.MustParsePrefix([]string{s.IPv4, s.IPv6}[i]).Addr().String()+mask)
	}
	allowed := strings.Join(routes, ", ")
	if p.Routes != "" {
		allowed = p.Routes
	}
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nMTU = 1280\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n", k.String(), strings.Join(addresses, ", "), s.Key, net.JoinHostPort(s.Endpoint, strconv.Itoa(s.Port)), allowed)
}
