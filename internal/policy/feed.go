package policy

import (
	"bufio"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

const MaxFeedBytes = 3 << 20

// Parse the entire response before replacing any active data. No nft or
// dnsmasq syntax from a download is ever passed through.
func ParseFeed(s Source, raw string) ([]string, error) {
	invalid := errors.New("invalid, empty or oversized feed")
	if len(raw) == 0 || len(raw) > MaxFeedBytes {
		return nil, invalid
	}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	var entries []string
	seen := map[string]bool{}
	limit := 170000
	if s.IsIP() {
		limit = 40000
	}
	metadata := false
	drop := s.URL == Drop4 || s.URL == Drop6
	for scanner.Scan() {
		v := strings.TrimSpace(scanner.Text())
		if len(v) > 2048 {
			return nil, invalid
		}
		if v == "" || strings.HasPrefix(v, "#") || strings.HasPrefix(v, "!") || strings.HasPrefix(v, ";") {
			continue
		}
		if drop {
			var row struct {
				CIDR      string
				Timestamp int64
				Copyright string
			}
			if metadata || json.Unmarshal([]byte(v), &row) != nil {
				return nil, invalid
			}
			if row.CIDR == "" && row.Timestamp > 0 && row.Copyright != "" {
				metadata = true
				continue
			}
			v = row.CIDR
		} else {
			v, _, _ = strings.Cut(v, "#")
			v = strings.TrimSpace(v)
		}
		if s.IsIP() {
			p, err := netip.ParsePrefix(v)
			if err != nil {
				a, err := netip.ParseAddr(v)
				if err != nil || a.Zone() != "" || drop {
					return nil, invalid
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			if p.Masked() != p || p.Addr().Is4In6() || p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 || drop && p.Addr().Is4() != (s.URL == Drop4) {
				return nil, invalid
			}
			v = p.String()
		} else {
			v = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(v, "*."), "."))
			if !Domain(v) {
				return nil, invalid
			}
		}
		if !seen[v] {
			seen[v] = true
			entries = append(entries, v)
		}
		if len(entries) > limit {
			return nil, invalid
		}
	}
	if scanner.Err() != nil || len(entries) == 0 || drop && !metadata {
		return nil, invalid
	}
	return entries, nil
}
