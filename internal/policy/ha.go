package policy

import (
	"errors"
	"net/netip"
	"slices"
)

// HA uses a dedicated, operator-provisioned WireGuard tunnel. No key
// material, shell commands or daemon configuration crosses the API.
type HA struct {
	Device      string `json:"device"`
	VIP         string `json:"vip"`
	Link        string `json:"link"`
	Local       string `json:"local"`
	Peer        string `json:"peer"`
	Witness     string `json:"witness"`
	VRID        int    `json:"vrid"`
	Maintenance bool   `json:"maintenance,omitempty"`
}

func (z *ZoneConfig) Cluster() *HA {
	if z == nil {
		return nil
	}
	return z.HA
}
func (h *HA) Equal(o *HA) bool { return h == o || h != nil && o != nil && *h == *o }
func (h *HA) Validate(z *ZoneConfig) error {
	if h == nil {
		return nil
	}
	if !z.Enabled || h.VRID < 1 || h.VRID > 255 || !ifacePattern.MatchString(h.Link) || h.Link == "lo" || h.Device == h.Link || !slices.ContainsFunc(z.Groups, func(g Zone) bool { return slices.Contains(g.Interfaces, h.Device) }) {
		return errors.New("HA requires a zone interface, a separate WireGuard link and VRID 1 to 255")
	}
	seen := map[string]bool{}
	for _, ip := range []string{h.Local, h.Peer, h.Witness, h.VIP} {
		if !ipv4Host(ip) || seen[ip] || ip != h.VIP && !netip.MustParseAddr(ip).IsPrivate() {
			return errors.New("HA needs distinct addresses and private IPv4 tunnel endpoints")
		}
		seen[ip] = true
	}
	for _, s := range z.Tunnels() {
		if s.Name == h.Link {
			return errors.New("use a separate WireGuard device for HA")
		}
	}
	return nil
}
