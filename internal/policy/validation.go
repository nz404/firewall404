package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var revPattern = regexp.MustCompile("^[0-9a-f]{32}$")
var ifacePattern = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,14}$`)

func Revision(s string) bool { return revPattern.MatchString(s) }

func Port(s string) bool {
	p, e := strconv.ParseUint(s, 10, 16)
	return e == nil && p != 0 && strconv.Itoa(int(p)) == s
}
func ports(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > 1000 || strings.Count(s, ",") >= 64 {
		return false
	}
	for _, item := range strings.Split(s, ",") {
		a, b, pair := strings.Cut(item, "-")
		if !Port(a) {
			return false
		}
		if pair {
			if !Port(b) {
				return false
			}
			x, _ := strconv.Atoi(a)
			y, _ := strconv.Atoi(b)
			if y <= x {
				return false
			}
		}
	}
	return true
}

func address(s string, v6 bool) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6() == v6 && a.Zone() == "" && !a.Is4In6()
}

func (r Rule) Validate() error {
	if r.ID < 1 || r.ID > 9007199254740991 || !slices.Contains([]string{"ipv4", "ipv6", "both"}, r.Family) ||
		!slices.Contains([]string{"tcp", "udp", "both", "all"}, r.Proto) {
		return errors.New("identitas, family atau protokol tidak valid")
	}
	if (r.In != "" && !ifacePattern.MatchString(r.In)) || (r.Out != "" && !ifacePattern.MatchString(r.Out)) {
		return errors.New("interface tidak valid")
	}
	if !ports(r.DPort) || (r.DestPort != "" && !Port(r.DestPort)) || (r.Proto == "all" && r.DPort != "") {
		return errors.New("port tidak valid")
	}
	if r.Priority < 0 || r.Priority > 999999 || r.Starts < 0 || r.Starts > 8640000000000000 || r.Expires < 0 || r.Expires > 8640000000000000 ||
		(r.Expires != 0 && r.Starts >= r.Expires) || r.Rate < 0 || r.Rate > 10000 || r.Connections < 0 || r.Connections > 65535 ||
		(r.Logging < LogOff || r.Logging > LogLive) {
		return errors.New("prioritas, jadwal atau limit tidak valid")
	}
	if r.Type != "filter" && (r.Action != "" || r.Chain != "" || r.Rate != 0 || r.Connections != 0) {
		return errors.New("kolom filter pada NAT")
	}
	switch r.Type {
	case "filter":
		if !slices.Contains([]string{"accept", "drop", "reject"}, r.Action) || (r.Chain != "input" && r.Chain != "forward") ||
			(r.Chain == "input" && r.Out != "") || r.DestPort != "" || ((r.Rate != 0 || r.Connections != 0) && (r.Action != "accept" || r.Proto == "all")) {
			return errors.New("filter tidak valid")
		}
	case "dnat", "redirect":
		if r.Out != "" || r.DPort == "" || (r.DestPort != "" && strings.ContainsAny(r.DPort, "-,")) || (r.Type == "redirect" && r.DestPort == "") {
			return errors.New("pemetaan port tidak valid")
		}
	case "snat", "masquerade":
		if r.Out == "" || r.In != "" || r.DPort != "" || r.DestPort != "" {
			return errors.New("NAT keluar tidak valid")
		}
	default:
		return errors.New("tipe rule tidak dikenal")
	}
	for _, v6 := range []bool{false, true} {
		src, dst, snat := r.Addresses(v6)
		if !r.HasFamily(v6) {
			if src+dst+snat != "" {
				return errors.New("alamat di luar family")
			}
			continue
		}
		if (r.Type == "dnat") != (dst != "") || (r.Type == "snat") != (snat != "") || (dst != "" && !address(dst, v6)) || (snat != "" && !address(snat, v6)) {
			return errors.New("alamat NAT tidak valid")
		}
		if len(src) > 1000 {
			return errors.New("sumber terlalu panjang")
		}
		if src != "" {
			for _, s := range strings.Split(src, ",") {
				if address(s, v6) {
					continue
				}
				p, e := netip.ParsePrefix(s)
				if e != nil || p.Addr().Is6() != v6 || p.Addr().Is4In6() {
					return errors.New("sumber atau CIDR tidak valid")
				}
			}
		}
	}
	return nil
}

func (r Rule) HasFamily(v6 bool) bool {
	return r.Family == "both" || v6 && r.Family == "ipv6" || !v6 && r.Family == "ipv4"
}
func (r Rule) Addresses(v6 bool) (string, string, string) {
	if v6 {
		return r.Sources6, r.Destination6, r.ToSource6
	}
	return r.Sources, r.Destination, r.ToSource
}
func (r Rule) Active(ms int64) bool { return r.Starts <= ms && (r.Expires == 0 || ms < r.Expires) }

func (s Snapshot) Validate() error {
	if err := s.Zones.Validate(); err != nil {
		return err
	}
	if s.Format != 1 || !Revision(s.Revision) || !slices.Contains([]string{"auto", "nft", "iptables"}, s.Backend) ||
		s.Rules == nil || len(s.Rules) > 500 {
		return errors.New("snapshot atau backend tidak valid")
	}
	ids := map[int64]bool{}
	total := 0
	for i, r := range s.Rules {
		if ids[r.ID] {
			return errors.New("ID duplikat")
		}
		ids[r.ID] = true
		if err := r.Validate(); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
		for _, v6 := range []bool{false, true} {
			if !r.HasFamily(v6) {
				continue
			}
			src, _, _ := r.Addresses(v6)
			n := (1 + strings.Count(src, ",")) * (1 + strings.Count(r.DPort, ","))
			if r.Proto == "both" {
				n *= 2
			}
			total += n
		}
		if total > 30000 {
			return errors.New("ekspansi rule melebihi batas")
		}
	}
	return nil
}
