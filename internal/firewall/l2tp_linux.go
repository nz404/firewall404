package firewall

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	nl "github.com/vishvananda/netlink"
)

func l2Path(p *uplink, old uplink) error {
	u := p.Profile
	base, err := net.InterfaceByName(u.Parent)
	if err != nil || base.Flags&net.FlagUp == 0 {
		return errBase
	}
	dst := net.ParseIP(u.Server).To4()
	routes, err := nl.RouteGet(dst)
	if err != nil || len(routes) != 1 || routes[0].LinkIndex != base.Index || routes[0].Src.To4() == nil || routes[0].Src.Equal(dst) {
		return errBase
	}
	p.Local = routes[0].Src.String()
	if len(routes[0].Gw) > 0 {
		p.Via = routes[0].Gw.String()
	}
	if old.Online && old.Profile.Server == u.Server && old.Local != p.Local {
		return errBase
	}
	return nil
}

func l2Pinned(p uplink) bool {
	q := uplink{Profile: p.Profile}
	return l2Path(&q, p) == nil && q.Local == p.Local && q.Via == p.Via
}

// Reserve one unique /32 without ever replacing a host or manager route.
// The nft guard prevents the tunnel socket from following a new default
// route and rejects plaintext when transport protection was requested.
func l2Pin(k *Kernel, p uplink, on bool) error {
	u := p.Profile
	if !profileID.MatchString(p.ID) || u.Validate() != nil || !u.TunnelPPP() || net.ParseIP(p.Local).To4() == nil {
		return stale
	}
	dst := net.ParseIP(u.Server).To4()
	prefix := &net.IPNet{IP: dst, Mask: net.CIDRMask(32, 32)}
	metric, _ := strconv.ParseUint(p.ID[:6], 16, 32)
	route := nl.Route{Dst: prefix, Table: 254, Protocol: 205, Priority: 10000 + int(metric), Src: net.ParseIP(p.Local).To4(), Scope: nl.SCOPE_LINK}
	if p.Via != "" {
		route.Gw = net.ParseIP(p.Via).To4()
		if route.Gw == nil {
			return stale
		}
		route.Scope = nl.SCOPE_UNIVERSE
	}
	link, err := net.InterfaceByName(u.Parent)
	if err == nil {
		route.LinkIndex = link.Index
	} else if on {
		return errBase
	}
	list, err := nl.RouteListFiltered(nl.FAMILY_V4, &nl.Route{Table: 254, Dst: prefix}, nl.RT_FILTER_TABLE|nl.RT_FILTER_DST)
	if err != nil {
		return err
	}
	found := false
	for _, r := range list {
		if r.Dst == nil || r.Dst.String() != prefix.String() {
			continue
		}
		if r.Priority == route.Priority && r.Protocol == route.Protocol && r.LinkIndex == route.LinkIndex && r.Src.Equal(route.Src) && r.Gw.Equal(route.Gw) {
			found = true
		} else if on {
			return occupied
		}
	}
	table := "fw404_l2_" + strings.ReplaceAll(p.ID, "-", "")
	tables, err := k.Run("", "list", "tables")
	if err != nil {
		return err
	}
	exists := strings.Contains(string(tables), "table inet "+table+"\n")
	if exists {
		b, e := k.Run("", "list", "table", "inet", table)
		if e != nil || !strings.Contains(string(b), `comment "`+p.name()+`"`) {
			return occupied
		}
	}
	if !on {
		if found {
			if err := nl.RouteDel(&route); err != nil {
				return err
			}
		}
		if exists {
			_, err = k.Run("delete table inet "+table+"\n", "-f", "-")
		}
		return err
	}
	if !l2Pinned(p) {
		return errBase
	}
	if !exists && u.Mode == "l2tp" {
		sock, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(p.Local), Port: p.port()})
		if e != nil {
			return occupied
		}
		sock.Close()
	}
	if !found {
		if err = nl.RouteAdd(&route); err != nil {
			return errBase
		}
	}
	if !exists {
		var rules strings.Builder
		fmt.Fprintf(&rules, "create table inet %s { comment %q; }\n", table, p.name())
		if u.Mode == "pptp" {
			// Scope conntrack to the outgoing ISP control flow. Negotiated GRE
			// reaches the existing established/related guard, never a blanket permit.
			fmt.Fprintf(&rules, "add ct helper inet %s pptp_ctrl { type \"pptp\" protocol tcp; l3proto ip; }\n", table)
		}
		for _, dir := range []string{"input", "output"} {
			fmt.Fprintf(&rules, "add chain inet %s %s { type filter hook %s priority -10; policy accept; }\n", table, dir, dir)
			prefix := fmt.Sprintf("add rule inet %s %s ", table, dir)
			if u.Mode == "pptp" {
				if dir == "output" {
					fmt.Fprintf(&rules, "%soifname %q ip saddr %s ip daddr %s tcp dport 1723 ct state new ct helper set \"pptp_ctrl\"\n", prefix, u.Parent, p.Local, u.Server)
				}
				// Pin only the control and GRE flows for this endpoint pair.
				for _, proto := range []string{"tcp dport 1723", "ip protocol gre"} {
					if dir == "output" {
						fmt.Fprintf(&rules, "%sip saddr %s ip daddr %s %s oifname != %q counter drop\n", prefix, p.Local, u.Server, proto, u.Parent)
					} else {
						fmt.Fprintf(&rules, "%sip saddr %s ip daddr %s %s iifname != %q counter drop\n", prefix, u.Server, p.Local, strings.Replace(proto, "dport", "sport", 1), u.Parent)
					}
				}
				continue
			}
			match := fmt.Sprintf("ip saddr %s udp sport %d", p.Local, p.port())
			allowed := fmt.Sprintf("oifname %q ip daddr %s udp dport 1701", u.Parent, u.Server)
			side := "out"
			if dir == "input" {
				match = fmt.Sprintf("ip daddr %s udp dport %d", p.Local, p.port())
				allowed = fmt.Sprintf("iifname %q ip saddr %s udp sport 1701", u.Parent, u.Server)
				side = "in"
			}
			if u.IPsec {
				allowed += fmt.Sprintf(" ipsec %s reqid %d", side, p.port())
			}
			fmt.Fprintf(&rules, "%s%s %s return\n%s%s counter drop\n", prefix, match, allowed, prefix, match)
		}
		if _, err = k.Run(rules.String(), "-f", "-"); err != nil {
			return err
		}
	}
	if !l2Pinned(p) {
		return errBase
	}
	return nil
}

// RunL2TP runs only as the systemd template's private child. There is no
// RPC accepting a process path, daemon argument, or configuration text.
func RunL2TP() error {
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "STRONGSWAN_CONF=/etc/ppp/strongswan.conf", "SWANCTL_DIR=/etc/ppp"}
	const xl = "/usr/sbin/xl2tpd"
	args := []string{xl, "-D", "-c", "/etc/ppp/xl2tpd.conf", "-p", "/run/lac.pid", "-C", "/run/lac-control"}
	mode, err := os.ReadFile("/etc/ppp/transport")
	if err != nil {
		return errL2
	}
	if string(mode) == "plain" {
		return syscall.Exec(xl, args, env)
	}
	if string(mode) != "ipsec" {
		return errL2
	}
	for _, file := range []string{"/etc/ppp/swanctl.conf", "/etc/ppp/strongswan.conf"} {
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return errL2
		}
	}
	if ikeBinary() == "" {
		return errL2
	}
	for _, port := range []int{500, 4500} {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
		if err != nil {
			return occupied
		}
		s.Close()
	}
	ike := exec.Command(ikeBinary())
	ike.Env = env
	if err := ike.Start(); err != nil {
		return errL2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	exited := make(chan struct{})
	go func() { _ = ike.Wait(); close(exited) }()
	defer func() {
		_ = ike.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(time.Second):
			_ = ike.Process.Kill()
		}
	}()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat("/run/fw404.vici"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	dial, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	for _, opts := range [][]string{{"--load-creds", "--file", "/etc/ppp/swanctl.conf", "--noprompt"}, {"--load-conns", "--file", "/etc/ppp/swanctl.conf"}, {"--initiate", "--child", "l2tp", "--timeout", "20"}} {
		c := exec.CommandContext(dial, "/usr/sbin/swanctl", append(opts, "--uri", "unix:///run/fw404.vici")...)
		c.Env = env
		if c.Run() != nil {
			return errL2
		}
	}
	lac := exec.Command(xl, args[1:]...)
	lac.Env = env
	if lac.Start() != nil {
		return errL2
	}
	done := make(chan struct{})
	go func() { _ = lac.Wait(); close(done) }()
	select {
	case <-done:
		return errL2
	case <-ctx.Done():
	case <-exited:
	}
	_ = lac.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = lac.Process.Kill()
	}
	if ctx.Err() != nil {
		return nil
	}
	return errL2
}
