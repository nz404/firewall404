package setup

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"firewall404/internal/panel"
	"firewall404/internal/policy"
)

type Plan struct {
	Mode, Host, Port, Advertise, Proxy, Allow, WAN, LAN, Cert, Key string
}

func (p Plan) TLS() bool { return p.Mode != "tunnel" && !(p.Mode == "proxy" && p.Host == "127.0.0.1") }
func (p Plan) URL() string {
	scheme := "http"
	if p.TLS() {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(p.Advertise, p.Port) + "/"
}
func (p Plan) Summary(w io.Writer) {
	fmt.Fprintf(w, "\nReview before saving\nAccess: %s\nListen on: %s\nAllowed clients: %s\n", p.Mode, net.JoinHostPort(p.Host, p.Port), p.Allow)
	if p.Mode == "proxy" {
		fmt.Fprintf(w, "Trusted proxy: %s. Serve HTTPS at the proxy and replace X-Forwarded-For.\nUpstream: %s\n", p.Proxy, p.URL())
	} else {
		fmt.Fprintln(w, "Dashboard:", p.URL())
	}
	if p.Mode == "public" && p.Advertise != p.Host {
		fmt.Fprintf(w, "Your router may need TCP port forwarding to %s. Check upstream firewall and carrier NAT.\n", net.JoinHostPort(p.Host, p.Port))
	}
	if p.TLS() {
		if p.Cert == "" {
			switch {
			case p.Host == "::":
				fmt.Fprintln(w, "Certificate: generate locally for assigned IPs")
			case p.Host == p.Advertise:
				fmt.Fprintln(w, "Certificate: generate locally for", p.Host)
			default:
				fmt.Fprintln(w, "Certificate: generate locally for", p.Host, "and", p.Advertise)
			}
		} else {
			fmt.Fprintln(w, "Certificate: import your PEM files")
		}
	}
	if p.WAN != "" || p.LAN != "" {
		fmt.Fprintln(w, "Zone draft only. Review in Network > Zones. Existing zones stay unchanged.")
		if p.WAN != "" {
			fmt.Fprintln(w, "WAN:", p.WAN)
		}
		if p.LAN != "" {
			fmt.Fprintln(w, "LAN:", p.LAN)
		}
	}
	if panel.Unrestricted(p.Allow) {
		fmt.Fprintln(w, "WARNING: unrestricted client network. Restrict access and enable two-factor authentication.")
	}
}

var ErrCancel = errors.New("setup cancelled, no new access settings saved")

type Wizard struct {
	Admin2FA bool
	Inventory
	Lookup    func() (string, error)
	CheckPort func(host, port string) error
}

func (w Wizard) Run(in io.Reader, out io.Writer) (Plan, error) {
	scanner := bufio.NewScanner(in)
	fmt.Fprintln(out, "Firewall 404 setup. Enter accepts the displayed default. 0 goes back. -1 cancels.")
	fmt.Fprintln(out, "Network interfaces:")
	var lan, pub []Address
	for i, d := range w.Devices {
		fmt.Fprintf(out, "%d) %s\n", i+1, d)
		for j, a := range w.Addresses {
			if a.Device != d {
				continue
			}
			kind := "local"
			if Public(a.Prefix.Addr()) {
				kind = "public candidate"
			}
			fmt.Fprintf(out, "    %d) %s (%s)\n", j+1, a.Prefix, kind)
		}
	}
	for _, a := range w.Addresses {
		if Public(a.Prefix.Addr()) {
			pub = append(pub, a)
		} else {
			lan = append(lan, a)
		}
	}
	for _, l := range []struct {
		title string
		ports []int
	}{{"Protected SSH ports", w.SSH}, {"TCP ports already listening", w.Busy}} {
		fmt.Fprintln(out, l.title)
		for i, n := range l.ports {
			fmt.Fprintf(out, "%d) %d\n", i+1, n)
		}
		if len(l.ports) == 0 {
			fmt.Fprintln(out, "None detected")
		}
	}
	type page struct {
		step string
		Plan
	}
	cur := page{step: "mode"}
	var history []page
	next := func(step string, p Plan) { history = append(history, cur); cur = page{step, p} }
	suggest := "custom port"
	for _, n := range []int{8443, 9443, 8080, 10443} {
		if !slices.Contains(w.SSH, n) && !slices.Contains(w.Busy, n) {
			suggest = strconv.Itoa(n)
			break
		}
	}
	for {
		p := cur.Plan
		var title, def string
		var items []string
		var addresses []Address
		var values []string
		switch cur.step {
		case "mode":
			title = "How do you want to open the dashboard?"
			local, global := "no local address", "manual or optional lookup"
			def = "3"
			if len(lan) > 0 {
				local = "https://" + net.JoinHostPort(lan[0].IP(), suggest)
				def = "1"
			}
			if len(pub) > 0 {
				global = "https://" + net.JoinHostPort(pub[0].IP(), suggest)
			}
			items = []string{"Local network  " + local, "Public IP  " + global, "This server only, via SSH tunnel", "Behind a reverse proxy", "HTTPS on every interface (advanced, includes public interfaces)"}
		case "public":
			title = "Choose the public IP. Behind NAT, you may need router port forwarding. No external lookup unless you choose it."
			for _, a := range pub {
				items = append(items, a.IP()+" on "+a.Device)
			}
			items = append(items, "Enter the public IP manually", "Check via https://api.ipify.org (shares the server's outgoing IPv4). Allow one request")
			def = "1"
		case "manual":
			title = "Enter the public address used by clients"
		case "bind":
			title = "Which address on this server should receive the connection?"
			addresses = lan
			if p.Mode == "proxy" {
				items = append(items, "127.0.0.1 (proxy on this server)")
				addresses = w.Addresses
			}
			if p.Mode == "public" {
				addresses = nil
				advertised := netip.MustParseAddr(p.Advertise)
				for _, a := range w.Addresses {
					if a.Prefix.Addr().Is4() == advertised.Is4() {
						addresses = append(addresses, a)
					}
				}
				if len(addresses) == 0 {
					fmt.Fprintln(out, "No assigned address in that IP family. Choose a different public IP.")
					cur = history[len(history)-1]
					history = history[:len(history)-1]
					continue
				}
			}
			for _, a := range addresses {
				items = append(items, a.IP()+" on "+a.Device)
			}
			if p.Mode == "proxy" {
				items = append(items, "All IPv4 and IPv6 interfaces (advanced)")
			}
			def = "1"
		case "proxy":
			title = "Trusted proxy IP"
			if p.Host == "127.0.0.1" {
				def = p.Host
			}
		case "port":
			title = "Choose a panel TCP port"
			for _, n := range []int{8443, 9443, 8080, 10443} {
				if !slices.Contains(w.SSH, n) && !slices.Contains(w.Busy, n) {
					items = append(items, strconv.Itoa(n))
				}
			}
			items = append(items, "Enter another port")
			def = "1"
		case "custom":
			title = "Panel TCP port (1024 to 65535)"
		case "allow":
			title = "Which clients may open the dashboard?"
			if w.Client != "" && (p.Mode == "proxy" || p.Mode == "all" || netip.MustParseAddr(w.Client).Is4() == netip.MustParseAddr(p.Host).Is4()) {
				items = append(items, "This SSH client: "+w.Client)
				values = append(values, w.Client)
			}
			if p.Mode == "lan" {
				for _, a := range lan {
					if a.IP() == p.Host && panel.PrivateNetwork(a.Prefix) && a.Prefix.Bits() < a.Prefix.Addr().BitLen() {
						v := a.Prefix.Masked().String()
						items = append(items, "Local network: "+v)
						values = append(values, v)
						break
					}
				}
			}
			items = append(items, "Enter client IPs or networks", "All clients (unsafe)")
			def = "1"
		case "networks":
			title = "Allowed IPs or CIDRs, separated by commas"
		case "tls":
			title = "Choose a certificate"
			items = []string{"Generate a self-signed certificate on this server", "Import a PEM certificate and private key"}
			def = "1"
		case "cert":
			title = "Certificate chain PEM path"
		case "key":
			title = "Unencrypted private key PEM path"
		case "WAN", "LAN":
			title = "Optional " + cur.step + " interface for a draft in Network > Zones"
			items = []string{"Skip"}
			for _, name := range w.Devices {
				if name != p.WAN {
					items = append(items, name)
				}
			}
			def = "1"
		case "exposure":
			p.Summary(out)
			title = "This listener uses every interface or allows a network outside private ranges. Restrict access to your admin IP and enable 2FA before exposing the panel. Continue?"
			items = []string{"Cancel without saving", "I understand the exposure. Continue to final review"}
			def = "1"
		case "review":
			p.Summary(out)
			title = "Save these settings?"
			items = []string{"Save and continue", "Cancel without saving"}
			def = "2"
		}
		fmt.Fprintln(out, title)
		for i, v := range items {
			suffix := ""
			if def == strconv.Itoa(i+1) {
				suffix = " (recommended)"
				if cur.step == "review" {
					suffix = " (default)"
				}
			}
			fmt.Fprintf(out, "%d) %s%s\n", i+1, v, suffix)
		}
		if def != "" {
			fmt.Fprintf(out, "[%s] ", def)
		} else {
			fmt.Fprint(out, "> ")
		}
		if !scanner.Scan() {
			return Plan{}, ErrCancel
		}
		v := strings.TrimSpace(scanner.Text())
		if v == "" {
			v = def
		}
		if v == "-1" {
			return Plan{}, ErrCancel
		}
		if v == "0" {
			if n := len(history); n > 0 {
				cur = history[n-1]
				history = history[:n-1]
			}
			continue
		}
		n, err := strconv.Atoi(v)
		if v == "" || len(items) > 0 && (err != nil || n < 1 || n > len(items)) {
			fmt.Fprintln(out, "Please enter a listed choice or the requested value.")
			continue
		}
		switch cur.step {
		case "mode":
			p.Mode = []string{"lan", "public", "tunnel", "proxy", "all"}[n-1]
			if n == 1 && len(lan) == 0 || (n == 2 || n == 5) && len(w.Addresses) == 0 {
				fmt.Fprintln(out, "No suitable interface. Try the SSH tunnel.")
				continue
			}
			switch p.Mode {
			case "all":
				p.Host = "::"
				p.Advertise = w.Addresses[0].IP()
				next("port", p)
			case "tunnel":
				p.Host = "127.0.0.1"
				p.Advertise = p.Host
				p.Allow = p.Host
				next("port", p)
			case "public":
				next("public", p)
			default:
				next("bind", p)
			}
		case "public", "manual":
			if cur.step == "public" {
				if n <= len(pub) {
					p.Host = pub[n-1].IP()
					p.Advertise = p.Host
					next("port", p)
					continue
				}
				if n == len(pub)+1 {
					next("manual", p)
					continue
				}
				v, err = w.Lookup()
				if err != nil {
					fmt.Fprintln(out, "Lookup failed. Choose manual entry or go back.")
					continue
				}
				fmt.Fprintln(out, "Outgoing IP:", v, "Verify that it accepts incoming connections.")
			}
			a, err := netip.ParseAddr(v)
			if err != nil || !Public(a) {
				fmt.Fprintln(out, "Use a public IPv4 or IPv6 address.")
				continue
			}
			p.Advertise = a.String()
			for _, x := range w.Addresses {
				if x.IP() == p.Advertise {
					p.Host = x.IP()
					break
				}
			}
			if p.Host != "" {
				next("port", p)
			} else {
				next("bind", p)
			}
		case "bind":
			if p.Mode == "proxy" {
				switch n {
				case 1:
					p.Host = "127.0.0.1"
				case len(items):
					p.Host = "::"
				default:
					p.Host = addresses[n-2].IP()
				}
				p.Advertise = p.Host
				next("proxy", p)
				continue
			}
			p.Host = addresses[n-1].IP()
			if p.Mode == "lan" {
				p.Advertise = p.Host
			}
			next("port", p)
		case "proxy":
			a, e := netip.ParseAddr(v)
			h := netip.MustParseAddr(p.Host)
			if e != nil || a.Zone() != "" || a.Is4In6() || !(a.IsLoopback() || a.IsGlobalUnicast()) || !h.IsUnspecified() && (a.Is4() != h.Is4() || a.IsLoopback() != h.IsLoopback()) {
				fmt.Fprintln(out, "Choose a proxy IP compatible with the listener.")
				continue
			}
			p.Proxy = a.String()
			next("port", p)
		case "port", "custom":
			if cur.step == "port" {
				if n == len(items) {
					next("custom", p)
					continue
				}
				v = items[n-1]
				n, _ = strconv.Atoi(v)
			}
			if !policy.Port(v) || n < 1024 || slices.Contains(w.SSH, n) || w.CheckPort(p.Host, v) != nil {
				fmt.Fprintln(out, "Port unavailable or protected. Choose another port.")
				continue
			}
			p.Port = v
			if p.Mode == "tunnel" {
				next("WAN", p)
			} else {
				next("allow", p)
			}
		case "allow", "networks":
			if cur.step == "allow" {
				if n == len(items)-1 {
					next("networks", p)
					continue
				}
				v = panel.Open
				if n <= len(values) {
					v = values[n-1]
				}
			}
			v = strings.ReplaceAll(v, " ", "")
			list, e := panel.Parse(v)
			if e != nil {
				fmt.Fprintln(out, "Invalid allowlist. Enter IPs or canonical networks.")
				continue
			}
			host := netip.MustParseAddr(p.Host)
			if p.Mode != "proxy" && p.Mode != "all" && !slices.ContainsFunc(list, func(prefix netip.Prefix) bool { return prefix.Addr().Is4() == host.Is4() }) {
				fmt.Fprintln(out, "Allow at least one client in the listener's address family.")
				continue
			}
			if !w.Admin2FA && panel.ExpandsPublicNetworks("", v) {
				fmt.Fprintln(out, "Start with one client IP or a private subnet. Enable 2FA for every admin, then run firewall404-activate --access to allow a public network.")
				continue
			}
			p.Allow = v
			if p.TLS() {
				next("tls", p)
			} else {
				next("WAN", p)
			}
		case "tls":
			if n == 1 {
				next("WAN", p)
			} else {
				next("cert", p)
			}
		case "cert":
			p.Cert = v
			next("key", p)
		case "key":
			p.Key = v
			next("WAN", p)
		case "WAN":
			if n > 1 {
				p.WAN = items[n-1]
			}
			next("LAN", p)
		case "LAN":
			if n > 1 {
				p.LAN = items[n-1]
			}
			if p.Host == "::" || panel.ExpandsPublicNetworks("", p.Allow) {
				next("exposure", p)
			} else {
				next("review", p)
			}
		case "exposure":
			if n != 2 {
				return Plan{}, ErrCancel
			}
			next("review", p)
		case "review":
			if n == 1 {
				return p, nil
			}
			return Plan{}, ErrCancel
		}
	}
}
