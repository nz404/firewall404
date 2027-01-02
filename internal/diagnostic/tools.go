package diagnostic

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"firewall404/internal/dashboard"
	"firewall404/internal/identity"
)

const MaxOutput = 64 << 10

type bounded struct {
	strings.Builder
	full bool
}

func (w *bounded) Write(p []byte) (int, error) {
	if len(p) > MaxOutput-w.Len() {
		n, _ := w.Builder.Write(p[:MaxOutput-w.Len()])
		w.full = true
		return n, io.ErrShortWrite
	}
	return w.Builder.Write(p)
}

func command(ctx context.Context, path string, args ...string) Result {
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return Result{Status: "unsupported"}
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.WaitDelay = 250 * time.Millisecond
	var b bounded
	cmd.Stdout = &b
	err := cmd.Run()
	res := Result{Status: "ok", Text: strings.ToValidUTF8(b.String(), "")}
	switch {
	case b.full:
		res.Status = "limited"
	case ctx.Err() != nil:
		res.Status = "timeout"
	case err != nil:
		res.Status = "failed"
	}
	return res
}

func ip(ctx context.Context, args ...string) Result {
	r := command(ctx, "/usr/sbin/ip", args...)
	if r.Status == "unsupported" {
		r = command(ctx, "/usr/bin/ip", args...)
	}
	if r.Status == "unsupported" {
		return command(ctx, "/sbin/ip", args...)
	}
	return r
}

func probe(ctx context.Context, q Query) Result {
	a, ok := IP(q.Host)
	if !ok || !a.IsGlobalUnicast() {
		return Result{Status: "invalid"}
	}
	binary := "/usr/bin/ping"
	args := []string{"-" + q.Family, "-n", "-c", "3", "-W", "1", "-w", "5"}
	flag := "-I"
	if q.Tool == "trace" {
		binary = "/usr/bin/traceroute"
		args = []string{"-" + q.Family, "-n", "-q", "1", "-m", "16", "-w", "1"}
		flag = "-i"
	}
	if q.Device != "" {
		if _, err := net.InterfaceByName(q.Device); err != nil {
			return Result{Status: "invalid"}
		}
		args = append(args, flag, q.Device)
	}
	return command(ctx, binary, append(args, a.String())...)
}

func unit(name string) string {
	if name == "web" {
		return identity.WebUnit
	}
	return identity.DaemonUnit
}

func journal(ctx context.Context, q Query) Result {
	r := command(ctx, "/usr/bin/journalctl", "--no-pager", "--quiet", "--boot", "--output=short-iso", "--unit", unit(q.Unit), "--lines", strconv.Itoa(q.Lines))
	var lines []string
	for _, s := range strings.Split(r.Text, "\n") {
		if s != "" && strings.Contains(strings.ToLower(s), strings.ToLower(q.Filter)) {
			lines = append(lines, s)
			if len(lines) == q.Lines {
				break
			}
		}
	}
	r.Text = strings.Join(lines, "\n")
	return r
}

func gateway(ctx context.Context) string {
	status := "failed"
	for _, family := range []string{"4", "6"} {
		var rows []struct{ Gateway, Dev string }
		r := ip(ctx, "-j", "-"+family, "route", "show", "default")
		if r.Status != "ok" {
			status = r.Status
			continue
		}
		if json.Unmarshal([]byte(r.Text), &rows) != nil {
			continue
		}
		for _, row := range rows {
			q := Query{Tool: "ping", Host: row.Gateway, Device: row.Dev, Family: family}
			if !q.Valid() {
				status = "unknown"
				continue
			}
			// The kernel may supply a link-local IPv6 next hop. Always bind its device.
			a, ok := IP(row.Gateway)
			if !ok || !device.MatchString(row.Dev) || a.IsLoopback() {
				continue
			}
			return command(ctx, "/usr/bin/ping", "-"+family, "-n", "-I", row.Dev, "-c", "1", "-W", "1", "-w", "2", a.String()).Status
		}
	}
	return status
}

func resources(u *dashboard.Usage) string {
	if u == nil || u.Total == 0 {
		return "unknown"
	}
	if float64(u.Used)/float64(u.Total) >= 0.9 {
		return "high"
	}
	return "ok"
}

func health(ctx context.Context, checks map[string]string) map[string]int {
	m := new(dashboard.Monitor).Read(time.Now())
	usage := map[string]int{}
	for name, u := range map[string]*dashboard.Usage{"disk": m.Disk, "ram": m.Memory} {
		checks[name] = resources(u)
		if u != nil && u.Total > 0 && u.Used <= u.Total {
			usage[name] = int(100 * float64(u.Used) / float64(u.Total))
		}
	}
	checks["gateway"] = gateway(ctx)
	clock := command(ctx, "/usr/bin/timedatectl", "show", "--property=NTPSynchronized", "--value")
	checks["clock"] = clock.Status
	if clock.Status == "ok" && strings.TrimSpace(clock.Text) != "yes" {
		checks["clock"] = "unsynced"
	}
	dns, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, err := net.DefaultResolver.LookupNetIP(dns, "ip", "example.org.")
	cancel()
	checks["dnsLookup"] = "ok"
	if err != nil {
		checks["dnsLookup"] = "failed"
	}
	checks["internet"] = "failed"
	for _, dst := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"} {
		conn, e := (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext(ctx, "tcp", dst)
		if e == nil {
			conn.Close()
			checks["internet"] = "ok"
			break
		}
	}
	return usage
}

// A support report is built from a closed vocabulary. Never export logs,
// commands, environment variables, rules, addresses or arbitrary error strings.
func Report(checks map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Firewall 404 %s\nUTC %s\n", identity.Version(), time.Now().UTC().Format(time.RFC3339))
	for _, k := range []string{"gateway", "dnsLookup", "internet", "disk", "ram", "clock", "web", "daemon", "dns", "routing", "ha", "inspection"} {
		v := checks[k]
		switch v {
		case "ok", "failed", "unknown", "timeout", "unsupported", "high", "unsynced", "off", "limited":
		default:
			v = "unknown"
		}
		fmt.Fprintf(&b, "%s: %s\n", k, v)
	}
	return b.String()
}

func Services(ctx context.Context, q Query, checks map[string]string) Result {
	r := Result{Status: "ok", Checks: checks}
	for _, name := range []string{"web", "daemon"} {
		checks[name] = command(ctx, "/usr/bin/systemctl", "is-active", "--quiet", unit(name)).Status
	}
	if q.Tool == "health" || q.Tool == "report" {
		r.Usage = health(ctx, checks)
	}
	if ctx.Err() != nil {
		return Result{Status: "timeout"}
	}
	if q.Tool == "report" {
		return Result{Status: "ok", Text: Report(checks)}
	}
	r.Text = time.Now().UTC().Format(time.RFC3339)
	return r
}

func Restart(ctx context.Context, name string) Result {
	if name != "web" && name != "daemon" {
		return Result{Status: "invalid"}
	}
	// Match the packaged unit paths accepted by the activation wizard.
	info := command(ctx, "/usr/bin/systemctl", "show", "--property=FragmentPath", "--value", unit(name))
	if info.Status != "ok" {
		return Result{Status: info.Status}
	}
	path := strings.TrimSpace(info.Text)
	if path != "/usr/lib/systemd/system/"+unit(name) && path != "/lib/systemd/system/"+unit(name) {
		return Result{Status: "unsupported"}
	}
	return command(ctx, "/usr/bin/systemctl", "--no-block", "restart", unit(name))
}

func Read(ctx context.Context, q Query) Result {
	if !q.Valid() {
		return Result{Status: "invalid"}
	}
	switch q.Tool {
	case "ping", "trace":
		return probe(ctx, q)
	case "log":
		return journal(ctx, q)
	case "rules":
		// Omit set elements so a large dynamic blocklist cannot crowd out rules.
		return command(ctx, "/usr/sbin/nft", "-t", "-a", "-n", "list", "ruleset")
	case "routes", "neighbors":
		var b strings.Builder
		status := "ok"
		for _, family := range []string{"4", "6"} {
			args := []string{"-" + family, "route", "show", "table", "all"}
			if q.Tool == "neighbors" {
				args = []string{"-" + family, "neigh", "show"}
			}
			r := ip(ctx, args...)
			if r.Status != "ok" {
				status = r.Status
			}
			fmt.Fprintf(&b, "IPv%s\n%s\n", family, r.Text)
		}
		if b.Len() > MaxOutput {
			return Result{Status: "limited", Text: strings.ToValidUTF8(b.String()[:MaxOutput], "")}
		}
		return Result{Status: status, Text: b.String()}
	case "listen":
		r := command(ctx, "/usr/bin/ss", "-H", "-lntu")
		if r.Status == "unsupported" {
			return command(ctx, "/usr/sbin/ss", "-H", "-lntu")
		}
		return r
	}
	return Result{Status: "unsupported"}
}
