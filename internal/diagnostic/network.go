package diagnostic

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Resolve once in the unprivileged panel. Only numeric addresses reach probe tools.
func Resolve(ctx context.Context, q Query) (Query, Result) {
	if !q.Valid() || (q.Tool != "dns" && q.Tool != "ping" && q.Tool != "trace" && q.Tool != "tcp") {
		return q, Result{Status: "invalid"}
	}
	var ips []netip.Addr
	if a, ok := IP(q.Host); ok {
		ips = []netip.Addr{a}
	} else {
		r := net.Resolver{PreferGo: true}
		if q.Server != "" {
			r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(q.Server, "53"))
			}
		}
		var err error
		ips, err = r.LookupNetIP(ctx, "ip"+q.Family, q.Host+".")
		if err != nil || len(ips) == 0 {
			return q, Result{Status: "lookupFailed"}
		}
	}
	if q.Tool == "dns" {
		var b strings.Builder
		for _, a := range ips[:min(len(ips), 32)] {
			fmt.Fprintln(&b, a)
		}
		return q, Result{Status: "ok", Text: b.String()}
	}
	a := ips[0]
	q.Host = a.String()
	if !q.Valid() || a.IsLinkLocalUnicast() || a.IsLoopback() || !a.IsGlobalUnicast() {
		return q, Result{Status: "invalid"}
	}
	if q.Tool == "tcp" {
		conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp"+q.Family, net.JoinHostPort(q.Host, q.Port))
		if err != nil {
			return q, Result{Status: "unreachable"}
		}
		conn.Close()
		return q, Result{Status: "ok", Text: net.JoinHostPort(q.Host, q.Port)}
	}
	return q, Result{}
}
