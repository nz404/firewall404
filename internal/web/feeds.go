package web

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/policy"
)

// Resolve once and dial the checked address. Never follow redirects, proxy
// environment variables, or localhost and special-purpose destinations.
func publicFeedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, raw := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16"} {
		if netip.MustParsePrefix(raw).Contains(ip) {
			return false
		}
	}
	return true
}
func feedDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, errors.New("invalid feed port")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !publicFeedIP(ip) {
			return nil, errors.New("non-public feed address")
		}
		for _, v := range local {
			p, _ := netip.ParsePrefix(v.String())
			if p.Addr() == ip.Unmap() {
				return nil, errors.New("local feed address")
			}
		}
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	for _, ip := range ips {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
	}
	return nil, errors.New("feed unavailable")
}

func download(ctx context.Context, s policy.Source) (string, error) {
	client := http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{DialContext: feedDial, DisableKeepAlives: true, MaxResponseHeaderBytes: 65536},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Firewall404-feed/1")
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > policy.MaxFeedBytes {
		return "", errors.New("feed HTTP error or oversized response")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, policy.MaxFeedBytes+1))
	if err != nil {
		return "", err
	}
	raw := string(b)
	if _, err = policy.ParseFeed(s, raw); err != nil {
		return "", err
	}
	return raw, nil
}

// One worker per web process. Downloads run without the HTTP or daemon lock.
// Record the attempt before doing I/O to respect upstream limits across restarts.
func (s *Server) RefreshFeeds(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if err := s.refreshFeeds(ctx, download); err != nil && ctx.Err() == nil {
			log.Print("feed refresh: ", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *Server) refreshFeeds(ctx context.Context, fetch func(context.Context, policy.Source) (string, error)) error {
	res, err := s.fw.Call(firewall.Request{Op: "protection"})
	if err != nil || res.Pending != "" || res.Protection == nil {
		return err
	}
	now := s.now().Unix()
	for _, f := range res.Protection.Feeds {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if f.Updated != 0 && now-f.Updated/1000 < 6*3600 {
			continue
		}
		// A previous download may have overlapped a trial or a switch to Off.
		current, err := s.fw.Call(firewall.Request{Op: "status"})
		if err != nil || current.Pending != "" || current.Revision != res.Revision {
			return err
		}
		hash := digest(f.Source.URL)
		r, err := s.db.ExecContext(ctx, `INSERT INTO feed_attempts(key,at) VALUES(?,?)
 ON CONFLICT(key) DO UPDATE SET at=excluded.at WHERE at<=?`, hash, now, now-7200)
		if err != nil {
			return err
		}
		n, err := r.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		data, err := fetch(ctx, f.Source)
		failed := err != nil
		if err != nil {
			log.Print("feed unavailable or invalid: ", hash[:12])
			data = ""
		}
		_, err = s.fw.Call(firewall.Request{Op: "protection/update", Base: res.Revision, Feed: &firewall.FeedUpdate{Source: f.Source, Data: data}})
		if (failed || err != nil) && ctx.Err() == nil {
			queueNotification(s.db, "feed", now)
		}
		if err != nil {
			log.Print("feed retained previous data: ", hash[:12])
		}
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM feed_attempts WHERE at<?", now-86400)
	return err
}
