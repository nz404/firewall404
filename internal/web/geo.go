package web

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"firewall404/internal/policy"
)

type geoCache struct {
	download sync.Mutex
	month    string
	raw      []byte
	draft    *policy.GeoIP
	sid      string
}

func fetchGeo(ctx context.Context, month string) ([]byte, error) {
	if _, err := time.Parse("2006-01", month); err != nil {
		return nil, err
	}
	url := "https://download.db-ip.com/free/dbip-country-lite-" + month + ".csv.gz"
	c := http.Client{Timeout: 32 * time.Second, Transport: &http.Transport{DialContext: feedDial, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 65536}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	const maxSize = 16 << 20
	if res.StatusCode != 200 || res.ContentLength > maxSize {
		return nil, errors.New("DB-IP HTTP error")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if err != nil || len(b) < 1<<20 || len(b) > maxSize {
		return nil, errors.New("invalid DB-IP download")
	}
	return b, nil
}

// Called with s.mu held, after authentication and closing the DB transaction.
// Downloads never delay confirmation, cancellation or the recovery watchdog.
func (s *Server) prepareGeo(ctx context.Context, a actor, codes string, fetch func(context.Context, string) ([]byte, error)) (any, error) {
	if _, err := policy.GeoCodes(codes); err != nil {
		return nil, bad(err.Error())
	}
	cache := &s.geo
	if !cache.download.TryLock() {
		return nil, fault{409, "DB-IP download already in progress"}
	}
	defer cache.download.Unlock()
	month := s.now().UTC().Format("2006-01")
	s.mu.Unlock()
	g, err := func() (*policy.GeoIP, error) {
		defer s.mu.Lock()
		raw := cache.raw
		if cache.month != month {
			var err error
			raw, err = fetch(ctx, month)
			if err != nil {
				if ctx.Err() == nil {
					queueNotification(s.db, "feed", s.now().Unix())
				}
				return nil, bad("DB-IP unavailable. Existing policy retained")
			}
		}
		g, err := policy.SelectGeo(bytes.NewReader(raw), month, codes)
		if err != nil {
			return nil, bad(err.Error())
		}
		cache.raw = raw
		cache.month = month
		return g, nil
	}()
	if err != nil {
		return nil, err
	}
	g.Admin = a.IP
	cache.draft = g
	cache.sid = a.SID
	meta := *g
	meta.Data = ""
	return meta, nil
}

// Browser drafts carry only the public metadata. Recover the exact validated
// bytes from the current revision or the same administrator's staged selection.
func (s *Server) hydrateGeo(a actor, next, old *policy.GeoIP) error {
	if next == nil {
		return nil
	}
	if next.Data != "" {
		return bad("unexpected GeoIP payload")
	}
	source := old
	if old == nil || next.Digest != old.Digest {
		if s.geo.sid != a.SID {
			return bad("prepare GeoIP data again")
		}
		source = s.geo.draft
	}
	if source == nil || source.Digest != next.Digest || source.Countries != next.Countries || source.Month != next.Month || source.Count != next.Count {
		return bad("prepare GeoIP data again")
	}
	next.Data = source.Data
	next.Admin = source.Admin
	if !next.Equal(old) {
		next.Admin = a.IP
	}
	return nil
}
