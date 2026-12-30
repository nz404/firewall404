package web

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/policy"
)

func TestFeedAddresses(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "::ffff:127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "fd00::1", "100.64.1.2", "192.168.2.1", "2001:db8::1", "64:ff9b::7f00:1"} {
		if publicFeedIP(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
}
func TestFeedFormatsOnline(t *testing.T) {
	if os.Getenv("FW404_CHECK_PUBLIC_FEEDS") != "yes" {
		t.SkipNow()
	}
	for _, s := range policy.Catalog() {
		raw, err := download(t.Context(), s)
		if err != nil {
			t.Errorf("%s %v", s.URL, err)
			continue
		}
		items, _ := policy.ParseFeed(s, raw)
		t.Log(s.URL, len(items))
	}
}

type scheduledClient struct {
	status  firewall.Reply
	updates int
}

func (c *scheduledClient) Call(req firewall.Request) (firewall.Reply, error) {
	if req.Op == "protection/update" {
		c.updates++
		if req.Feed.Data != "" {
			c.status.Protection.Feeds[0].Updated = c.status.Now
		}
	}
	return c.status, nil
}
func TestFeedSchedule(t *testing.T) {
	s := fixture(t).s
	now := s.now()
	s.now = func() time.Time { return now }
	c := &scheduledClient{status: firewall.Reply{Revision: "original", Protection: &firewall.ProtectionReport{Feeds: []firewall.FeedStatus{{Source: policy.Catalog()[0]}}}}}
	s.fw = c
	attempts := 0
	refresh := func(hours int, want int) {
		t.Helper()
		now = now.Add(time.Duration(hours) * time.Hour)
		c.status.Now = now.UnixMilli()
		err := s.refreshFeeds(t.Context(), func(context.Context, policy.Source) (string, error) {
			attempts++
			if attempts == 1 {
				return "", errors.New("network down")
			}
			return "valid", nil
		})
		if err != nil || attempts != want || c.updates != want {
			t.Fatal(err, attempts, c.updates)
		}
	}
	c.status.Pending = "trial"
	refresh(0, 0)
	c.status.Pending = ""
	refresh(0, 1)
	refresh(1, 1)
	refresh(1, 2)
	refresh(5, 2)
	refresh(1, 3)
}
