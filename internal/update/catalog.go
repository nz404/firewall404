// Package update limits software changes to published native packages.
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

const Socket = "/run/firewall404-update.sock"
const Releases = "https://github.com/nz404/firewall404/releases/download/v"

var stable = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func Compare(a, b string) int {
	var x, y [3]int
	fmt.Sscanf(a, "%d.%d.%d", &x[0], &x[1], &x[2])
	fmt.Sscanf(b, "%d.%d.%d", &y[0], &y[1], &y[2])
	return slices.Compare(x[:], y[:])
}

// Downgrades need an explicit compatibility review for each schema family.
func Allowed(current, target string) bool {
	if !stable.MatchString(current) || !stable.MatchString(target) || target == current {
		return false
	}
	if Compare(target, current) > 0 {
		return strings.HasPrefix(target, "2.")
	}
	for _, series := range []string{"2.1.", "2.2."} {
		if strings.HasPrefix(current, series) && strings.HasPrefix(target, series) {
			return true
		}
	}
	return false
}

func Format() string {
	if _, err := os.Stat("/etc/debian_version"); err == nil {
		return "deb"
	}
	return "rpm"
}
func Asset(v, format string) string {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return ""
	}
	if format == "deb" {
		return "firewall404_" + v + "-1_" + runtime.GOARCH + ".deb"
	}
	return "firewall404-" + v + "-1." + map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH] + ".rpm"
}

func Fetch(ctx context.Context, url string, w io.Writer, limit int64) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Firewall404-updater")
	c := http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		h := r.URL.Hostname()
		if len(via) > 4 || r.URL.Scheme != "https" || r.URL.User != nil || r.URL.Port() != "" || !(h == "github.com" || h == "release-assets.githubusercontent.com" || h == "objects.githubusercontent.com") {
			return errors.New("unexpected release redirect")
		}
		return nil
	}}
	res, err := c.Do(req)
	if err != nil {
		return errors.New("release server unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("release server HTTP %d", res.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(res.Body, limit+1))
	if err != nil || n < 1 || n > limit {
		return errors.New("invalid release download")
	}
	return nil
}

func List(ctx context.Context, current string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var buf strings.Builder
	err := Fetch(ctx, "https://api.github.com/repos/nz404/firewall404/releases?per_page=100", &buf, 4<<20)
	if err != nil {
		return nil, err
	}
	return candidates([]byte(buf.String()), current, Format())
}
func candidates(raw []byte, current, format string) ([]string, error) {
	var rows []struct {
		Tag               string `json:"tag_name"`
		Draft, Prerelease bool
		Assets            []struct{ Name string }
	}
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return nil, errors.New("invalid release catalog")
	}
	out := []string{}
	for _, r := range rows {
		v, ok := strings.CutPrefix(r.Tag, "v")
		if !ok || r.Draft || r.Prerelease || !Allowed(current, v) {
			continue
		}
		names := map[string]bool{}
		for _, a := range r.Assets {
			names[a.Name] = true
		}
		asset := Asset(v, format)
		if asset != "" && names[asset] && names["SHA256SUMS"] && names["SHA256SUMS.asc"] && names["firewall404.asc"] {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return Compare(b, a) })
	return slices.Compact(out), nil
}
