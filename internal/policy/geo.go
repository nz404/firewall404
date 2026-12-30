package policy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Only selected ranges travel with a revision. This keeps rollback, startup
// and encrypted restore independent of the network and the upstream release.
type GeoIP struct {
	Countries string `json:"countries"`
	Direction string `json:"direction"`
	Zone      string `json:"zone"`
	Admin     string `json:"admin"`
	Month     string `json:"month"`
	Count     int    `json:"count"`
	Digest    string `json:"digest"`
	Data      string `json:"data,omitempty"`
}

func (z *ZoneConfig) Geo() *GeoIP {
	if z == nil {
		return nil
	}
	return z.GeoIP
}
func (g *GeoIP) Equal(other *GeoIP) bool {
	return g == other || g != nil && other != nil && *g == *other
}

const MaxGeoRanges = 150000
const MaxGeoBytes = 2 << 20

var badGeo = errors.New("invalid or incomplete DB-IP country data")

func countryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}
func GeoCodes(s string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, c := range strings.Split(s, ",") {
		if !countryCode(c) || c == "ZZ" || out[c] || len(out) >= 32 {
			return nil, errors.New("use 1-32 distinct two-letter country codes")
		}
		out[c] = true
	}
	return out, nil
}
func (g *GeoIP) Validate(z *ZoneConfig) error {
	if g == nil {
		return nil
	}
	if !z.Enabled || !slices.ContainsFunc(z.Groups, func(v Zone) bool { return v.Name == g.Zone }) || g.Direction != "in" && g.Direction != "out" {
		return errors.New("GeoIP requires an active zone and direction")
	}
	ip, err := netip.ParseAddr(g.Admin)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("invalid GeoIP administrator address")
	}
	if _, err = time.Parse("2006-01", g.Month); err != nil {
		return badGeo
	}
	if _, err = GeoCodes(g.Countries); err != nil {
		return err
	}
	if g.Count < 1 || g.Count > MaxGeoRanges || len(g.Data) == 0 || len(g.Data) > MaxGeoBytes || g.Digest != g.digest() {
		return badGeo
	}
	return nil
}
func (g *GeoIP) digest() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(g.Month+" "+g.Countries+" "+g.Data)))
}

// DB-IP Lite CSV contains a complete partition of each address family.
// Verify continuity even across unselected countries and consume gzip to EOF.
func SelectGeo(r io.Reader, month, countries string) (*GeoIP, error) {
	codes, err := GeoCodes(countries)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, badGeo
	}
	defer gz.Close()
	limit := &io.LimitedReader{R: gz, N: 96 << 20}
	rows := csv.NewReader(limit)
	rows.FieldsPerRecord = 3
	rows.ReuseRecord = true
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	next := netip.IPv4Unspecified()
	seen := map[string]bool{}
	count := 0
	for n := 0; ; n++ {
		row, err := rows.Read()
		if err == io.EOF {
			break
		}
		if err != nil || n >= 1500000 || !countryCode(row[2]) {
			return nil, badGeo
		}
		a, ea := netip.ParseAddr(row[0])
		b, eb := netip.ParseAddr(row[1])
		if ea != nil || eb != nil || a != next || a.BitLen() != b.BitLen() || a.Compare(b) > 0 || b.Zone() != "" {
			return nil, badGeo
		}
		next = b.Next()
		if b.Is4() && !next.IsValid() {
			next = netip.IPv6Unspecified()
		}
		if !codes[row[2]] {
			continue
		}
		seen[row[2]] = true
		count++
		if count > MaxGeoRanges {
			return nil, errors.New("too many GeoIP ranges. Select fewer countries")
		}
		fmt.Fprintf(writer, "%s,%s,%s\n", a, b, row[2])
	}
	if limit.N == 0 || next.IsValid() || writer.Close() != nil {
		return nil, badGeo
	}
	if len(seen) != len(codes) {
		return nil, errors.New("country code unavailable in DB-IP")
	}
	g := &GeoIP{Month: month, Countries: countries, Count: count, Data: base64.StdEncoding.EncodeToString(out.Bytes())}
	if len(g.Data) > MaxGeoBytes {
		return nil, errors.New("GeoIP data too large. Select fewer countries")
	}
	g.Digest = g.digest()
	return g, nil
}

// Parse again in the privileged daemon. Render only canonical IP literals.
func (g *GeoIP) Ranges() ([]string, error) {
	codes, err := GeoCodes(g.Countries)
	if err != nil {
		return nil, err
	}
	if len(g.Data) > MaxGeoBytes || g.Digest != g.digest() {
		return nil, badGeo
	}
	raw, err := base64.StdEncoding.DecodeString(g.Data)
	if err != nil {
		return nil, badGeo
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, badGeo
	}
	defer gz.Close()
	limit := &io.LimitedReader{R: gz, N: 16 << 20}
	scanner := bufio.NewScanner(limit)
	var entries []string
	var last netip.Addr
	seen := map[string]bool{}
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), ",")
		if len(parts) != 3 || !codes[parts[2]] || len(entries) >= MaxGeoRanges {
			return nil, badGeo
		}
		a, ea := netip.ParseAddr(parts[0])
		b, eb := netip.ParseAddr(parts[1])
		if ea != nil || eb != nil || a.Zone() != "" || b.Zone() != "" || a.Is4In6() || b.Is4In6() || a.BitLen() != b.BitLen() || a.Compare(b) > 0 || last.Compare(a) >= 0 {
			return nil, badGeo
		}
		last = b
		seen[parts[2]] = true
		v := a.String()
		if a != b {
			v += "-" + b.String()
		}
		entries = append(entries, v)
	}
	if scanner.Err() != nil || limit.N == 0 || len(entries) != g.Count || len(seen) != len(codes) {
		return nil, badGeo
	}
	return entries, nil
}
