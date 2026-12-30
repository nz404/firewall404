package firewall

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"firewall404/internal/policy"
)

//go:embed sensor.yaml
var sensorConfig string

const etURL = "https://rules.emergingthreats.net/open/suricata-8.0.0/emerging.rules.tar.gz"
const suricata = "/usr/bin/suricata"

var highConfidence = regexp.MustCompile(`;\s*metadata:[^;]*\bconfidence High\s*[,;]`)
var signatureID = regexp.MustCompile(`;\s*sid:\s*([0-9]+);`)

func etSID(row string) int {
	m := signatureID.FindStringSubmatch(row)
	if m == nil {
		return 0
	}
	id, _ := strconv.Atoi(m[1])
	return id
}

// Never unpack archive paths. Only active ET Open signatures in the BSD
// SID range enter our fixed profile. No config, plugins or scripts.
func extractET(src io.Reader) ([]byte, error) {
	gz, err := gzip.NewReader(src)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	limit := &io.LimitedReader{R: gz, N: 160 << 20}
	t := tar.NewReader(limit)
	var out bytes.Buffer
	seen := map[int]bool{}
	categories := map[string]bool{}
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch h.Name {
		case "rules/emerging-malware.rules", "rules/emerging-phishing.rules", "rules/emerging-exploit.rules", "rules/emerging-worm.rules", "rules/emerging-coinminer.rules", "rules/emerging-dns.rules", "rules/emerging-current_events.rules", "rules/emerging-scan.rules":
		default:
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, errors.New("unexpected ET archive member")
		}
		sc := bufio.NewScanner(t)
		for sc.Scan() {
			row := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(row, "alert ") {
				continue
			}
			id := etSID(row)
			if id < 2000000 || id > 2799999 {
				continue
			}
			if seen[id] || !strings.HasSuffix(row, ")") || strings.Contains(row, "lua:") || strings.Contains(row, "luajit:") {
				return nil, fmt.Errorf("invalid ET SID %d", id)
			}
			seen[id] = true
			categories[h.Name] = true
			out.WriteString(row + "\n")
			if out.Len() > 48<<20 || len(seen) > 65000 {
				return nil, errors.New("ET profile too large")
			}
		}
		if sc.Err() != nil {
			return nil, sc.Err()
		}
	}
	if _, err := io.Copy(io.Discard, limit); err != nil || limit.N <= 0 || len(seen) < 1000 || len(categories) != 8 {
		return nil, errors.New("incomplete or oversized ET archive")
	}
	return out.Bytes(), nil
}

func downloadET(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", etURL, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > 32<<20 {
		return nil, fmt.Errorf("ET Open HTTP %d or size limit", res.StatusCode)
	}
	return extractET(io.LimitReader(res.Body, 32<<20))
}

func writeSensor(dir string, raw []byte, c *policy.Inspection, inline bool) error {
	var rules, exceptions strings.Builder
	cfg := sensorConfig
	if inline && c.Failure == "open" {
		cfg = strings.Replace(cfg, "fail-open: false", "fail-open: true", 1)
	}
	for _, id := range c.Suppressed {
		fmt.Fprintf(&exceptions, "suppress gen_id 1, sig_id %d\n", id)
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		row := scanner.Text()
		if len(c.Disabled) > 0 && slices.Contains(c.Disabled, etSID(row)) {
			continue
		}
		if inline && highConfidence.MatchString(row) {
			row = "drop " + strings.TrimPrefix(row, "alert ")
		}
		rules.WriteString(row + "\n")
	}
	if scanner.Err() != nil || rules.Len() == 0 {
		return errors.New("invalid or empty ET rules")
	}
	for name, body := range map[string]string{"sensor.yaml": cfg, "active.rules": rules.String(), "exceptions.config": exceptions.String()} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			return err
		}
	}
	return nil
}

func sensorCmd(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, suricata, append([]string{"-c", "sensor.yaml", "--init-errors-fatal"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	return cmd
}

func validateET(ctx context.Context, dir string, data []byte) error {
	tmp, err := os.MkdirTemp(dir, "validate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, inline := range []bool{false, true} {
		if err = writeSensor(tmp, data, &policy.Inspection{}, inline); err != nil {
			return err
		}
		cmd := sensorCmd(ctx, tmp, "-T")
		var output limited
		output.remaining = 8192
		cmd.Stdout = &output
		cmd.Stderr = &output
		if err = cmd.Run(); err != nil {
			return fmt.Errorf("Suricata -T: %w %.450s", err, output.buf.String())
		}
	}
	return nil
}
