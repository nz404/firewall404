//go:build linux

package migration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/identity"
	"firewall404/internal/migration/legacy"
)

// Run only in a new network namespace in an empty VM.
func TestLegacyCutoverVM(t *testing.T) {
	if os.Getenv("FIREWALL404_DISPOSABLE_VM") != "yes" || os.Getenv("FIREWALL404_CUTOVER_VM") != "yes" {
		t.SkipNow()
	}
	nft := func(script string) string {
		t.Helper()
		args := []string{"list", "ruleset"}
		if script != "" {
			args = []string{"-f", "-"}
		}
		c := exec.Command("/usr/sbin/nft", args...)
		c.Stdin = strings.NewReader(script)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		return string(out)
	}
	if os.Geteuid() != 0 || strings.TrimSpace(nft("")) != "" {
		t.Fatal("requires an empty VM network namespace")
	}
	src, out := fixture(t, v1, initial, raw1)
	report, err := Run(src, out)
	must(t, err)
	if report.Enabled != 1 || report.Rules != 2 || report.TwoFactor != 1 || report.Recovery != 1 {
		t.Fatal(report)
	}
	state := filepath.Join(out, "daemon", "rules.json")
	var setup strings.Builder
	fmt.Fprintf(&setup, "add table inet admin_test\nadd table ip %s\n", legacy.Table)
	for _, chain := range []string{"prerouting", "postrouting", "forward", "input"} {
		kind, priority := "filter", "filter"
		if chain == "prerouting" {
			kind, priority = "nat", "dstnat"
		}
		if chain == "postrouting" {
			kind, priority = "nat", "srcnat"
		}
		fmt.Fprintf(&setup, "add chain ip %s %s { type %s hook %s priority %s; policy accept; }\n", legacy.Table, chain, kind, chain, priority)
		fmt.Fprintf(&setup, "add rule ip %s %s counter comment %q\n", legacy.Table, chain, legacy.Marker)
	}
	fmt.Fprintf(&setup, "add rule ip %s prerouting tcp dport 4444 counter redirect to :44 comment %q\n", legacy.Table, legacy.Marker+"-8")
	// An owned iptables-nft slot and a foreign chain in a shared table.
	fmt.Fprintf(&setup, "add table ip filter\nadd chain ip filter INPUT { type filter hook input priority filter; policy accept; }\nadd chain ip filter ADMIN_TEST\nadd chain ip filter %s_A\n", legacy.Chains[3])
	fmt.Fprintf(&setup, "add rule ip filter %s_A counter comment %q\nadd rule ip filter INPUT counter jump %s_A comment %q\n", legacy.Chains[3], legacy.Marker, legacy.Chains[3], legacy.Marker)
	nft(setup.String())
	k := firewall.NewKernel([]int{22, 8080})
	for _, keep := range []bool{false, true} {
		called := false
		err = k.Cutover(state, func(deadline time.Time) bool {
			called = true
			return keep && time.Now().Before(deadline)
		})
		if !called || (err == nil) != keep {
			t.Fatal(keep, err)
		}
		current := nft("")
		if !strings.Contains(current, "admin_test") || !strings.Contains(current, "ADMIN_TEST") ||
			strings.Contains(current, legacy.Marker) == keep || strings.Contains(current, legacy.Chains[3]) == keep ||
			strings.Contains(current, identity.Marker) != keep {
			t.Fatal(current)
		}
	}
}
