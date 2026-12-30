package web

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"firewall404/internal/firewall"
)

// Run with the web service stopped and its database lock held. Only the
// service account reads SQLite. The privileged daemon validates the same
// structured preview and transaction as an ordinary panel restore.
func (s *Server) ConsoleRestore(full bool, in io.Reader, out io.Writer) error {
	st, _, err := s.current()
	if err != nil {
		return err
	}
	if st.Pending != "" || st.Paused {
		return errors.New("resolve the pending change or resume rules first")
	}
	scanner := bufio.NewScanner(in)
	a := actor{Name: "console", IP: "local", Role: "admin", SID: token(32)}
	op := "rollback"
	q := change{Revision: st.Revision}
	if full {
		var raw []byte
		var id int64
		var at string
		err = s.db.QueryRow("SELECT id,at,data FROM configuration_history ORDER BY id DESC LIMIT 1 OFFSET 1").Scan(&id, &at, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("no previous history snapshot. Try the previous firewall policy")
		}
		if err != nil {
			return err
		}
		var prev archive
		if json.Unmarshal(raw, &prev) != nil || prev.Version != 6 || len(prev.WGKeys) > 0 {
			return errors.New("invalid history snapshot")
		}
		if prev.Forward4 != st.Managed.IPv4 || prev.Forward6 != st.Managed.IPv6 {
			return errors.New("forwarding flags differ. Review them in the panel or use firewall policy recovery")
		}
		fmt.Fprintf(out, "History entry %d (%q), %d rules, %d aliases. Restores managed networking, allowlist and account policy.\n", id, at, len(prev.Rules), len(prev.Aliases))
		if prev.Network != nil {
			fmt.Fprintln(out, "Enter your dashboard client IP to check the restored allowlist. Use 127.0.0.1 for an SSH tunnel.")
			if !scanner.Scan() {
				return errors.New("cancelled")
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(scanner.Text()))
			if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
				return errors.New("invalid client address")
			}
			a.IP = addr.Unmap().String()
		}
		q = change{Revision: st.Revision, Version: 6, Rules: prev.Rules, Aliases: prev.Aliases, Backend: prev.Backend, Zones: prev.Zones, Policy: &prev.Policy, Network: prev.Network}
		op = "restore"
	}
	result, err := s.network(a, op+"/preview", q)
	if err != nil {
		return err
	}
	preview := result.(object)
	script, _ := preview["script"].(string)
	if len(script) > 256<<10 {
		return errors.New("preview too large for console. Review in the panel")
	}
	fmt.Fprintln(out, "Proposed changes")
	for _, line := range strings.Split(script, "\n") {
		fmt.Fprintf(out, "%q\n", line)
	}
	q.ZoneProof, _ = preview["zoneProof"].(string)
	if q.Network != nil {
		q.Network.Proof, _ = preview["proof"].(string)
	}
	fmt.Fprintln(out, "1) Apply for 120 seconds   0) Cancel [0]")
	if !scanner.Scan() || strings.TrimSpace(scanner.Text()) != "1" {
		return errors.New("cancelled before apply")
	}
	result, err = s.network(a, op, q)
	if err != nil {
		return err
	}
	applied := result.(object)
	next := applied["revision"].(string)
	fmt.Fprintln(out, "Test a NEW SSH connection now. The web panel restarts after this step.")
	fmt.Fprintln(out, "1) Keep this configuration   0) Roll back [0]")
	choice := make(chan bool, 1)
	go func() { choice <- scanner.Scan() && strings.TrimSpace(scanner.Text()) == "1" }()
	decision := "cancel"
	select {
	case ok := <-choice:
		if ok {
			decision = "confirm"
		}
	case <-time.After(firewall.Timeout):
	}
	if _, err = s.network(a, decision, change{Revision: next}); err != nil {
		return err
	}
	if decision == "confirm" {
		fmt.Fprintln(out, "Configuration confirmed.")
	} else {
		fmt.Fprintln(out, "Changes rolled back.")
	}
	return nil
}
