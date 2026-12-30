//go:build linux

// Command firewall404ctl speaks exactly the web client's structured protocol.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"firewall404/internal/control"
	"firewall404/internal/firewall"
)

func run() error {
	var q firewall.Request
	switch {
	case len(os.Args) == 2 && os.Args[1] == "safe-pause":
		return pause()
	case len(os.Args) == 2 && os.Args[1] == "safe-resume":
		if os.Geteuid() != 0 {
			return fmt.Errorf("root required")
		}
		_, err := (control.Client{}).Call(firewall.Request{Op: "safe/resume"})
		if err == nil {
			fmt.Println("Saved rules restored.")
		}
		return err
	case len(os.Args) == 2 && (os.Args[1] == "status" || os.Args[1] == "counters"):
		q.Op = os.Args[1]
	case len(os.Args) == 1:
		b, err := io.ReadAll(io.LimitReader(os.Stdin, control.MaxRequest+1))
		if err != nil {
			return err
		}
		q, err = control.Decode(b)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("gunakan firewall404ctl status, counters atau JSON dari stdin")
	}
	reply, err := (control.Client{}).Call(q)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(reply)
}
func pause() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root required")
	}
	c := control.Client{}
	r, err := c.Call(firewall.Request{Op: "safe/pause"})
	if err != nil {
		return err
	}
	if r.Proof == "" || !r.Paused {
		return fmt.Errorf("unexpected pause response")
	}
	fmt.Println("Rules paused. Test a new connection now.")
	fmt.Println("1) Keep paused until resume or daemon restart    0) Restore now [0]")
	input := make(chan bool, 1)
	go func() { s := bufio.NewScanner(os.Stdin); input <- s.Scan() && strings.TrimSpace(s.Text()) == "1" }()
	op := "safe/cancel"
	select {
	case keep := <-input:
		if keep {
			op = "safe/keep"
		}
	case <-time.After(time.Until(time.UnixMilli(r.Deadline))):
		return fmt.Errorf("confirmation timed out. Check daemon status for automatic recovery")
	}
	reply, err := c.Call(firewall.Request{Op: op, Next: r.Proof})
	if err != nil {
		return err
	}
	if reply.Paused {
		fmt.Println("Paused. Run firewall404-safe and choose 2 to restore.")
	} else {
		fmt.Println("Saved rules restored.")
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
