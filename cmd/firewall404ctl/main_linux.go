//go:build linux

// Command firewall404ctl speaks exactly the web client's structured protocol.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"firewall404/internal/control"
	"firewall404/internal/firewall"
)

func run() error {
	var q firewall.Request
	switch {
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
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
