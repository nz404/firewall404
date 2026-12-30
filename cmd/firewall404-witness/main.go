// Standalone witness for a single pair of Firewall 404 nodes.
package main

import (
	"firewall404/internal/ha"
	"flag"
	"log"
)

func main() {
	link := flag.String("link", "", "dedicated WireGuard device")
	local := flag.String("local", "", "witness tunnel IPv4")
	a := flag.String("a", "", "first node tunnel IPv4")
	b := flag.String("b", "", "second node tunnel IPv4")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected arguments")
	}
	if err := ha.Serve(*link, *local, *a, *b); err != nil {
		log.Fatal(err)
	}
}
