package main

import (
	"slices"
	"testing"
)

func TestPackageArguments(t *testing.T) {
	for _, down := range []bool{false, true} {
		a := transaction("deb", "/pkg.deb", down)
		if slices.Contains(a, "--allow-downgrades") != down || !slices.Contains(a, "--no-remove") || a[len(a)-1] != "/pkg.deb" {
			t.Fatal(a)
		}
		r := transaction("rpm", "/pkg.rpm", down)
		if slices.Contains(r, "downgrade") != down || slices.Contains(r, "upgrade") == down || r[len(r)-1] != "/pkg.rpm" {
			t.Fatal(r)
		}
	}
}
