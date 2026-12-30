package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequiredNotices(t *testing.T) {
	dir := t.TempDir()
	const label = "github.com/pquerna/otp v1.5.0"
	var out bytes.Buffer
	for _, name := range []string{"license", "NOTICE"} {
		if err := collect(&out, label, dir); err == nil {
			t.Fatal("accepted missing", name)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("terms for "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out.Reset()
	if err := collect(&out, label, dir); err != nil || !strings.Contains(out.String(), "terms for NOTICE") || !strings.Contains(out.String(), "terms for license") {
		t.Fatal(err, out.String())
	}
	for _, tc := range []struct {
		label string
		files []string
	}{
		{"Go go1.27.5", []string{"LICENSE", "PATENTS"}},
		{"golang.org/x/sys v0.51.0", []string{"LICENSE", "PATENTS"}},
		{"modernc.org/sqlite v1.64.0", []string{"LICENSE", "LICENSE-SQLITE", "LICENSE-3RD-PARTY.md", "LICENSE-SQLITE_VEC"}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range tc.files {
				if err := collect(&out, tc.label, dir); err == nil {
					t.Fatal("accepted missing", name)
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte("terms for "+name), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := collect(&out, tc.label, dir); err != nil {
				t.Fatal(err)
			}
			last := filepath.Join(dir, tc.files[len(tc.files)-1])
			if err := os.WriteFile(last, []byte(" \n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := collect(&out, tc.label, dir); err == nil {
				t.Fatal("accepted empty notice", last)
			}
		})
	}
}
