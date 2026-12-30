//go:build linux

package migration

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveFailure(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned fixture required")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "archive")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	files := []oldFile{}
	for _, name := range []string{"web.service", "watch.service"} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		files = append(files, oldFile{path, []byte("fixture"), name, true, true})
	}
	var calls []string
	fail := true
	run := func(args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		if fail && args[0] == "daemon-reload" {
			fail = false
			return "", errors.New("simulated failure")
		}
		return "", nil
	}
	if archiveUnits(files, dir, run, func() error { return nil }) == nil {
		t.Fatal("lost failure")
	}
	for _, file := range files {
		b, err := os.ReadFile(file.path)
		if err != nil || string(b) != "fixture" {
			t.Fatal(file.path)
		}
	}
	if !strings.HasSuffix(strings.Join(calls, ","), "start watch.service,start web.service") {
		t.Fatal(calls)
	}
}
