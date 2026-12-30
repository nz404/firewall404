package firewall

import (
	"bytes"
	"context"
	"os"
	"testing"
)

func TestETArchive(t *testing.T) {
	if os.Getenv("FIREWALL404_ET_VM") != "yes" {
		t.SkipNow()
	}
	f, err := os.Open("/tmp/et.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := extractET(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("extracted ET bytes", len(data), "rules", bytes.Count(data, []byte("\n")))
	if err = validateET(context.Background(), t.TempDir(), data); err != nil {
		t.Fatal(err)
	}
}
