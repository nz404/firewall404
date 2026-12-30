package dashboard

import (
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLinuxSamples(t *testing.T) {
	var m Monitor
	s := m.Read(time.Now())
	if s.Memory == nil || s.Memory.Total == 0 || s.Memory.Used > s.Memory.Total || s.Uptime == nil || len(s.Links) == 0 || m.cpu.Total == 0 {
		t.Fatal("missing host metrics", s)
	}
	t.Log("memory", *s.Memory, "uptime", *s.Uptime, "interfaces", len(s.Links))
}

func TestRootFilesystem(t *testing.T) {
	var st unix.Statfs_t
	if err := unix.Statfs("/", &st); err != nil {
		t.Fatal(err)
	}
	d := disk()
	if st.Blocks == 0 {
		if d != nil {
			t.Fatal(d)
		}
		t.Log("no reported capacity")
		return
	}
	if d == nil || d.Total != st.Blocks*uint64(st.Bsize) || d.Used > d.Total {
		t.Fatal(d)
	}
	t.Log("root filesystem", d.Used, "of", d.Total, "bytes")
}

func TestMalformedFlows(t *testing.T) {
	for _, size := range []uint16{0, 1, 3, 4, 5, 65535} {
		raw := []byte{unix.AF_INET, 0, 0, 0, 0, 0, 0, 0, 0}
		binary.NativeEndian.PutUint16(raw[4:], size)
		binary.NativeEndian.PutUint16(raw[6:], 1)
		for i := 0; i <= len(raw); i++ {
			if row, ok := decodeFlow(raw[:i]); ok {
				t.Fatal("bad tuple", row)
			}
		}
	}
}
