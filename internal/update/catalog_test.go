package update

import (
	"slices"
	"strings"
	"testing"
)

func TestAllowed(t *testing.T) {
	for _, v := range []string{"2.0.2", "2.1.1", "2.01.2", "v2.1.2", "3.0.0", "2.1.3-beta", "2.1.3\n", "../2.1.0", "2.1.0; id", "--help", "2.1.9999999999999999999999"} {
		if Allowed("2.1.1", v) {
			t.Fatal(v)
		}
	}
	if !Allowed("2.1.1", "2.1.0") || !Allowed("2.1.1", "2.1.10") || Allowed("2.2.0", "2.1.1") {
		t.Fatal("compatibility policy")
	}
}

func TestUpdate220(t *testing.T) {
	for _, target := range []string{"2.1.0", "2.1.1", "2.1.999", "2.2.0", "2.2.1-rc1", "3.0.0"} {
		if Allowed("2.2.0", target) {
			t.Fatal("unexpected target", target)
		}
	}
	if !Allowed("2.2.0", "2.2.1") || !Allowed("2.2.10", "2.2.0") || Allowed("2.2.10", "2.1.1") {
		t.Fatal("2.2 compatibility policy")
	}
}

func TestCatalog(t *testing.T) {
	row := func(v string) string {
		return `{"tag_name":"v` + v + `","assets":[{"name":"` + Asset(v, "deb") + `"},{"name":"SHA256SUMS"},{"name":"SHA256SUMS.asc"},{"name":"firewall404.asc"}]}`
	}
	data := []string{row("2.1.0"), row("2.1.2"), row("2.1.10"), row("2.1.2"), row("2.1.1"), row("2.0.2"),
		strings.Replace(row("2.1.3"), "SHA256SUMS.asc", "missing", 1),
		strings.Replace(row("2.1.4"), "{", `{"prerelease":true,`, 1),
		strings.Replace(row("2.1.5"), "{", `{"draft":true,`, 1)}
	raw := []byte("[" + strings.Join(data, ",") + "]")
	got, err := candidates(raw, "2.1.1", "deb")
	if err != nil || !slices.Equal(got, []string{"2.1.10", "2.1.2", "2.1.0"}) {
		t.Fatal(got, err)
	}
	if wrong, _ := candidates(raw, "2.1.1", "rpm"); len(wrong) > 0 {
		t.Fatal(wrong)
	}
	if _, err = candidates([]byte("null"), "2.1.1", "deb"); err == nil {
		t.Fatal("invalid catalog")
	}
}
