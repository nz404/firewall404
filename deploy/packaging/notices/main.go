// Command notices collects redistribution terms from the modules actually
// recorded in the release binaries. It never executes a target binary.
package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"go/version"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

type module struct {
	Path, Version, Sum, Dir string
	Replace                 *module
}

func main() {
	if err := generate(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "package notices:", err)
		os.Exit(1)
	}
}

// wireGuardModules follows the Linux imports used by the tunnel, QR and
// backup features. The main package notices still use the final binaries.
func wireGuardModules() (map[string]module, error) {
	deps := make(map[string]module)
	for _, arch := range []string{"amd64", "arm64"} {
		cmd := exec.Command("go", "list", "-mod=readonly", "-deps", "-json=Module",
			"golang.zx2c4.com/wireguard/wgctrl", "github.com/boombuler/barcode/qr",
			"github.com/vishvananda/netlink", "filippo.io/age")
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
		cmd.Stderr = os.Stderr
		data, err := cmd.Output()
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		for {
			var pkg struct{ Module *module }
			if err := dec.Decode(&pkg); err == io.EOF {
				break
			} else if err != nil {
				return nil, err
			}
			if m := pkg.Module; m != nil {
				if m.Replace != nil || m.Dir == "" || m.Sum == "" || m.Version == "" {
					return nil, fmt.Errorf("unverified module %s", m.Path)
				}
				deps[m.Path] = *m
			}
		}
	}
	if len(deps) == 0 {
		return nil, fmt.Errorf("no WireGuard modules")
	}
	return deps, nil
}

func generate(files []string) error {
	if len(files) == 1 && files[0] == "-wireguard" {
		deps, err := wireGuardModules()
		if err != nil {
			return err
		}
		var out bytes.Buffer
		fmt.Fprintln(&out, "Firewall 404 / WireGuard dependency notices")
		return emit(&out, deps)
	}
	deps := map[string]module{}
	var paths []string
	for _, name := range files {
		info, err := buildinfo.ReadFile(name)
		if err != nil {
			return err
		}
		if !version.IsValid(info.GoVersion) || version.Compare(info.GoVersion, "go1.27.5") < 0 || info.GoVersion != runtime.Version() {
			return fmt.Errorf("unsupported or mismatched Go toolchain %s for %s", info.GoVersion, name)
		}
		for _, d := range info.Deps {
			if d.Replace != nil || d.Sum == "" {
				return fmt.Errorf("unverified module %s", d.Path)
			}
			m := module{Path: d.Path, Version: d.Version, Sum: d.Sum}
			if prev, ok := deps[d.Path]; ok {
				if prev != m {
					return fmt.Errorf("inconsistent module %s", d.Path)
				}
				continue
			}
			paths = append(paths, d.Path)
			deps[d.Path] = m
		}
	}
	if len(paths) == 0 {
		return fmt.Errorf("no release dependencies")
	}
	slices.Sort(paths)
	cmd := exec.Command("go", append([]string{"list", "-mod=readonly", "-m", "-json"}, paths...)...)
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var m module
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			return err
		}
		d := deps[m.Path]
		if m.Replace != nil || m.Dir == "" || m.Version != d.Version || m.Sum != d.Sum {
			return fmt.Errorf("module metadata mismatch for %s", m.Path)
		}
		deps[m.Path] = m
	}
	var out bytes.Buffer
	fmt.Fprintln(&out, "Firewall 404 third-party licenses and notices")
	if err := collect(&out, "Go "+runtime.Version(), runtime.GOROOT()); err != nil {
		return err
	}
	// Go vendors additional libraries in the standard library.
	for _, name := range []string{"crypto", "net", "sys", "text"} {
		rel := "src/vendor/golang.org/x/" + name
		if err := collect(&out, rel, filepath.Join(runtime.GOROOT(), rel)); err != nil {
			return err
		}
	}
	return emit(&out, deps)
}

func emit(out *bytes.Buffer, deps map[string]module) error {
	for _, path := range slices.Sorted(maps.Keys(deps)) {
		m := deps[path]
		if err := collect(out, m.Path+" "+m.Version, m.Dir); err != nil {
			return err
		}
	}
	_, err := os.Stdout.Write(out.Bytes())
	return err
}

func collect(out *bytes.Buffer, label, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	found := map[string]bool{}
	for _, entry := range entries {
		name := strings.ToUpper(entry.Name())
		switch {
		case name == "LICENSE", name == "LICENSE.MD", name == "LICENSE.TXT", name == "COPYING":
			found["LICENSE"] = true
		case strings.HasPrefix(name, "LICENSE-"), name == "NOTICE", name == "NOTICE.TXT", name == "PATENTS", name == "COPYRIGHT":
		default:
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return fmt.Errorf("empty %s for %s", name, label)
		}
		found[name] = true
		fmt.Fprintf(out, "\n===== %s / %s =====\n\n%s\n", label, entry.Name(), data)
	}
	required := []string{"LICENSE"}
	switch strings.Fields(label)[0] {
	case "Go", "golang.org/x/crypto", "golang.org/x/net", "golang.org/x/sync", "golang.org/x/sys",
		"src/vendor/golang.org/x/crypto", "src/vendor/golang.org/x/net", "src/vendor/golang.org/x/sys", "src/vendor/golang.org/x/text":
		required = append(required, "PATENTS")
	case "github.com/pquerna/otp":
		required = append(required, "NOTICE")
	case "modernc.org/sqlite":
		required = append(required, "LICENSE-3RD-PARTY.MD", "LICENSE-SQLITE", "LICENSE-SQLITE_VEC")
	case "modernc.org/libc":
		required = append(required, "LICENSE-3RD-PARTY.MD")
	case "modernc.org/memory":
		required = append(required, "LICENSE-GO", "LICENSE-MMAP-GO")
	}
	for _, name := range required {
		if !found[name] {
			return fmt.Errorf("%s missing %s", label, name)
		}
	}
	return nil
}
