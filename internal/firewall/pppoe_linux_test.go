package firewall

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"firewall404/internal/network"
	"firewall404/internal/policy"
	"golang.org/x/sys/unix"
)

// Model the systemd unit's two bind mounts without requiring PID 1 in a
// minimal VM. Only the child mount namespace sees the temporary files.
func TestPPPPrivateMounts(t *testing.T) {
	if os.Getenv("FIREWALL404_PPP_CHILD") != "yes" {
		t.Skip("only for the isolated PPP lab")
	}
	runtime.LockOSThread()
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	for src, dst := range map[string]string{os.Getenv("LAB_OPTIONS"): "/etc/ppp", os.Getenv("LAB_RUNTIME"): "/run"} {
		if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat("/etc/ppp/modem"); err == nil {
		pin, ok := takePIN("/etc/ppp")
		if !ok {
			t.Fatal("PIN file")
		}
		t.Fatal("serial PPP", startModem(3, "isp.lab", "*99***1#", pin))
	}
	if _, err := os.Stat("/etc/ppp/pptp-endpoints"); err == nil {
		t.Fatal(RunPPTP())
	}
	if _, err := os.Stat("/etc/ppp/xl2tpd.conf"); err == nil {
		if err := RunL2TP(); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal(unix.Exec("/usr/sbin/pppd", []string{"pppd", "nodetach"}, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}))
}

// Run exclusively in a disposable VM with the ISP in a network namespace.
// The lab substitutes process supervision only. It uses the installed pppd,
// kernel, VLAN, nftables and the daemon's normal preview/apply/confirm path.
func TestPPPoELab(t *testing.T) {
	parent := os.Getenv("FIREWALL404_PPPOE_LAB")
	if parent != "ethlab" && parent != "lab404" {
		t.Skip("requires isolated PPPoE lab")
	}
	runPPPLab(t, parent, "pppoe")
}
func TestL2TPLab(t *testing.T) {
	if os.Getenv("FIREWALL404_L2TP_LAB") != "yes" {
		t.Skip("requires isolated L2TP lab")
	}
	runPPPLab(t, "ethlab", "l2tp")
}
func TestPPTPLab(t *testing.T) {
	if os.Getenv("FIREWALL404_PPTP_LAB") != "yes" {
		t.Skip("requires isolated PPTP lab")
	}
	runPPPLab(t, "ethlab", "pptp")
}
func runPPPLab(t *testing.T, parent, mode string) {
	l2 := mode == "pptp" || mode == "l2tp"
	var closePort func()
	locked := true
	e, j, _, now, _ := fixture(t)
	e.kernel = NewKernel(protected)
	e.proc = "/proc"
	e.current.Zones = &policy.ZoneConfig{Enabled: true, Groups: []policy.Zone{{Name: "WAN", Interfaces: []string{"fwppp0"}}}}
	if l2 {
		e.current.Zones.Groups[0].Interfaces = append(e.current.Zones.Groups[0].Interfaces, parent)
	}
	e.current.Rules = []policy.Rule{}
	j.r = e.current
	m := &e.uplinks.ppp
	m.dir = t.TempDir()
	var cmd *exec.Cmd
	var runtimeDir string
	stop := func() {
		if cmd != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_ = cmd.Wait()
			if closePort != nil {
				closePort()
				closePort = nil
			}
			cmd = nil
			if err := os.RemoveAll(runtimeDir); err != nil {
				t.Fatal(err)
			}
			if l2 {
				time.Sleep(1200 * time.Millisecond)
				if ip, _ := pppAddress("fwppp0"); ip != "" {
					t.Fatal("PPP survived L2TP shutdown")
				}
			}
		}
	}
	defer stop()
	m.service = func(p uplink, start bool) error {
		if !start {
			stop()
			return nil
		}
		file := filepath.Join(m.dir, p.ID, "options")
		st, err := os.Stat(file)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("unsafe secret mode")
		}
		runtimeDir = "/run/firewall404-pppoe-" + p.ID
		if err := os.Mkdir(runtimeDir, 0700); err != nil {
			t.Fatal(err)
		}

		cmd = exec.Command(os.Args[0], "-test.run=^TestPPPPrivateMounts$")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Cloneflags: unix.CLONE_NEWNS}
		cmd.Env = []string{"FIREWALL404_PPP_CHILD=yes", "LAB_OPTIONS=" + filepath.Dir(file), "LAB_RUNTIME=" + runtimeDir}
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if mode == "modem" {
			closePort = modemLab(t, cmd, locked)
			locked = false
		}
		return cmd.Start()
	}
	p := network.Uplink{Device: "fwppp0", Mode: "pppoe", Parent: parent, User: "lab", Service: "labsvc", AC: "labac", MTU: 1492, MRU: 1492, Metric: 100, Default: true, MSS: true}
	if mode == "modem" {
		p.Mode = mode
		p.User = ""
		p.Serial = "/dev/ttyUSB0"
		p.APN = "isp.lab"
		p.Dial = "*99***1#"
		p.Service = ""
		p.AC = ""
	}
	if l2 {
		p.Mode = mode
		p.IPsec = mode == "l2tp" && os.Getenv("FIREWALL404_LAB_IKE") == "yes"
		p.Service = ""
		p.AC = ""
		p.Server = "198.51.100.1"
		p.MTU = 1380
		p.MRU = 1380
	}
	apply := func(action string, p network.Uplink) Request {
		t.Helper()
		snap := e.current.Snapshot
		snap.Revision = strings.Repeat("b", 32)
		if e.current.Revision == snap.Revision {
			snap.Revision = strings.Repeat("c", 32)
		}
		change := &network.UplinkChange{Action: action, Profile: p, AcceptPPTP: mode == "pptp" && action != "disconnect", ReplaceSecret: action == "connect"}
		q := Request{Op: "preview", Base: e.current.Revision, Config: &snap, Network: &network.Change{Uplink: change}}
		r, err := e.Handle(q)
		if err != nil {
			t.Fatal("preview", err)
		}
		q.Network.Proof = r.Proof
		q.Op = "apply"
		if change.ReplaceSecret {
			change.Secret = "lab-pass-404"
			if mode == "modem" {
				change.PIN = "613829"
				change.Secret = ""
			}
			if p.IPsec {
				change.PSK = "sample-lab-secret"
			}
		}
		r, err = e.Handle(q)
		if err != nil || r.Deadline-r.Now != 120000 {
			t.Fatal("apply", err, e.uplinks.events)
		}
		data, _ := json.Marshal([]any{j.r, r, e.uplinkStatus(false)})
		if strings.Contains(string(data), `"pin":"613829"`) || strings.Contains(string(data), "sample-lab-secret") || strings.Contains(string(data), "lab-pass-404") {
			t.Fatal("secret escaped")
		}
		return Request{Op: "confirm", Base: q.Base, Next: snap.Revision}
	}
	check := func() {
		t.Helper()
		for range 80 {
			ip, gw := pppAddress(p.Device)
			if ip == "192.0.2.10/32" && gw == "192.0.2.1" && pppDefault(p) {
				if out, err := exec.Command("/usr/bin/ping", "-I", p.Device, "-c", "1", "-W", "2", gw).CombinedOutput(); err != nil {
					t.Fatal(err, string(out))
				}
				active := j.r.Managed.Uplinks
				if j.r.Trial != nil {
					active = j.r.Trial.Network.Uplink.saved(active)
				}
				if l2 && !l2Pinned(active[0]) {
					t.Fatal("server route followed tunnel")
				}
				if mode != "l2tp" && !m.pidMatches(active[0], strconv.Itoa(cmd.Process.Pid)) {
					t.Fatal("missing PPP PID")
				}
				dns := m.device(active[0]).DNS
				if len(dns) == 0 || dns[0] != "192.0.2.53" {
					t.Fatal("incorrect DNS", dns)
				}
				if _, err := wanRoute(policy.Uplink{Device: p.Device, Source: "192.0.2.10", Gateway: gw}, 404); err != nil {
					t.Fatal(err)
				}
				t.Log("reachable", parent, p.Device, ip, gw)
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("missing PPP address, peer or default route")
	}
	confirm := apply("connect", p)
	check()
	if _, err := e.Handle(confirm); err != nil {
		t.Fatal(err)
	}
	old := j.r.Managed.Uplinks[0].ID
	edit := p
	edit.MTU = 1450
	if l2 {
		edit.MTU = 1350
	}
	edit.DNS = "192.0.2.53"
	apply("reconnect", edit)
	check()
	*now = now.Add(Timeout)
	if err := e.Tick(); err != nil || j.r.Pending != nil || j.r.Managed.Uplinks[0].ID != old {
		t.Fatal("rollback", err)
	}
	check()
	// Simulate a reboot before confirmation. The last confirmed UUID is
	// authoritative. The old boot's transient interface no longer exists.
	apply("disconnect", p)
	j.r.Trial.Boot = "previous-boot"
	if err := e.start(); err != nil || j.r.Pending != nil || j.r.Managed.Uplinks[0].ID != old {
		t.Fatal("reboot recovery", err)
	}
	check()
	confirm = apply("disconnect", p)
	if _, err := e.Handle(confirm); err != nil {
		t.Fatal("disconnect", err)
	}
	if mode == "pptp" {
		// An existing administrator /32 must never be replaced or removed.
		adminRoute := []string{"198.51.100.1/32", "dev", "ethlab", "metric", "77"}
		if err := exec.Command("ip", append([]string{"route", "add"}, adminRoute...)...).Run(); err != nil {
			t.Fatal(err)
		}
		k := e.kernel.(*Kernel)
		probe := j.r.Managed.Uplinks[0]
		if err := l2Pin(k, probe, true); err != occupied {
			t.Fatal("conflicting route was not rejected", err)
		}
		if err := l2Pin(k, probe, false); err != nil {
			t.Fatal(err)
		}
		if err := exec.Command("ip", append([]string{"route", "del"}, adminRoute...)...).Run(); err != nil {
			t.Fatal("foreign route lost", err)
		}
	}
	if mode == "l2tp" {
		// A missing transport SA must never permit a cleartext fallback.
		probe := j.r.Managed.Uplinks[0]
		probe.Profile.IPsec = true
		k := e.kernel.(*Kernel)
		if err := l2Pin(k, probe, true); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := l2Pin(k, probe, false); err != nil {
				t.Error(err)
			}
		}()
		sock, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(probe.Local), Port: probe.port()}, &net.UDPAddr{IP: net.ParseIP(p.Server), Port: 1701})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = sock.Write([]byte("lab-cleartext-probe"))
		sock.Close()
		raw, err := k.Run("", "list", "chain", "inet", "fw404_l2_"+strings.ReplaceAll(probe.ID, "-", ""), "output")
		if err != nil || !strings.Contains(string(raw), "counter packets 1 ") {
			t.Fatal("cleartext probe was not dropped", err)
		}
	}
}
