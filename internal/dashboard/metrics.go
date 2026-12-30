// Package dashboard collects small, read-only samples on demand.
package dashboard

import (
	"bufio"
	"cmp"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Usage struct {
	Used  uint64 `json:"used"`
	Total uint64 `json:"total"`
}

type Link struct {
	Name string `json:"name"`
	RX   uint64 `json:"rx"`
	TX   uint64 `json:"tx"`
	// Bits per second. Nil until two consecutive samples exist.
	In  *float64 `json:"in"`
	Out *float64 `json:"out"`
}

type Metrics struct {
	Time    int64    `json:"time"`
	CPU     *float64 `json:"cpu"`
	Memory  *Usage   `json:"memory"`
	Disk    *Usage   `json:"disk"`
	Uptime  *uint64  `json:"uptime"`
	Links   []Link   `json:"links"`
	Limited bool     `json:"limited"`
	LiveLog bool     `json:"liveLog"`
}

// The web server serializes access. Only retain the last sample, shared by
// sessions. There are no background reads while the dashboard is closed.
type Monitor struct {
	at   time.Time
	cpu  Usage
	last Metrics
}

func lines(path string, limit int64, visit func(string) bool) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	scanner := bufio.NewScanner(io.LimitReader(f, limit))
	for scanner.Scan() && visit(scanner.Text()) {
	}
}

func cpuTime(line string) Usage {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return Usage{}
	}
	var cpu Usage
	// guest and guest_nice are already accounted for in user and nice.
	for i, v := range fields[1:min(len(fields), 9)] {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return Usage{}
		}
		cpu.Total += n
		if i != 3 && i != 4 {
			cpu.Used += n
		}
	}
	return cpu
}

func memory() *Usage {
	var total, available uint64
	var have bool
	lines("/proc/meminfo", 16384, func(line string) bool {
		f := strings.Fields(line)
		if len(f) == 3 && f[2] == "kB" {
			n, err := strconv.ParseUint(f[1], 10, 64)
			if err == nil {
				switch f[0] {
				case "MemTotal:":
					total = n
				case "MemAvailable:":
					available = n
					have = true
				}
			}
		}
		return !have || total == 0
	})
	if !have || total == 0 || available > total {
		return nil
	}
	return &Usage{(total - available) * 1024, total * 1024}
}

func parseLink(line string) (Link, bool) {
	i := strings.LastIndexByte(line, ':')
	if i < 1 {
		return Link{}, false
	}
	name := strings.TrimSpace(line[:i])
	f := strings.Fields(line[i+1:])
	if name == "" || len(name) > 15 || len(f) != 16 {
		return Link{}, false
	}
	rx, a := strconv.ParseUint(f[0], 10, 64)
	tx, b := strconv.ParseUint(f[8], 10, 64)
	return Link{Name: name, RX: rx, TX: tx}, a == nil && b == nil
}

func (m *Monitor) sample(now time.Time, cpu Usage, data Metrics) Metrics {
	elapsed := now.Sub(m.at)
	data.Time = now.UnixMilli()
	if elapsed > 0 && elapsed <= 15*time.Second {
		if m.cpu.Total != 0 && cpu.Total > m.cpu.Total && cpu.Used >= m.cpu.Used {
			busy := cpu.Used - m.cpu.Used
			total := cpu.Total - m.cpu.Total
			if busy <= total {
				v := 100 * float64(busy) / float64(total)
				data.CPU = &v
			}
		}
		prev := make(map[string]Link, len(m.last.Links))
		for _, link := range m.last.Links {
			prev[link.Name] = link
		}
		for i, link := range data.Links {
			if old, ok := prev[link.Name]; ok && link.RX >= old.RX && link.TX >= old.TX {
				rx := float64(link.RX-old.RX) * 8 / elapsed.Seconds()
				tx := float64(link.TX-old.TX) * 8 / elapsed.Seconds()
				data.Links[i].In = &rx
				data.Links[i].Out = &tx
			}
		}
	}
	m.at, m.cpu, m.last = now, cpu, data
	return data
}

func (m *Monitor) Read(now time.Time) Metrics {
	if dt := now.Sub(m.at); dt >= 0 && dt < 2*time.Second {
		return m.last
	}
	data := Metrics{Memory: memory(), Disk: disk(), Links: []Link{}}
	var cpu Usage
	lines("/proc/stat", 4096, func(line string) bool { cpu = cpuTime(line); return false })
	lines("/proc/uptime", 128, func(line string) bool {
		secs, _, _ := strings.Cut(line, ".")
		if n, err := strconv.ParseUint(secs, 10, 64); err == nil {
			data.Uptime = &n
		}
		return false
	})
	lines("/proc/net/dev", 128<<10, func(line string) bool {
		if l, ok := parseLink(line); ok {
			if len(data.Links) >= 256 {
				data.Limited = true
				return false
			}
			data.Links = append(data.Links, l)
		}
		return true
	})
	slices.SortFunc(data.Links, func(a, b Link) int { return cmp.Compare(a.Name, b.Name) })
	return m.sample(now, cpu, data)
}
