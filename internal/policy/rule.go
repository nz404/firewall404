// Package policy defines the daemon's persistent rule format. Only the
// firewall-relevant fields belong here. User labels and notes stay in SQLite.
package policy

// Keep the original value 1 for rules that explicitly requested kernel logging.
const (
	LogOff = iota
	LogKernelAndLive
	LogLive
)

type Rule struct {
	ID           int64  `json:"id"`
	Family       string `json:"family"`
	Type         string `json:"type"`
	Proto        string `json:"proto"`
	In           string `json:"in_if"`
	Out          string `json:"out_if"`
	Sources      string `json:"sources"`
	Sources6     string `json:"sources6"`
	DPort        string `json:"dport"`
	Destination  string `json:"dest_ip"`
	Destination6 string `json:"dest_ip6"`
	DestPort     string `json:"dest_port"`
	ToSource     string `json:"to_source"`
	ToSource6    string `json:"to_source6"`
	Chain        string `json:"chain"`
	Action       string `json:"action"`
	Priority     int    `json:"priority"`
	Starts       int64  `json:"starts"`
	Expires      int64  `json:"expires"`
	Rate         int    `json:"rate"`
	Connections  int    `json:"connections"`
	Logging      int    `json:"logging"`
}

type Snapshot struct {
	Zones    *ZoneConfig `json:"zones,omitempty"`
	Format   int         `json:"format"`
	Revision string      `json:"revision"`
	Backend  string      `json:"backend"`
	Rules    []Rule      `json:"rules"`
}
