// Package identity defines stable installation and wire names.
package identity

const (
	Product     = "Firewall 404"
	Issuer      = Product
	User        = "firewall404"
	WebUnit     = "firewall404.service"
	DaemonUnit  = "firewall404d.service"
	Socket      = "/run/firewall404/control.sock"
	Database    = "/var/lib/firewall404/firewall404.db"
	State       = "/var/lib/firewall404d/rules.json"
	Config      = "/etc/firewall404/firewall404.env"
	Table       = "firewall404"
	Marker      = "firewall404-managed-v1"
	PreRouting  = "FIREWALL404_PRE"
	PostRouting = "FIREWALL404_POST"
	Forward     = "FIREWALL404_FWD"
	Input       = "FIREWALL404_IN"
)
