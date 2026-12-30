package firewall

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"firewall404/internal/ha"
	"firewall404/internal/policy"
)

type HAStatus struct {
	Running, Active, Master, Maintenance, WitnessOnline bool
	ha.Grant
	Error string
}

func (e *Engine) haStatus(q Request) (Reply, error) {
	if q != (Request{Op: "ha"}) {
		return Reply{}, errors.New("unexpected HA arguments")
	}
	st := e.pair.status()
	return Reply{HA: &st}, nil
}

func sharedDigest(s policy.Snapshot) string {
	z := s.Zones
	data, _ := json.Marshal([]any{z.HA.VIP, z.HA.VRID,
		append([]policy.Rule{}, s.Rules...), z.Groups,
		append([]policy.ZonePolicy{}, z.Policies...), append([]policy.ZoneRule{}, z.Rules...), z.LogDefaults})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func (e *Engine) reviewHA(z *policy.ZoneConfig) (string, error) {
	h, old := z.Cluster(), e.current.Zones.Cluster()
	if h.Equal(old) {
		return "", nil
	}
	if h == nil {
		return "\nStop managed HA, release the VIP and stop state replication.\n", nil
	}
	if old != nil {
		prior := *old
		prior.Maintenance = h.Maintenance
		if prior != *h {
			return "", errors.New("turn HA off before changing node identity or virtual IP")
		}
		if h.Maintenance {
			st := e.pair.status()
			if st.Active && (!st.PeerReady || !st.WitnessOnline) {
				return "", errors.New("standby needs a matching policy and live witness before maintenance")
			}
		}
	}
	if slices.Contains(e.ports, 44045) {
		return "", errors.New("TCP 44045 is reserved for management on this system")
	}
	if err := pairGuard(h, true); err != nil {
		return "", err
	}
	if err := e.pair.check(h); err != nil {
		return "", err
	}
	return fmt.Sprintf("\nHA VIP %s on %s. WireGuard %s to %s, witness %s. Maintenance %t. Lease expiry can interrupt forwarding.\n", h.VIP, h.Device, h.Link, h.Peer, h.Witness, h.Maintenance), nil
}

func haConfig(h *policy.HA, dir string) (string, string) {
	keep := fmt.Sprintf(`global_defs {
 router_id F404
 vrrp_notify_fifo %s/events
}
track_file lease {
 file %s/gate
 weight 0
}
vrrp_instance HA {
 state BACKUP
 interface %s
 virtual_router_id %d
 priority 150
 advert_int 1
 version 2
 unicast_src_ip %s
 unicast_peer {
  %s
 }
 check_unicast_src
 no_virtual_ipaddress
 track_file {
  lease
 }
 track_interface {
  %s
 }
}
`, dir, dir, h.Link, h.VRID, h.Local, h.Peer, h.Device)
	ct := fmt.Sprintf(`Sync {
 Mode FTFW {
  DisableExternalCache On
 }
 UDP {
  IPv4_address %s
  IPv4_Destination_Address %s
  Port 3780
  Interface %s
  Checksum on
 }
}
General {
 HashSize 4096
 HashLimit 65536
 LockFile %s/lock
 UNIX {
  Path %s/ct.sock
 }
 Filter From Userspace {
  Protocol Accept {
   TCP
   UDP
  }
  Address Ignore {
   IPv4_address 127.0.0.1
   IPv4_address %s
   IPv4_address %s
   IPv4_address %s
  }
 }
}
`, h.Local, h.Peer, h.Link, dir, dir, h.Local, h.Peer, h.Witness)
	return keep, ct
}
