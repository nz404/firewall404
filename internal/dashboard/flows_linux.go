package dashboard

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Linux UAPI nfnetlink_conntrack.h. Only parse the original tuple and
// display metadata. Skip unknown attributes, including labels and helpers.
func attr(raw []byte, path ...uint16) []byte {
	for _, want := range path {
		var value []byte
		for len(raw) >= 4 {
			n := int(binary.NativeEndian.Uint16(raw))
			aligned := (n + 3) &^ 3
			if n < 4 || aligned > len(raw) {
				return nil
			}
			if binary.NativeEndian.Uint16(raw[2:])&nl.NLA_TYPE_MASK == want {
				value = raw[4:n]
				break
			}
			raw = raw[aligned:]
		}
		if len(value) == 0 {
			return nil
		}
		raw = value
	}
	return raw
}

func decodeFlow(data []byte) (Flow, bool) {
	if len(data) < 4 || data[1] != 0 {
		return Flow{}, false
	}
	attrs := data[4:]
	tuple := attr(attrs, nl.CTA_TUPLE_ORIG)
	ip := attr(tuple, nl.CTA_TUPLE_IP)
	proto := attr(tuple, nl.CTA_TUPLE_PROTO)
	num := attr(proto, nl.CTA_PROTO_NUM)
	key, size := uint16(nl.CTA_IP_V4_SRC), 4
	if data[0] == unix.AF_INET6 {
		key, size = nl.CTA_IP_V6_SRC, 16
	} else if data[0] != unix.AF_INET {
		return Flow{}, false
	}
	src, dst := attr(ip, key), attr(ip, key+1)
	if len(src) != size || len(dst) != size || len(num) != 1 {
		return Flow{}, false
	}
	endpoint := func(addr, port []byte) string {
		a, _ := netip.AddrFromSlice(addr)
		if len(port) == 2 {
			return netip.AddrPortFrom(a, binary.BigEndian.Uint16(port)).String()
		}
		return a.String()
	}
	f := Flow{Proto: strconv.Itoa(int(num[0])), Source: endpoint(src, attr(proto, nl.CTA_PROTO_SRC_PORT)), Destination: endpoint(dst, attr(proto, nl.CTA_PROTO_DST_PORT))}
	f.Family = "ipv4"
	if size == 16 {
		f.Family = "ipv6"
	}
	if ttl := attr(attrs, nl.CTA_TIMEOUT); len(ttl) == 4 {
		v := binary.BigEndian.Uint32(ttl)
		f.TTL = &v
	}
	if status := attr(attrs, nl.CTA_STATUS); len(status) == 4 {
		bits := binary.BigEndian.Uint32(status)
		if bits&(1<<15) != 0 {
			f.Offload = "hardware"
		} else if bits&(1<<14) != 0 {
			f.Offload = "flowtable"
		}
		f.State = "UNREPLIED"
		if binary.BigEndian.Uint32(status)&2 != 0 {
			f.State = "REPLIED"
		} // IPS_SEEN_REPLY
	}
	switch num[0] {
	case unix.IPPROTO_TCP:
		f.Proto = "TCP"
		states := [...]string{"NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2"}
		if s := attr(attrs, nl.CTA_PROTOINFO, nl.CTA_PROTOINFO_TCP, nl.CTA_PROTOINFO_TCP_STATE); len(s) == 1 && int(s[0]) < len(states) {
			f.State = states[s[0]]
		}
	case unix.IPPROTO_UDP:
		f.Proto = "UDP"
	case unix.IPPROTO_ICMP:
		f.Proto = "ICMP"
	case unix.IPPROTO_ICMPV6:
		f.Proto = "ICMPv6"
	}
	return f, true
}

// A dedicated socket allows us to close an unfinished dump at the row
// limit instead of allocating or draining the entire conntrack table.
func readFlows() Table {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return Table{}
	}
	defer unix.Close(fd)
	timeout := unix.NsecToTimeval(int64(150 * time.Millisecond))
	if unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout) != nil {
		return Table{}
	}
	const subsystem = 1 << 8 // NFNL_SUBSYS_CTNETLINK
	var req [20]byte         // nfgenmsg with AF_UNSPEC covers both families
	native := binary.NativeEndian
	native.PutUint32(req[:], uint32(len(req)))
	native.PutUint16(req[4:], subsystem|nl.IPCTNL_MSG_CT_GET)
	native.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	native.PutUint32(req[8:], 1)
	if unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return Table{}
	}
	result := Table{Available: true, Rows: []Flow{}}
	buf := make([]byte, 65536)
	deadline := time.Now().Add(250 * time.Millisecond)
	for batch := 0; batch < 64 && time.Now().Before(deadline); batch++ {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		sender, ok := from.(*unix.SockaddrNetlink)
		if err != nil || !ok || sender.Pid != 0 {
			return Table{}
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return Table{}
		}
		for _, msg := range msgs {
			if msg.Header.Seq != 1 {
				return Table{}
			}
			if msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				result.Limited = true
			}
			switch msg.Header.Type {
			case unix.NLMSG_DONE:
				if len(msg.Data) >= 4 && native.Uint32(msg.Data) != 0 {
					return Table{}
				}
				return result
			case subsystem | nl.IPCTNL_MSG_CT_NEW:
				if len(result.Rows) == maxRows {
					result.Limited = true
					return result
				}
				if row, ok := decodeFlow(msg.Data); ok {
					result.Rows = append(result.Rows, row)
				} else {
					result.Limited = true
				}
			default:
				return Table{}
			}
		}
	}
	if len(result.Rows) == 0 {
		return Table{}
	}
	result.Limited = true
	return result
}
