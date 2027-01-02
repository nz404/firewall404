package network

import (
	"encoding/binary"
	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"net"
	"strconv"
	"syscall"
)

// The kernel reports the creation of each address in centiseconds since
// boot. Discard ambiguous 32-bit wraparound and interrupted snapshots.
func AddressAges() map[string]uint64 {
	raw, err := syscall.NetlinkRIB(unix.RTM_GETADDR, unix.AF_UNSPEC)
	if err != nil {
		return nil
	}
	rows, err := syscall.ParseNetlinkMessage(raw)
	var boot unix.Timespec
	if err != nil || unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil {
		return nil
	}
	now := uint64(boot.Nano() / 10000000)
	if now >= 1<<32 {
		return nil
	}
	result := map[string]uint64{}
	for _, r := range rows {
		if r.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil
		}
		if r.Header.Type != unix.RTM_NEWADDR || len(r.Data) < 8 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&r)
		if err != nil {
			continue
		}
		var ip net.IP
		var stamp uint32
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.IFA_ADDRESS:
				if ip == nil {
					ip = a.Value
				}
			case unix.IFA_LOCAL:
				ip = a.Value
			case unix.IFA_CACHEINFO:
				if len(a.Value) >= 16 {
					stamp = binary.NativeEndian.Uint32(a.Value[8:12])
				}
			}
		}
		if ip != nil && stamp > 0 && uint64(stamp) <= now {
			index := binary.NativeEndian.Uint32(r.Data[4:8])
			result[strconv.Itoa(int(index))+"/"+ip.String()] = (now - uint64(stamp)) / 100
		}
	}
	return result
}
func ReadyAddress(device, address string) bool {
	l, err := nl.LinkByName(device)
	if err != nil {
		return false
	}
	list, err := nl.AddrList(l, nl.FAMILY_ALL)
	if err != nil {
		return false
	}
	for _, a := range list {
		if a.IPNet.String() == address && a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) == 0 {
			return true
		}
	}
	return false
}
