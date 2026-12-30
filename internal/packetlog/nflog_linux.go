package packetlog

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Linux UAPI linux/netfilter/nfnetlink_log.h. Bind just our group. Never
// change the namespace's protocol-family logger or unbind another consumer.
const (
	packetMessage = 4 << 8 // NFNL_SUBSYS_ULOG | NFULNL_MSG_PACKET
	configMessage = packetMessage + 1
	packetHeader  = 1
	inputDevice   = 4
	outputDevice  = 5
	payload       = 9
	logPrefix     = 10
)

func subscribe(fd int) error {
	native := binary.NativeEndian
	var req [40]byte
	native.PutUint32(req[:], uint32(len(req)))
	native.PutUint16(req[4:], configMessage)
	native.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	native.PutUint32(req[8:], 1)
	binary.BigEndian.PutUint16(req[18:], Group)
	// NFULA_CFG_CMD with NFULNL_CFG_CMD_BIND, then NFULA_CFG_MODE
	// with a network-order copy range, NFULNL_COPY_PACKET and padding.
	native.PutUint16(req[20:], 5)
	native.PutUint16(req[22:], 1)
	req[24] = 1
	native.PutUint16(req[28:], 10)
	native.PutUint16(req[30:], 2)
	binary.BigEndian.PutUint32(req[32:], Snaplen)
	req[36] = 2
	if err := unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	var buf [4096]byte
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		n, from, err := unix.Recvfrom(fd, buf[:], 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if !kernelSender(from) {
			continue
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Type != unix.NLMSG_ERROR || m.Header.Seq != 1 || len(m.Data) < 4 {
				continue
			}
			if code := int32(native.Uint32(m.Data)); code != 0 {
				return unix.Errno(-code)
			}
			return nil
		}
	}
	return errors.New("NFLOG acknowledgement timeout")
}

func kernelSender(a unix.Sockaddr) bool {
	peer, ok := a.(*unix.SockaddrNetlink)
	return ok && peer.Pid == 0
}

func Open(ctx context.Context) (*Feed, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err == nil {
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	}
	if err == nil {
		err = subscribe(fd)
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	f := &Feed{}
	f.ready.Store(true)
	go f.read(ctx, fd)
	return f, nil
}

func decode(data []byte, names map[uint32]string) (Event, bool) {
	if len(data) < 4 || data[1] != 0 || binary.BigEndian.Uint16(data[2:]) != Group {
		return Event{}, false
	}
	var in, out, label string
	var packet []byte
	hook := byte(255)
	for attrs := data[4:]; len(attrs) > 0; {
		if len(attrs) < 4 {
			return Event{}, false
		}
		n := int(binary.NativeEndian.Uint16(attrs))
		padded := (n + 3) &^ 3
		if n < 4 || padded > len(attrs) {
			return Event{}, false
		}
		value := attrs[4:n]
		switch binary.NativeEndian.Uint16(attrs[2:]) {
		case packetHeader:
			if len(value) >= 4 {
				hook = value[2]
			}
		case inputDevice:
			if len(value) == 4 {
				in = names[binary.BigEndian.Uint32(value)]
			}
		case outputDevice:
			if len(value) == 4 {
				out = names[binary.BigEndian.Uint32(value)]
			}
		case payload:
			if len(value) <= Snaplen {
				packet = value
			}
		case logPrefix:
			if len(value) > 1 && len(value) <= 64 && value[len(value)-1] == 0 {
				label = string(value[:len(value)-1])
			}
		}
		attrs = attrs[padded:]
	}
	e, ok := parse(label, hook, packet)
	e.In, e.Out = in, out
	return e, ok
}

func (f *Feed) read(ctx context.Context, fd int) {
	defer unix.Close(fd)
	defer f.ready.Store(false)
	buf := make([]byte, 65536)
	names := map[uint32]string{}
	var refresh time.Time
	for ctx.Err() == nil {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		now := time.Now()
		switch err {
		case unix.EAGAIN:
			f.mu.Lock()
			f.expire(now)
			f.mu.Unlock()
			continue
		case unix.EINTR:
			continue
		case unix.ENOBUFS:
			f.mu.Lock()
			f.skipped++
			f.mu.Unlock()
			continue
		case nil:
		default:
			return
		}
		if !kernelSender(from) {
			continue
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		if now.After(refresh) {
			clear(names)
			links, _ := net.Interfaces()
			for _, link := range links {
				names[uint32(link.Index)] = link.Name
			}
			refresh = now.Add(time.Second)
		}
		for _, m := range msgs {
			if m.Header.Type == packetMessage {
				if e, ok := decode(m.Data, names); ok {
					f.add(e, now)
				}
			}
		}
	}
}
