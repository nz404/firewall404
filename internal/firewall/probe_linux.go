package firewall

import (
	"bytes"
	"crypto/rand"
	"errors"
	"firewall404/internal/policy"
	"fmt"
	"golang.org/x/sys/unix"
	"time"
)

// Check for competing offers on the explicitly selected interfaces only.
// DISCOVER never requests a lease. Never reuse another DHCP client's socket.
func probeDHCP(s *policy.Services) error {
	var checks []unix.PollFd
	var ids [][]byte
	for _, scope := range s.Scopes {
		if scope.DHCP == nil {
			continue
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err = unix.BindToDevice(fd, scope.Device); err != nil {
			return err
		}
		if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BROADCAST, 1); err != nil {
			return err
		}
		if err = unix.Bind(fd, &unix.SockaddrInet4{Port: 68}); err != nil {
			return fmt.Errorf("cannot check DHCP on %s: %w", scope.Device, err)
		}
		data := make([]byte, 300)
		data[0], data[1], data[2], data[10] = 1, 1, 6, 128
		rand.Read(data[4:8])
		rand.Read(data[28:34])
		data[28] = 2
		copy(data[236:], []byte{99, 130, 83, 99, 53, 1, 1, 255})
		if err = unix.Sendto(fd, data, 0, &unix.SockaddrInet4{Port: 67, Addr: [4]byte{255, 255, 255, 255}}); err != nil {
			return err
		}
		checks = append(checks, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
		ids = append(ids, data[4:8])
	}
	until := time.Now().Add(1500 * time.Millisecond)
	for len(checks) > 0 && time.Now().Before(until) {
		n, err := unix.Poll(checks, max(1, int(time.Until(until).Milliseconds())))
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return err
		}
		for i, c := range checks {
			if c.Revents == 0 {
				continue
			}
			var b [1500]byte
			size, _, err := unix.Recvfrom(int(c.Fd), b[:], 0)
			if err != nil {
				return err
			}
			if size >= 240 && b[0] == 2 && bytes.Equal(b[4:8], ids[i]) {
				return errors.New("another DHCP server replied on the selected network")
			}
		}
	}
	return nil
}
