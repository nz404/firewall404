//go:build !linux

package ha

import (
	"errors"
	"net"
)

var unsupported = errors.New("HA requires Linux")

func Check(string, string, string, string) error            { return unsupported }
func Listen(string, string, string) (net.Listener, error)   { return nil, unsupported }
func Dial(string, string, string, string) (net.Conn, error) { return nil, unsupported }
