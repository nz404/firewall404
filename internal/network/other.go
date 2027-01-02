//go:build !linux

package network

import "errors"

var unsupported = errors.New("rtnetlink requires Linux")

func AddressAges() map[string]uint64   { return nil }
func ReadyAddress(string, string) bool { return false }
func Neighbors() ([]Neighbor, bool)    { return nil, false }
func Read() (View, error)              { return View{}, unsupported }
func Run(s []Step, _ bool) error {
	if len(s) == 0 {
		return nil
	}
	return unsupported
}
func Replay(s []Entry) error {
	if len(s) == 0 {
		return nil
	}
	return unsupported
}
func Verify(s []Step) error {
	if len(s) == 0 {
		return nil
	}
	return unsupported
}
