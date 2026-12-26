//go:build !linux

package network

import "errors"

var unsupported = errors.New("rtnetlink requires Linux")

func Read() (View, error) { return View{}, unsupported }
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
