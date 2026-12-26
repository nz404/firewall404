//go:build !linux

package migration

func Retire(bool) ([]string, error) { return nil, errHost }
