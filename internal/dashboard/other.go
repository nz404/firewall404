//go:build !linux

package dashboard

func disk() *Usage     { return nil }
func readFlows() Table { return Table{} }
