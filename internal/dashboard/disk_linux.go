package dashboard

import "golang.org/x/sys/unix"

func disk() *Usage {
	var st unix.Statfs_t
	if unix.Statfs("/", &st) != nil || st.Blocks == 0 || st.Bsize <= 0 || st.Bfree > st.Blocks {
		return nil
	}
	size := uint64(st.Bsize)
	return &Usage{(st.Blocks - st.Bfree) * size, st.Blocks * size}
}
