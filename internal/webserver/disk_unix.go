//go:build !windows

package webserver

import (
	"os"
	"path/filepath"
	"syscall"
)

func getStorageStats(dir string) (used uint64, total uint64, free uint64) {
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			used += uint64(info.Size())
		}
		return nil
	})
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err == nil {
		bsize := uint64(st.Bsize)
		total = st.Blocks * bsize
		free = st.Bavail * bsize
		return used, total, free
	}
	return used, 0, 0
}
