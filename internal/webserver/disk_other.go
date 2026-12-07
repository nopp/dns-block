//go:build windows

package webserver

import (
	"os"
	"path/filepath"
)

func getStorageStats(dir string) (used uint64, total uint64, free uint64) {
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			used += uint64(info.Size())
		}
		return nil
	})
	const fallbackTotal = 1024 * 1024 * 1024
	if used < fallbackTotal {
		free = fallbackTotal - used
	}
	return used, fallbackTotal, free
}
