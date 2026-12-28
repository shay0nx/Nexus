//go:build windows

package store

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func diskFree(dir string) (uint64, error) {
	ptr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, fmt.Errorf("store: utf16 path %q: %w", dir, err)
	}
	var freeAvail, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &freeAvail, &total, &totalFree); err != nil {
		return 0, fmt.Errorf("store: GetDiskFreeSpaceEx %q: %w", dir, err)
	}
	return freeAvail, nil
}
