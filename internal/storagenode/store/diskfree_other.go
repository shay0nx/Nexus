//go:build !(linux || darwin || freebsd || windows)

package store

func diskFree(_ string) (uint64, error) {
	return 0, nil
}
