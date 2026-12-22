//go:build !linux && !windows

package investigate

// freeSpace is unknown here, so every run refuses with precheck_disk_space.
func freeSpace(string) (int64, bool) { return 0, false }
