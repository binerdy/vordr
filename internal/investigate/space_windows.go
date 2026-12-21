package investigate

import "golang.org/x/sys/windows"

// freeSpace is what the agent's account may still use on the volume of path (quotas included).
func freeSpace(path string) (int64, bool) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, false
	}
	var avail, total, all uint64
	if windows.GetDiskFreeSpaceEx(p, &avail, &total, &all) != nil {
		return 0, false
	}
	return int64(avail), true
}
