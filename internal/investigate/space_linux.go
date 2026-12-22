package investigate

import "golang.org/x/sys/unix"

// freeSpace is what an unprivileged writer may still use on the volume of path.
func freeSpace(path string) (int64, bool) {
	var st unix.Statfs_t
	if unix.Statfs(path, &st) != nil {
		return 0, false
	}
	unit := int64(st.Frsize)
	if unit == 0 {
		unit = int64(st.Bsize)
	}
	return int64(st.Bavail) * unit, true
}
