//go:build linux

package readings

import (
	"os"

	"golang.org/x/sys/unix"
)

const supported = true

func systemDrive() string { return "" }

// linuxHost answers from the mount table as it was when the reading began.
type linuxHost struct{ mounts mountTable }

func newHost() host {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return linuxHost{} // then nothing counts as local or mounted, and every value is unknown
	}
	return linuxHost{mounts: parseMountInfo(string(raw))}
}

func (h linuxHost) own() []VolumeSpec {
	out := []VolumeSpec{{ID: VolumeSystem, Path: h.ownPath(VolumeSystem)}}
	if p := h.ownPath(VolumeBoot); h.mounted(p) {
		out = append(out, VolumeSpec{ID: VolumeBoot, Path: p})
	}
	return out
}

func (linuxHost) ownPath(id string) string {
	if id == VolumeBoot {
		return "/boot"
	}
	return "/"
}

func (h linuxHost) mounted(path string) bool                { return h.mounts.at(path) }
func (h linuxHost) local(path string) bool                  { return h.mounts.local(path) }
func (h linuxHost) mountsBelow(path string) map[string]bool { return h.mounts.below(path) }

func (linuxHost) space(path string) (size, free int64, ok bool) {
	var st unix.Statfs_t
	if unix.Statfs(path, &st) != nil {
		return 0, 0, false
	}
	// The counts are in units of the fragment size; a file system without one leaves it 0.
	unit := int64(st.Frsize)
	if unit == 0 {
		unit = int64(st.Bsize)
	}
	return int64(st.Blocks) * unit, int64(st.Bavail) * unit, true
}
