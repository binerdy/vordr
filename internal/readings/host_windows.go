//go:build windows

package readings

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/psewar/vordr/internal/secinv"
)

const supported = true

type windowsHost struct{ disks secinv.System }

func newHost() host {
	sys, _ := secinv.Local() // always there on Windows
	return windowsHost{disks: sys}
}

func systemDrive() string {
	if d := os.Getenv("SystemDrive"); len(d) == 2 {
		return strings.ToUpper(d) + `\`
	}
	return `C:\`
}

// own: every local fixed drive with a letter. A letter that only stands for a folder (subst) has no volume of its own
// and would show another drive twice.
func (h windowsHost) own() []VolumeSpec {
	system := systemDrive()
	out := []VolumeSpec{{ID: VolumeSystem, Path: system}}
	for _, root := range h.disks.FixedDrives() {
		if root != system && h.mounted(root) {
			out = append(out, VolumeSpec{ID: DriveID(root[0]), Path: root})
		}
	}
	return out
}

func (windowsHost) ownPath(id string) string {
	if letter, ok := driveLetter(id); ok {
		return string(letter) + `:\`
	}
	return systemDrive()
}

// mounted: Windows names a volume only for a path where one is mounted, the root of a drive or a folder.
func (windowsHost) mounted(path string) bool {
	p, err := windows.UTF16PtrFromString(strings.TrimRight(path, `\`) + `\`)
	if err != nil {
		return false
	}
	var name [windows.MAX_PATH]uint16
	return windows.GetVolumeNameForVolumeMountPoint(p, &name[0], uint32(len(name))) == nil
}

func (h windowsHost) local(path string) bool {
	// A drive that is not there has no type; it is not mounted rather than on a network.
	if root, err := windows.UTF16PtrFromString(path[:2] + `\`); err == nil && windows.GetDriveType(root) == windows.DRIVE_NO_ROOT_DIR {
		return true
	}
	return h.disks.FixedDrive(path)
}

// mountsBelow: none to know of - a volume mounted in a folder is a junction, which the walk does not enter.
func (windowsHost) mountsBelow(string) map[string]bool { return nil }

func (windowsHost) space(path string) (size, free int64, ok bool) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, false
	}
	var avail, total, all uint64
	if windows.GetDiskFreeSpaceEx(p, &avail, &total, &all) != nil {
		return 0, 0, false
	}
	return int64(total), int64(avail), true
}
