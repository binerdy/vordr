package readings

import (
	"path"
	"strings"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/secinv"
)

// What agent.yaml may name under storage, checked by check-config and the agent's start (internal/policy). The path is
// not looked at here: a folder may be created later, and a disk may be missing for a while.

// DriveID is the id of a further Windows drive: "drive-d".
func DriveID(letter byte) string { return "drive-" + strings.ToLower(string(rune(letter))) }

// SystemDriveID is the id the system drive would have as a further drive, which it is not: its id is VolumeSystem. ""
// on a system without drive letters.
func SystemDriveID() string {
	if d := systemDrive(); d != "" {
		return DriveID(d[0])
	}
	return ""
}

// Place says why nothing could be read in the folder at path now; "" when it could.
func Place(path string) Reason { return checkFolder(newHost(), path) }

func driveLetter(id string) (byte, bool) {
	l, ok := strings.CutPrefix(id, "drive-")
	if !ok || len(l) != 1 || l[0] < 'a' || l[0] > 'z' {
		return 0, false
	}
	return l[0] - 'a' + 'A', true
}

// OwnVolume reports whether id is a volume a host of this system reports without an entry, so that an entry names only
// its threshold.
func OwnVolume(goos, id string) bool {
	if goos == "windows" {
		_, drive := driveLetter(id)
		return drive || id == VolumeSystem
	}
	return id == VolumeSystem || id == VolumeBoot
}

// PathProblem: what is wrong with a path under storage on this system, as a text for check-config; "" when it can be
// used. folder: the path of storage.folders, else a mount point of storage.volumes.
func PathProblem(goos, p string, folder bool) string {
	switch {
	case p == "":
		return "missing"
	case len(p) > protocol.MaxReadingsPathLen:
		return "longer than the hub takes"
	case !protocol.PlainText(p):
		return "has a control character (a tab, a line break)"
	case goos == "windows":
		if !secinv.LocalPath(p) || strings.Contains(p, "/") || strings.HasSuffix(p, `\`) || strings.Contains(p, `\\`) {
			return `not an absolute folder below a drive letter, such as D:\Logs; a whole drive is reported anyway`
		}
		return ""
	case !path.IsAbs(p) || path.Clean(p) != p || p == "/":
		return "not an absolute folder below /, such as /var/log/example, without a slash at the end"
	case folder && (within(p, "/tmp") || within(p, "/var/tmp")):
		return "the service has a /tmp and /var/tmp of its own (PrivateTmp) and would measure an empty folder; " +
			"systemd-tmpfiles ages the real ones"
	}
	return ""
}

// PatternProblem: what is wrong with a pattern for file names, as a text for check-config; "" when it can be used.
func PatternProblem(pattern string) string {
	switch {
	case strings.ContainsAny(pattern, `/\`):
		return "matches the name of a file, not a path"
	case len(pattern) > protocol.MaxReadingsNameLen || !protocol.PlainText(pattern):
		return "too long, or has a control character"
	}
	if _, err := path.Match(pattern, "x"); err != nil {
		return "not a pattern such as u_ex*.log"
	}
	return ""
}
