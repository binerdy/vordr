package readings

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// The lines have the form of proc(5): optional fields before the separator, octal escapes in a path.
const mountInfo = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 8:2 / /boot rw,relatime shared:2 master:1 - ext4 /dev/sda2 rw
24 22 8:17 / /srv rw - xfs /dev/sdb1 rw
25 24 0:40 / /srv/share rw shared:3 - nfs4 server.example:/export rw
26 24 8:33 / /srv/with\040space rw - btrfs /dev/sdc1 rw
27 22 0:41 / /net rw - autofs systemd-1 rw
28 22 0:42 / /home/someone/cloud rw - fuse.sshfs someone@host.example: rw
29 24 8:49 / /srv/twice rw - ext4 /dev/sdd1 rw
30 29 0:43 / /srv/twice rw - cifs //server.example/twice rw
31 22 0:44 / /odd rw - somefs none rw
32 22 0:6 / /dev rw - devtmpfs udev rw
33 32 0:45 / /dev/shm rw - tmpfs tmpfs rw
a line that is none
`

func TestMountTable(t *testing.T) {
	m := parseMountInfo(mountInfo)
	for path, want := range map[string]struct{ mounted, local bool }{
		"/":                     {true, true},
		"/var/log":              {false, true},
		"/boot":                 {true, true},
		"/bootstrap":            {false, true}, // below /, not below /boot
		"/srv":                  {true, true},
		"/srv/logs":             {false, true},
		"/srv/share":            {true, false},
		"/srv/share/logs":       {false, false},
		"/srv/with space":       {true, true},
		"/net/server/logs":      {false, false}, // would mount something
		"/home/someone/cloud/a": {false, false},
		"/srv/twice":            {true, false},  // the later mount covers the first
		"/odd/folder":           {false, false}, // a type nobody vouches for
		"/dev":                  {true, true},   // on the way to the next, which is only local when this is
		"/dev/shm/cache":        {false, true},
	} {
		if m.at(path) != want.mounted || m.local(path) != want.local {
			t.Errorf("%s: mounted %v, local %v, want %+v", path, m.at(path), m.local(path), want)
		}
	}
	if got := slices.Sorted(maps.Keys(m.below("/srv"))); !slices.Equal(got, []string{"/srv/share", "/srv/twice", "/srv/with space"}) {
		t.Errorf("below /srv: %v", got)
	}
	var none mountTable
	if none.local("/") || none.at("/") || len(none.below("/")) > 0 {
		t.Error("without a mount table something counts as local")
	}
}

func TestPathProblem(t *testing.T) {
	long := strings.Repeat("x", 1025)
	for _, c := range []struct {
		goos, path string
		folder, ok bool
	}{
		{"linux", "/var/log/example", true, true},
		{"linux", "/srv", false, true},
		{"linux", "/", true, false},
		{"linux", "/", false, false},
		{"linux", "", true, false},
		{"linux", "var/log", true, false},
		{"linux", "/var/log/", true, false},
		{"linux", "/var/../etc", true, false},
		{"linux", `C:\Logs`, true, false},
		{"linux", "/tmp", true, false},
		{"linux", "/tmp/app", true, false},
		{"linux", "/var/tmp", true, false},
		{"linux", "/var/tmp/app", true, false},
		{"linux", "/tmpfiles", true, true},
		{"linux", "/tmp", false, true}, // as a volume: a disk of its own for /tmp
		{"linux", "/var/log\nx", true, false},
		{"linux", "/" + long, true, false},
		{"windows", `C:\inetpub\logs\LogFiles`, true, true},
		{"windows", `D:\Data`, false, true},
		{"windows", `D:\`, true, false},
		{"windows", `D:`, true, false},
		{"windows", `D:\Logs\`, true, false},
		{"windows", `D:\Logs\\App`, true, false},
		{"windows", `D:/Logs`, true, false},
		{"windows", `\\server\share\logs`, true, false},
		{"windows", `\\?\C:\Logs`, true, false},
		{"windows", `C:\Logs\..\Windows`, true, false},
		{"windows", `C:\Logs\*`, true, false},
		{"windows", `Logs`, true, false},
		{"windows", "", false, false},
	} {
		if why := PathProblem(c.goos, c.path, c.folder); (why == "") != c.ok {
			t.Errorf("%s %.40q folder=%v: %q", c.goos, c.path, c.folder, why)
		}
	}
}

func TestPatternProblem(t *testing.T) {
	for pattern, ok := range map[string]bool{"": true, "u_ex*.log": true, "*.[0-9]": true, "Web log ?.txt": true,
		"[": false, "a/*.log": false, `a\*.log`: false, "a\tb": false, strings.Repeat("x", 256): false} {
		if why := PatternProblem(pattern); (why == "") != ok {
			t.Errorf("%.30q: %q", pattern, why)
		}
	}
}

func TestOwnVolume(t *testing.T) {
	for _, c := range []struct {
		goos, id string
		want     bool
	}{
		{"linux", "system", true}, {"linux", "boot", true}, {"linux", "drive-d", false}, {"linux", "data", false},
		{"windows", "system", true}, {"windows", "drive-d", true}, {"windows", "boot", false},
		{"windows", "drive-data", false}, {"windows", "drive-", false},
	} {
		if OwnVolume(c.goos, c.id) != c.want {
			t.Errorf("%s %s: want %v", c.goos, c.id, c.want)
		}
	}
}
