//go:build windows

package readings

import (
	"context"
	"os/exec"
	"slices"
	"testing"
)

func makeLink(to, at string) error { return exec.Command("cmd", "/c", "mklink", "/J", at, to).Run() }

// The system drive is reported once, as "system"; a further drive as "drive-<letter>"; a drive letter nobody uses is
// not mounted, and a folder there is missing, not on a network.
func TestWindowsVolumes(t *testing.T) {
	h := newHost()
	own := h.own()
	if len(own) == 0 || own[0].ID != VolumeSystem || own[0].Path != systemDrive() {
		t.Fatalf("own volumes: %+v", own)
	}
	for _, v := range own[1:] {
		if v.ID == SystemDriveID() || v.ID != DriveID(v.Path[0]) || !h.mounted(v.Path) || !h.local(v.Path) {
			t.Errorf("%+v", v)
		}
	}
	free := ""
	for l := byte('Z'); l >= 'A'; l-- {
		// A letter is free when it has no type at all; a network drive or an empty card reader has one.
		if root := string(rune(l)) + `:\`; h.local(root) && !h.mounted(root) {
			free = DriveID(l)
			break
		}
	}
	if free == "" {
		t.Skip("no drive letter is free")
	}
	r := read(context.Background(), h, Options{Volumes: []VolumeSpec{{ID: free, LowMB: 5}},
		Folders: []FolderSpec{{ID: "gone", Path: h.ownPath(free) + `logs`, MaxMB: 1}}}, now)
	i := slices.IndexFunc(r.Volumes, func(v Volume) bool { return v.ID == free })
	if i < 0 || r.Volumes[i].State != StateUnknown || r.Volumes[i].Reason != ReasonNotMounted {
		t.Errorf("a drive that is not there: %+v", r.Volumes)
	}
	if f := r.Folders[0]; f.Reason != ReasonMissing {
		t.Errorf("a folder on it: %+v", f.Folder)
	}
}
