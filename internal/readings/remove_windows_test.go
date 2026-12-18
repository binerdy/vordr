//go:build windows

package readings

import (
	"context"
	"path/filepath"
	"syscall"
	"testing"
)

// A log the server still writes is open without leave to delete it: it stays and is counted, the others go.
func TestRemoveOldLeavesAnOpenFile(t *testing.T) {
	dir := watched(t)
	open := filepath.Join(dir, "site-one", "u_ex1.log")
	name, err := syscall.UTF16PtrFromString(open)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	r := removeOld(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, MaxMB: 1, OlderThanDays: 7}, now)
	if r.Removed != 1 || r.RemovedSize != 8*mib || r.Kept != 1 || r.KeptSize != 3*mib || !exists(t, open) {
		t.Fatalf("%+v", r)
	}
}
