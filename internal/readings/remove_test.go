package readings

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	return err == nil
}

// Only the files that match and are older than the age go; the folders stay (ADR-0248).
func TestRemoveOldTakesOnlyOldMatchingFiles(t *testing.T) {
	dir := watched(t)
	old, recent, other := filepath.Join(dir, "site-one", "u_ex1.log"), filepath.Join(dir, "site-two", "deep", "u_ex2.log"),
		filepath.Join(dir, "dump.bin")
	r := removeOld(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, Files: "u_ex*.log", MaxMB: 1,
		OlderThanDays: 7}, now)
	if r.Removed != 1 || r.RemovedSize != 3*mib || r.Kept != 0 || r.Reason != "" ||
		!slices.Equal(r.Names, []string{filepath.Join("site-one", "u_ex1.log")}) {
		t.Fatalf("%+v", r)
	}
	if exists(t, old) || !exists(t, recent) || !exists(t, other) || !exists(t, filepath.Join(dir, "site-one")) {
		t.Fatal("deleted the wrong files, or a folder")
	}
	// Without a pattern every old file goes; a second run finds none.
	r = removeOld(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, MaxMB: 1, OlderThanDays: 7}, now)
	if r.Removed != 1 || r.RemovedSize != 8*mib || exists(t, other) || !exists(t, recent) {
		t.Fatalf("without a pattern: %+v", r)
	}
	if r := removeOld(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, MaxMB: 1, OlderThanDays: 7},
		now); r.Found() != 0 || r.Reason != "" {
		t.Fatalf("again: %+v", r)
	}
	// Without an age nothing is old.
	if r := removeOld(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, MaxMB: 1}, now); r.Found() != 0 ||
		!exists(t, recent) {
		t.Fatalf("without an age: %+v", r)
	}
}

// A link inside is neither followed nor deleted, and a path through one deletes nothing (a junction on Windows).
func TestRemoveOldFollowsNoLink(t *testing.T) {
	dir := watched(t)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	far := filepath.Join(elsewhere, "logs", "u_ex9.log")
	file(t, far, 1, 40)
	link(t, elsewhere, filepath.Join(dir, "out"))
	r := removeOld(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, MaxMB: 1, OlderThanDays: 7}, now)
	if r.Removed != 2 || !exists(t, far) || !exists(t, filepath.Join(dir, "out")) {
		t.Fatalf("with a link inside: %+v", r)
	}
	r = removeOld(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: filepath.Join(dir, "out", "logs"),
		MaxMB: 1, OlderThanDays: 7}, now)
	if r.Reason != ReasonLink || r.Found() != 0 || !exists(t, far) {
		t.Fatalf("through a link: %+v", r)
	}
}

// What is not reached in time stays, and the run says so; another volume inside is not entered.
func TestRemoveOldStopsWithTheTime(t *testing.T) {
	dir := watched(t)
	spec := FolderSpec{ID: "logs", Path: dir, MaxMB: 1, OlderThanDays: 7}
	if r := removeOld(&endsAfter{context.Background(), 0}, &fakeHost{}, spec, now); r.Reason != ReasonTimeout ||
		r.Found() != 0 {
		t.Fatalf("over before it began: %+v", r)
	}
	// The folder itself is read, with dump.bin, and then the time is up.
	r := removeOld(&endsAfter{context.Background(), 2}, &fakeHost{}, spec, now)
	if r.Reason != ReasonTimeout || r.Removed != 1 || !exists(t, filepath.Join(dir, "site-one", "u_ex1.log")) {
		t.Fatalf("after the first folder: %+v", r)
	}
	h := &fakeHost{inside: map[string]bool{filepath.Join(dir, "site-one"): true}}
	if r := removeOld(context.Background(), h, spec, now); r.Found() != 0 ||
		!exists(t, filepath.Join(dir, "site-one", "u_ex1.log")) {
		t.Fatalf("another volume inside: %+v", r)
	}
}

// A file the account may not delete stays and is counted.
func TestRemoveOldCountsWhatStays(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder this account may not change; on Windows TestRemoveOldLeavesAnOpenFile")
	}
	dir := watched(t)
	closed := filepath.Join(dir, "site-one")
	if err := os.Chmod(closed, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755) })
	r := removeOld(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, MaxMB: 1, OlderThanDays: 7}, now)
	if r.Removed != 1 || r.Kept != 1 || r.KeptSize != 3*mib || !exists(t, filepath.Join(closed, "u_ex1.log")) {
		t.Fatalf("%+v", r)
	}
}
