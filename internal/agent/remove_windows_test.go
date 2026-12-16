//go:build windows

package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// A library a process has loaded is found open, whoever loaded it; the attempt changes nothing.
func TestOpenFileFindsALoadedLibrary(t *testing.T) {
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "version.dll"))
	if err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(dir, "8.0.31", "some.dll")
	if err := os.MkdirAll(filepath.Dir(lib), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{lib, filepath.Join(dir, "8.0.31", "notes.txt")} {
		if err := os.WriteFile(f, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.Stat(lib)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := openFile(context.Background(), dir); err != nil || got != "" {
		t.Fatalf("nothing open: %q %v", got, err)
	}
	h, err := windows.LoadLibrary(lib)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openFile(context.Background(), dir)
	_ = windows.FreeLibrary(h)
	if err != nil || got != lib {
		t.Errorf("loaded: %q %v", got, err)
	}
	after, err := os.Stat(lib)
	if err != nil || !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Errorf("changed: %v %v", after, err)
	}
}

// A folder that is not there cannot be judged.
func TestOpenFileOfAMissingFolder(t *testing.T) {
	if got, err := openFile(context.Background(), filepath.Join(t.TempDir(), "gone")); err == nil || got != "" {
		t.Errorf("%q %v", got, err)
	}
}
