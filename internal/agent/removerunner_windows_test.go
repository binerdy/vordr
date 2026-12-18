//go:build windows

package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/secinv"
)

// A runner's links are junctions, which need no privilege: the inventory reads where one leads, and the check before a
// removal finds one inside a version without following it (ADR-0238).
func TestAJunctionIsReadAndFound(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "bin.5.282.0")
	link := filepath.Join(dir, "version", "bin")
	for _, d := range []string{target, filepath.Dir(link)} {
		if out, err := exec.Command("cmd", "/c", "mkdir", d).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("no junction: %s %v", out, err)
	}
	sys, _ := secinv.Local()
	if got, err := sys.Readlink(link); err != nil || !strings.EqualFold(filepath.Clean(got), target) {
		t.Errorf("readlink: %q %v", got, err)
	}
	entries, err := sys.ReadDir(filepath.Dir(link))
	if err != nil || len(entries) != 1 || !entries[0].Reparse {
		t.Errorf("listed: %+v %v", entries, err)
	}
	if got, err := firstLink(context.Background(), dir); got != link || err != nil {
		t.Errorf("found: %q %v", got, err)
	}
}

// Windows does not move a folder aside while a file in it is open: what the removal's all or none rests on.
func TestAFolderWithAnOpenFileStays(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "externals.4.273.0")
	file := filepath.Join(dir, "git", "libcrypto-3-x64.dll")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+removingSuffix); err == nil {
		t.Error("moved with a file open")
	}
	f.Close()
	if err := os.Rename(dir, dir+removingSuffix); err != nil {
		t.Errorf("closed: %v", err)
	}
}
