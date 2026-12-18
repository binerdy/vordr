package inventory

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/psewar/vordr/internal/versions"
)

func TestGoVersions(t *testing.T) {
	for in, want := range map[string]string{"v1.2.3": "1.2.3", "v0.0.0-20260101000000-abcdefabcdef": "0.0.0-20260101000000-abcdefabcdef",
		"(devel)": "", "": "", "1.2.3": "", "v1": ""} {
		if got, _ := goVersion(in); got != want {
			t.Errorf("goVersion(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"go1.22.4": "1.22.4", "go1.20": "1.20.0", "go1.22.4 X:boringcrypto": "1.22.4",
		"go1.23rc1": "", "devel go1.24-abcdef": "", "": ""} {
		if got, _ := goToolchain(in); got != want {
			t.Errorf("goToolchain(%q) = %q, want %q", in, got, want)
		}
	}
}

// The test binary is a Go program: its build information names the toolchain and this module; other files of the
// folder are no Go programs and are passed over (ADR-0244).
func TestGoBinaries(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip("no path of the test binary")
	}
	dir := t.TempDir()
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "tool"), string(raw))
	write(t, filepath.Join(dir, "script.sh"), "#!/bin/sh\n")
	if !isGoFolder(dir) || isGoFolder(t.TempDir()) {
		t.Fatal("isGoFolder")
	}
	loc := read("go-bin", KindGoBinaries, dir)
	if loc.Ecosystem != versions.Go || loc.Code != "" {
		t.Fatalf("location: %+v", loc)
	}
	var stdlib *Package
	for i, p := range loc.Packages {
		if p.Name == goStdlib {
			stdlib = &loc.Packages[i]
		}
	}
	if gv, err := exec.Command("go", "env", "GOVERSION").Output(); err == nil {
		want, _ := goToolchain(string(gv[:len(gv)-1]))
		if want != "" && (stdlib == nil || stdlib.Version != want || stdlib.Direct) {
			t.Errorf("stdlib: %+v, want %s", stdlib, want)
		}
	}
	if read("x", KindGoBinaries, filepath.Join(dir, "missing")).Code != CodeUnreadable {
		t.Error("a missing folder is unreadable")
	}
}

// Go places are not even looked at for a hub that does not take Go.
func TestGoPlacesOnlyWhenWanted(t *testing.T) {
	ps := places("linux", "", "")
	kinds := func(ps []place) map[string]int {
		out := map[string]int{}
		for _, p := range ps {
			out[p.kind]++
		}
		return out
	}
	if k := kinds(wanted(slices.Clone(ps), nil)); k[KindGoBinaries] != 0 || k[KindDotnetApp] != 0 || k[KindNpmGlobal] != 2 {
		t.Errorf("without extras: %v", k)
	}
	if k := kinds(wanted(slices.Clone(ps), []versions.Ecosystem{versions.Go})); k[KindGoBinaries] != 5 || k[KindDotnetApp] != 0 {
		t.Errorf("with Go: %v", k)
	}
	if k := kinds(places("windows", "D:", `D:\Program Files`)); k[KindGoBinaries] != 3 {
		t.Errorf("windows: %v", k)
	}
}
