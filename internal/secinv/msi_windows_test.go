//go:build windows

package secinv

import (
	"errors"
	"strings"
	"testing"
)

// Windows Installer of this computer, read only: no product under a code nobody has, and the files of the first one it
// tells about. Without an administrator's rights it tells of none.
func TestInstallerProductOfThisComputer(t *testing.T) {
	sys, _ := Local()
	for _, code := range []string{"{00000000-0000-4000-8000-000000000001}", "no code", ""} {
		if p, err := sys.InstallerProduct(code); len(p.Files) != 0 || err == nil || sys.Elevated() && !errors.Is(err, ErrNoInstallerProduct) {
			t.Errorf("%q: %+v %v", code, p, err)
		}
	}
	if !sys.Elevated() {
		t.Skip("not an administrator: Windows Installer does not tell what other accounts have")
	}
	for _, p := range sys.Products() {
		code := baseOf(p.Key)
		if !guidPattern.MatchString(code) || p.Bundle != "" {
			continue
		}
		ip, err := sys.InstallerProduct(code)
		if err != nil || len(ip.Files) == 0 {
			continue
		}
		if f := ip.Files[0]; !localPath(f.Path) || !strings.HasPrefix(f.Component, "{") {
			t.Errorf("%s: %+v", p.Name, f)
		}
		return
	}
	t.Skip("no product of Windows Installer with files here")
}

func TestPackageTables(t *testing.T) {
	if longName("EXAMPL~1.DLL|example-library.dll") != "example-library.dll" || longName("a.dll") != "a.dll" {
		t.Error("the long name of a file")
	}
	for number, want := range map[string]bool{"128": true, "160": true, "1": false, "0": false, "x": true, "": true} {
		if hasBits(number, serviceDeleteOnUninstall) != want {
			t.Errorf("%q: not %v", number, want)
		}
	}
}
