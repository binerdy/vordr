package secinv

import (
	"context"
	"slices"
	"strings"
	"testing"
)

const (
	oldCode = "{11111111-1111-4111-8111-111111111111}"
	newCode = "{22222222-2222-4222-8222-222222222222}"
	oldDir  = `C:\Program Files\Example 4.1.0`
	newDir  = `C:\Program Files\Example`
)

// withCopies is a host where Windows Installer put 4.1.1 of a program beside 4.1.0, each in a folder of its own, with a
// library both count under one component.
func withCopies() *fakeSys {
	f := newFake()
	uninstall := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`
	f.products = []InstalledProduct{{Name: "Example 4.1.0 (64-bit)", Version: "4.1.0", Key: uninstall + oldCode},
		{Name: "Example 4.1.1 (64-bit)", Version: "4.1.1", Key: uninstall + newCode}}
	f.installer = map[string]InstallerProduct{
		oldCode: {Machine: true, Files: []InstallerFile{{oldDir + `\app.exe`, "{A}"}, {oldDir + `\lib.dll`, "{B}"},
			{`C:\Program Files\Common Files\Example\shared.dll`, "{S}"}}},
		newCode: {Machine: true, Files: []InstallerFile{{newDir + `\app.exe`, "{C}"},
			{`C:\Program Files\Common Files\Example\shared.dll`, "{S}"}, {newDir + `\help.txt`, "{H}"}}},
	}
	for _, p := range []string{oldDir + `\app.exe`, oldDir + `\lib.dll`, newDir + `\app.exe`,
		`C:\Program Files\Common Files\Example\shared.dll`} {
		f.file(p, "x")
	}
	f.winget.Packages = []WingetPackage{
		{ID: "Example.App", Name: "Example", Installed: "4.1.0", Entry: strings.ToLower(oldCode), Beside: "4.1.1", BesideEntry: newCode},
		{ID: "Example.App", Name: "Example", Installed: "4.1.1", Entry: newCode}}
	return f
}

// change edits what Windows Installer says of a product.
func (f *fakeSys) change(code string, how func(p *InstallerProduct)) {
	p := f.installer[code]
	p.Files = slices.Clone(p.Files)
	how(&p)
	f.installer[code] = p
}

// An older copy that has its files to itself can go (ADR-0236). What both versions count under one component stays, so
// it is not among the files that go, and the newest version's files are remembered as far as they are there.
func TestAnOlderCopyOfItsOwnCanGo(t *testing.T) {
	got := OlderCopies(context.Background(), withCopies())
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	c := got[0]
	if !c.Removable || len(c.Blocked) != 0 || c.Key() != "Example.App/4.1.0" || c.Newest != "4.1.1" ||
		c.Name != "Example 4.1.0 (64-bit)" || c.ProductCode != oldCode {
		t.Errorf("%+v", c)
	}
	if want := []string{oldDir + `\app.exe`, oldDir + `\lib.dll`}; !slices.Equal(c.Files, want) {
		t.Errorf("files that go: %q", c.Files)
	}
	if want := []string{newDir + `\app.exe`, `C:\Program Files\Common Files\Example\shared.dll`}; !slices.Equal(c.Kept, want) {
		t.Errorf("files that stay: %q", c.Kept)
	}
	// The inventory the hub gets says the same.
	in := Collect(context.Background(), withCopies(), Options{Node: "host-a"})
	if len(in.OlderCopies) != 1 || !in.OlderCopies[0].Removable {
		t.Errorf("inventory: %+v", in.OlderCopies)
	}
}

// Everything that keeps an older copy from going, with what the report calls it.
func TestWhatKeepsAnOlderCopy(t *testing.T) {
	setup := func(location string) func(f *fakeSys) { // the newest version comes with a setup of its own
		return func(f *fakeSys) {
			f.products[1].Key, f.products[1].Location = `HKLM\X\Example_is1`, location
			f.winget.Packages[0].BesideEntry = "example_is1"
		}
	}
	for name, c := range map[string]struct {
		change func(f *fakeSys)
		want   []string
		usedBy string
	}{
		"winget names no entry":         {func(f *fakeSys) { f.winget.Packages[0].Entry = "" }, []string{BlockEntryUnclear}, ""},
		"an entry of another account":   {func(f *fakeSys) { f.winget.Packages[0].Entry = "{0}" }, []string{BlockEntryUnclear}, ""},
		"two entries under one name":    {func(f *fakeSys) { f.products = append(f.products, f.products[0]) }, []string{BlockEntryUnclear}, ""},
		"a setup of its own":            {func(f *fakeSys) { f.products[0].Key = `HKLM\X\Old_is1`; f.winget.Packages[0].Entry = "old_is1" }, []string{BlockNotMSI}, ""},
		"a bundle":                      {func(f *fakeSys) { f.products[0].Bundle = `C:\ProgramData\Package Cache\x\setup.exe` }, []string{BlockNotMSI}, ""},
		"unknown to Windows Installer":  {func(f *fakeSys) { delete(f.installer, oldCode) }, []string{BlockNotMSI}, ""},
		"for a single account":          {func(f *fakeSys) { f.change(oldCode, func(p *InstallerProduct) { p.Machine = false }) }, []string{BlockOtherAccount}, ""},
		"a package without files":       {func(f *fakeSys) { f.change(oldCode, func(p *InstallerProduct) { p.Files = nil }) }, []string{BlockFilesUnknown}, ""},
		"a file nobody can place":       {func(f *fakeSys) { f.change(oldCode, func(p *InstallerProduct) { p.Unlocated = 1 }) }, []string{BlockFilesUnknown}, ""},
		"the newest has no entry":       {func(f *fakeSys) { f.winget.Packages[0].BesideEntry = "" }, []string{BlockNewestUnclear}, ""},
		"the newest is not known":       {func(f *fakeSys) { delete(f.installer, newCode) }, []string{BlockNewestUnclear}, ""},
		"the newest names no folder":    {setup(""), []string{BlockNewestUnclear}, ""},
		"the newest names a drive":      {setup(`D:\`), []string{BlockNewestUnclear}, ""},
		"the newest's folder is gone":   {setup(`C:\Program Files\Gone`), []string{BlockNewestUnclear}, ""},
		"the newest in the same folder": {setup(oldDir), []string{BlockShared}, ""},
		"the newest in a folder around": {setup(`C:\Program Files\Common Files`), []string{BlockShared}, ""},
		"one path, two components": {func(f *fakeSys) {
			f.change(newCode, func(p *InstallerProduct) { p.Files[1].Component = "{T}" })
		}, []string{BlockShared}, ""},
		"one component, but the newest for one account": {func(f *fakeSys) {
			f.change(newCode, func(p *InstallerProduct) { p.Machine = false })
		}, []string{BlockShared}, ""},
		"another program in its folder": {func(f *fakeSys) { f.product("Plugin", "1", oldDir+`\`) }, []string{BlockShared}, ""},
		"a file in Windows": {func(f *fakeSys) {
			f.change(oldCode, func(p *InstallerProduct) {
				p.Files = append(p.Files, InstallerFile{`C:\Windows\System32\example.dll`, "{W}"})
			})
		}, []string{BlockShared}, ""},
		"it clears a folder both use": {func(f *fakeSys) {
			f.change(oldCode, func(p *InstallerProduct) { p.ClearsFolders = true })
		}, []string{BlockShared}, ""},
		"it removes the service of the newest": {func(f *fakeSys) {
			f.change(oldCode, func(p *InstallerProduct) { p.Services = []string{"ExampleSvc"} })
			f.services = []Service{{Name: "examplesvc", ImagePath: `"` + newDir + `\app.exe" run`}}
		}, []string{BlockShared}, ""},
		"its own service": {func(f *fakeSys) {
			f.change(oldCode, func(p *InstallerProduct) { p.Services = []string{"ExampleSvc"} })
			f.services = []Service{{Name: "ExampleSvc", ImagePath: `"` + oldDir + `\app.exe" run`}}
		}, []string{BlockInUse}, "service ExampleSvc"},
		"a process has loaded it": {func(f *fakeSys) {
			f.modules = []Module{{Path: strings.ToUpper(oldDir) + `\LIB.DLL`, Label: "shop.exe (PID 7)"}}
		}, []string{BlockInUse}, "shop.exe (PID 7)"},
		"tasks cannot be read": {func(f *fakeSys) {
			f.dir(`C:\Windows\System32\Tasks`)
			f.unreadable[pathKey(`C:\Windows\System32\Tasks`)] = true
		}, []string{WarnTasksUnreadable}, ""},
		"without an administrator's rights": {func(f *fakeSys) { f.user = true }, []string{WarnNotElevated}, ""},
	} {
		f := withCopies()
		c.change(f)
		got := OlderCopies(context.Background(), f)
		if len(got) != 1 || got[0].Removable || !slices.Equal(got[0].Blocked, c.want) ||
			strings.Join(got[0].UsedBy, ";") != c.usedBy {
			t.Errorf("%s: %+v, want %q used by %q", name, got, c.want, c.usedBy)
		}
	}
}

// The newest version with a setup of its own, in a folder of its own: its folder is what has to stay.
func TestAnOlderCopyBesideANewestWithItsOwnSetup(t *testing.T) {
	f := withCopies()
	f.products[1].Key, f.products[1].Location = `HKLM\X\Example_is1`, newDir+`\`
	f.winget.Packages[0].BesideEntry = "example_is1"
	got := OlderCopies(context.Background(), f)
	if len(got) != 1 || !got[0].Removable || !slices.Equal(got[0].Kept, []string{newDir + `\app.exe`}) || len(got[0].Files) != 3 {
		t.Errorf("%+v", got)
	}
}

// A job names id and version: of two copies that could go under one name neither does. One that stays anyway does not
// keep the other.
func TestTwoOlderCopiesOfOneVersion(t *testing.T) {
	const third = "{33333333-3333-4333-8333-333333333333}"
	f := withCopies()
	f.products = append(f.products, InstalledProduct{Name: "Example 4.1.0 (32-bit)", Version: "4.1.0", Key: `HKLM\X\` + third})
	f.installer[third] = InstallerProduct{Machine: true, Files: []InstallerFile{{`C:\Program Files (x86)\Example\app.exe`, "{Z}"}}}
	f.winget.Packages = append(f.winget.Packages, WingetPackage{ID: "Example.App", Name: "Example", Installed: "4.1.0", Entry: third,
		Beside: "4.1.1", BesideEntry: newCode})
	for _, c := range OlderCopies(context.Background(), f) {
		if c.Removable || !slices.Equal(c.Blocked, []string{BlockEntryUnclear}) {
			t.Errorf("both could go: %+v", c)
		}
	}
	f.change(third, func(p *InstallerProduct) { p.Machine = false })
	got := OlderCopies(context.Background(), f)
	if len(got) != 2 || !got[0].Removable || got[1].Removable {
		t.Errorf("one of them stays: %+v", got)
	}
}

// winget may call a program otherwise than the uninstall list: the entry says which package it is.
func TestAPackageIsFoundByItsEntry(t *testing.T) {
	f := withCopies()
	inv := &inventory{products: f.products, winget: f.winget}
	if w := inv.wingetFor(nil, &f.products[0]); w == nil || w.Installed != "4.1.0" {
		t.Errorf("the older copy: %+v", w)
	}
	if w := inv.wingetFor(nil, &f.products[1]); w == nil || w.Installed != "4.1.1" {
		t.Errorf("the newest: %+v", w)
	}
	if !Listed(f, oldCode) || Listed(f, "{0}") {
		t.Error("the entry in the uninstall list")
	}
}
