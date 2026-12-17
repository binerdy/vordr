package secinv

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// addPackage puts one of Microsoft's .NET packages on the fake host: its entry in the uninstall list and its installer
// in the package cache.
func (f *fakeSys) addPackage(name, file string) {
	n := len(f.products) + 1
	guid := "{0b8e581b-80f0-4f0e-a6df-5d87ea13de" + string(rune('0'+n/10)) + string(rune('0'+n%10)) + "}"
	path := `C:\ProgramData\Package Cache\` + guid + `\` + file
	f.file(path, "MZ")
	f.products = append(f.products, InstalledProduct{Name: name, Publisher: "Microsoft Corporation", Bundle: path,
		Key: `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\` + guid})
}

func (f *fakeSys) release(framework, version, arch string) {
	root := `C:\Program Files\dotnet`
	if arch == "x86" {
		root = `C:\Program Files (x86)\dotnet`
	}
	if framework == BaseFramework {
		f.file(root+`\shared\`+framework+`\`+version+`\.version`, version)
		return
	}
	f.file(root+`\shared\`+framework+`\`+version+`\`+framework+`.runtimeconfig.json`,
		configFor(BaseFramework, version, `"rollForward": "LatestPatch", `))
}

// leftovers is a server after some updates: ASP.NET Core 8.0.31 was left behind when the Hosting Bundle brought 8.0.34,
// the site runs on .NET 10, and the newest Hosting Bundle is 10.0.16.
func leftovers() *fakeSys {
	f := newFake()
	for _, h := range []struct{ version, setup string }{{"8.0.34", "WindowsServerHostingBundle.exe"},
		{"10.0.16", "dotnet-hosting-10.0.16-win.exe"}} {
		for _, arch := range []string{"x64", "x86"} {
			f.release(BaseFramework, h.version, arch)
			f.release(aspNetCoreFramework, h.version, arch)
		}
		f.addPackage("Microsoft .NET "+h.version+" - Windows Server Hosting", h.setup)
	}
	f.release(aspNetCoreFramework, "8.0.31", "x64")
	f.addPackage("Microsoft ASP.NET Core 8.0.31 - Shared Framework (x64)", "AspNetCoreSharedFrameworkBundle-x64.exe")
	f.file(`C:\Program Files\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll`, "MZ").version = VersionInfo{FileVersion: "20.0.1.0"}
	f.file(`D:\Apps\site\site.runtimeconfig.json`, configFor(aspNetCoreFramework, "10.0.0", ""))
	f.services = []Service{{Name: "site", ImagePath: `"D:\Apps\site\site.exe"`}}
	return f
}

func packageOf(t *testing.T, f *fakeSys, id string) DotnetPackage {
	t.Helper()
	return packageWith(t, f, id, Options{})
}

func packageWith(t *testing.T, f *fakeSys, id string, opt Options) DotnetPackage {
	t.Helper()
	opt.Now = func() time.Time { return now }
	in := Collect(context.Background(), f, opt)
	for _, p := range in.Dotnet.Packages {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no package %s in %+v", id, in.Dotnet.Packages)
	return DotnetPackage{}
}

// A patch left behind beside a newer one can go without any doubt: .NET gives every application the newer one.
func TestASupersededPackageIsRemovableWithoutDoubts(t *testing.T) {
	f := leftovers()
	f.denied = []string{"backup.exe"}
	p := packageOf(t, f, "aspnetcore-8.0.31-x64")
	if !p.Removable || p.SupersededBy != "8.0.34" || len(p.Doubts) != 0 || len(p.Blocked) != 0 {
		t.Errorf("superseded: %+v", p)
	}
	if !slices.Equal(p.Releases, []string{"Microsoft.AspNetCore.App 8.0.31 (x64)"}) ||
		!strings.HasSuffix(p.Uninstaller, `\AspNetCoreSharedFrameworkBundle-x64.exe`) {
		t.Errorf("package: %+v", p)
	}
}

// The last patch of a version line nothing uses can go too, with what the check did not see.
func TestAnUnusedPackageIsRemovableWithItsDoubts(t *testing.T) {
	f := leftovers()
	f.denied = []string{"backup.exe"}
	p := packageOf(t, f, "hosting-8.0.34")
	if !p.Removable || p.SupersededBy != "" || len(p.Releases) != 4 ||
		!slices.Equal(p.Doubts, []string{DoubtUserProfiles, DoubtOtherFolders, DoubtProcesses}) {
		t.Errorf("unused: %+v", p)
	}
}

// A search of all drives leaves no folder to doubt, and an application in a user profile keeps the package.
func TestAllDrivesLeaveNoFolderToDoubt(t *testing.T) {
	const id = "hosting-8.0.34"
	f := leftovers()
	f.file(`D:\Backup\dotnet\shared\Microsoft.AspNetCore.App\8.0.13\Microsoft.AspNetCore.App.runtimeconfig.json`,
		configFor(BaseFramework, "8.0.13", ""))
	f.protected = 14 // csrss.exe, MsMpEng.exe and the like are no doubt
	if p := packageWith(t, f, id, Options{AllDrives: true}); !p.Removable || len(p.Doubts) != 0 {
		t.Errorf("all drives: %+v", p)
	}
	f.dir(`E:\Closed`)
	f.unreadable[pathKey(`E:\Closed`)] = true
	f.denied = []string{"backup.exe"}
	if p := packageWith(t, f, id, Options{AllDrives: true}); !p.Removable ||
		!slices.Equal(p.Doubts, []string{DoubtDirectories, DoubtProcesses}) {
		t.Errorf("a folder and a process not readable: %+v", p)
	}
	const tool = `C:\Users\someone\tools\tool.runtimeconfig.json`
	f.file(tool, configFor(aspNetCoreFramework, "8.0.0", ""))
	if p := packageWith(t, f, id, Options{AllDrives: true}); p.Removable || !slices.Equal(p.Blocked, []string{BlockUnhosted}) ||
		!slices.Equal(p.UnhostedApplications, []string{tool}) {
		t.Errorf("an application in a user profile: %+v", p)
	}
	if p := packageOf(t, f, id); !p.Removable || !slices.Contains(p.Doubts, DoubtUserProfiles) {
		t.Errorf("known locations: %+v", p)
	}
}

// Everything that keeps a package from being removed, each on its own.
func TestWhatBlocksAPackage(t *testing.T) {
	const id = "hosting-8.0.34"
	app8 := configFor(aspNetCoreFramework, "8.0.0", "")
	for name, c := range map[string]struct {
		id     string
		change func(f *fakeSys)
		want   []string
	}{
		"a service takes it": {id, func(f *fakeSys) {
			f.file(`D:\Apps\old\old.runtimeconfig.json`, app8)
			f.services = append(f.services, Service{Name: "old", ImagePath: `"D:\Apps\old\old.exe"`})
		}, []string{BlockInUse}},
		"a 32-bit process has it loaded": {id, func(f *fakeSys) {
			f.modules = []Module{{Path: `C:\Program Files (x86)\dotnet\shared\Microsoft.NETCore.App\8.0.34\coreclr.dll`,
				Label: "tool.exe (PID 7)"}}
		}, []string{BlockInUse}},
		"an SDK of its major version": {id, func(f *fakeSys) {
			f.dir(`C:\Program Files\dotnet\sdk\8.0.428`)
		}, []string{BlockInUse}},
		"an application nothing starts": {id, func(f *fakeSys) {
			f.file(`C:\inetpub\old\old.runtimeconfig.json`, app8)
		}, []string{BlockUnhosted}},
		"a superseded patch an application insists on": {"aspnetcore-8.0.31-x64", func(f *fakeSys) {
			f.file(`C:\inetpub\old\old.runtimeconfig.json`, configFor(aspNetCoreFramework, "8.0.31", `"rollForward": "Disable", `))
		}, []string{BlockUnhosted}},
		"a superseded patch still loaded": {"aspnetcore-8.0.31-x64", func(f *fakeSys) {
			f.modules = []Module{{Path: dotnetShared + `Microsoft.AspNetCore.App\8.0.31\Microsoft.AspNetCore.dll`,
				Label: "w3wp.exe (PID 7)"}}
		}, []string{BlockInUse}},
		"the newest Hosting Bundle brings the IIS module and dotnet.exe": {"hosting-10.0.16", func(f *fakeSys) {
			f.services = nil
			delete(f.files, pathKey(`D:\Apps\site\site.runtimeconfig.json`))
		}, []string{BlockIISModule, BlockDotnetHost}},
		"not elevated": {id, func(f *fakeSys) { f.user = true }, []string{WarnNotElevated}},
		"a machine-wide roll-forward": {"aspnetcore-8.0.31-x64", func(f *fakeSys) {
			f.machine["DOTNET_ROLL_FORWARD"] = "Disable"
		}, []string{WarnMachineRollForward}},
		"unreadable tasks": {id, func(f *fakeSys) {
			f.dir(`C:\Windows\System32\Tasks`)
			f.unreadable[pathKey(`C:\Windows\System32\Tasks`)] = true
		}, []string{WarnTasksUnreadable}},
		"an unreadable runtimeconfig": {id, func(f *fakeSys) {
			f.file(`C:\inetpub\odd\odd.runtimeconfig.json`, "{")
		}, []string{BlockUnreadableRC}},
		"no installer in the cache": {id, func(f *fakeSys) {
			for i := range f.products {
				delete(f.files, pathKey(f.products[i].Bundle))
			}
		}, []string{BlockNoInstaller}},
	} {
		f := leftovers()
		c.change(f)
		if p := packageOf(t, f, c.id); p.Removable || !slices.Equal(p.Blocked, c.want) {
			t.Errorf("%s: %+v, want blocked %q", name, p, c.want)
		}
	}
}

// Only the installer Microsoft's package put into Windows' package cache is ever started.
func TestOnlyTheCachedInstallerCounts(t *testing.T) {
	for name, change := range map[string]func(f *fakeSys, p *InstalledProduct){
		"another folder": func(f *fakeSys, p *InstalledProduct) {
			p.Bundle = `C:\Temp\` + baseOf(dirOf(p.Bundle)) + `\` + baseOf(p.Bundle)
		},
		"another program": func(f *fakeSys, p *InstalledProduct) {
			p.Bundle = dirOf(p.Bundle) + `\setup.exe`
		},
		"another version's installer": func(f *fakeSys, p *InstalledProduct) {
			p.Bundle = dirOf(p.Bundle) + `\aspnetcore-runtime-8.0.34-win-x64.exe`
		},
		"another architecture's installer": func(f *fakeSys, p *InstalledProduct) {
			p.Bundle = dirOf(p.Bundle) + `\AspNetCoreSharedFrameworkBundle-x86.exe`
		},
		"another package's folder": func(f *fakeSys, p *InstalledProduct) {
			p.Bundle = `C:\ProgramData\Package Cache\{0b8e581b-80f0-4f0e-a6df-5d87ea13de99}\` + baseOf(p.Bundle)
		},
		"no package folder": func(f *fakeSys, p *InstalledProduct) {
			p.Bundle = `C:\ProgramData\Package Cache\tools\` + baseOf(p.Bundle)
			p.Key = dirOf(p.Key) + `\tools`
		},
		"a way out of the cache": func(f *fakeSys, p *InstalledProduct) {
			p.Bundle = `C:\ProgramData\Package Cache\..\Package Cache\` + baseOf(dirOf(p.Bundle)) + `\` + baseOf(p.Bundle)
		},
		"another publisher": func(f *fakeSys, p *InstalledProduct) { p.Publisher = "Contoso" },
	} {
		f := leftovers()
		p := &f.products[len(f.products)-1]
		change(f, p)
		f.file(p.Bundle, "MZ")
		if got := packageOf(t, f, "aspnetcore-8.0.31-x64"); got.Removable || got.Uninstaller != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// The names under which Windows keeps the installers. Up to .NET 9, ASP.NET Core and the Hosting Bundle are cached under
// the name they were built with, not under the one they are downloaded with.
func TestCachedInstallerNames(t *testing.T) {
	for _, c := range []struct{ name, file string }{
		{"Microsoft ASP.NET Core 3.1.32 - Shared Framework (x64)", "AspNetCoreSharedFrameworkBundle-x64.exe"},
		{"Microsoft ASP.NET Core 9.0.20 - Shared Framework (x86)", "AspNetCoreSharedFrameworkBundle-x86.exe"},
		{"Microsoft ASP.NET Core Runtime - 10.0.15 (x64)", "aspnetcore-runtime-10.0.15-win-x64.exe"},
		{"Microsoft .NET Runtime - 9.0.23 (x86)", "dotnet-runtime-9.0.23-win-x86.exe"},
		{"Microsoft Windows Desktop Runtime - 8.0.34 (x64)", "windowsdesktop-runtime-8.0.34-win-x64.exe"},
		{"Microsoft Windows Desktop Runtime 10.0.15 (x64)", "windowsdesktop-runtime-10.0.15-win-x64.exe"},
		{"Microsoft .NET 9.0.23 - Windows Server Hosting", "WindowsServerHostingBundle.exe"},
		{"Microsoft .NET 10.0.16 - Windows Server Hosting", "dotnet-hosting-10.0.16-win.exe"},
	} {
		f := newFake()
		kind, version, arch, ok := parsePackage(c.name)
		if !ok {
			t.Errorf("%s: no package", c.name)
			continue
		}
		f.addPackage(c.name, c.file)
		f.release(brings[kind][0], version, cmp.Or(arch, "x64"))
		if p := packageOf(t, f, packageID(kind, version, arch)); baseOf(p.Uninstaller) != c.file {
			t.Errorf("%s: uninstaller %q, want %s", c.name, p.Uninstaller, c.file)
		}
	}
}

// What the uninstall list calls the packages, from .NET Core 3.1 to .NET 11; a package's parts, SDKs and previews are none.
func TestPackageNames(t *testing.T) {
	for name, want := range map[string]string{
		"Microsoft ASP.NET Core 3.1.32 - Shared Framework (x64)":    "aspnetcore-3.1.32-x64",
		"Microsoft ASP.NET Core 8.0.34 - Shared Framework (x86)":    "aspnetcore-8.0.34-x86",
		"Microsoft ASP.NET Core Runtime - 10.0.16 (x64)":            "aspnetcore-10.0.16-x64",
		"Microsoft .NET Core Runtime - 3.1.32 (x64)":                "runtime-3.1.32-x64",
		"Microsoft .NET Runtime - 11.0.1 (x86)":                     "runtime-11.0.1-x86",
		"Microsoft Windows Desktop Runtime - 9.0.23 (x64)":          "desktop-9.0.23-x64",
		"Microsoft Windows Desktop Runtime 10.0.16 (x64)":           "desktop-10.0.16-x64",
		"Microsoft .NET Core 3.1.32 - Windows Server Hosting":       "hosting-3.1.32",
		"Microsoft .NET 8.0.34 - Windows Server Hosting":            "hosting-8.0.34",
		"Microsoft ASP.NET Core 8.0.34 Shared Framework (x64)":      "",
		"Microsoft .NET SDK 8.0.428 (x64)":                          "",
		"Microsoft .NET Runtime - 11.0.0 Preview 3 (x64)":           "",
		"Microsoft .NET Runtime - 8.0.34 (arm64)":                   "",
		"Not Microsoft .NET Runtime - 8.0.34 (x64)":                 "",
		"Microsoft .NET Runtime - 8.0.34 (x64) with something else": "",
	} {
		got := ""
		if kind, version, arch, ok := parsePackage(name); ok {
			got = packageID(kind, version, arch)
		}
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// A finding on an unused release names the package that takes it away; whether a job may do it is the host's policy.
func TestAFindingNamesThePackageToRemove(t *testing.T) {
	f := leftovers()
	finding := Finding{Software: "asp.net_core", Vendor: "microsoft", Version: "8.0.31",
		Paths: []string{`c:\program files\dotnet\shared\microsoft.aspnetcore.app\8.0.31\microsoft.aspnetcore.dll`}}
	for _, c := range []struct {
		allowed bool
		reason  string
		scope   string
	}{{true, "", "dotnet:aspnetcore-8.0.31-x64"}, {false, ReasonRemoveNotAllowed, ""}} {
		in := Collect(context.Background(), f, Options{Scopes: Scopes{RemoveDotnet: c.allowed}, Now: func() time.Time { return now }})
		raw, err := json.Marshal(in) // as the hub gets it
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "Package Cache") {
			t.Error("the installer's path leaves the host")
		}
		var sent Inventory
		if err := json.Unmarshal(raw, &sent); err != nil {
			t.Fatal(err)
		}
		got := Match(sent, []Finding{finding}, now)[0]
		if got.Status != StatusPresent || !slices.Equal(got.Packages, []string{"aspnetcore-8.0.31-x64"}) ||
			got.Remedy == nil || got.Remedy.Kind != KindDotnetRemove || got.Remedy.Automatable != c.allowed ||
			got.Remedy.Reason != c.reason || got.Remedy.Scope != c.scope {
			t.Errorf("allowed %v: %+v %+v", c.allowed, got, got.Remedy)
		}
	}
	// winget has a newer patch: that stays the first way, the package is named beside it.
	f.winget.Packages = []WingetPackage{{ID: "Microsoft.DotNet.AspNetCore.8", Name: "Microsoft ASP.NET Core 8.0.31 - Shared Framework (x64)",
		Installed: "8.0.31", Available: "8.0.34"}}
	in := Collect(context.Background(), f, Options{Now: func() time.Time { return now }})
	if got := Match(in, []Finding{finding}, now)[0]; got.Remedy.Kind != KindWingetUpgrade || len(got.Packages) != 1 {
		t.Errorf("with winget: %+v %+v", got, got.Remedy)
	}
	// An agent before it says nothing about packages: the remedy does not claim there is none.
	in.Dotnet.Packages, in.WingetPackages = nil, nil
	if got := Match(in, []Finding{finding}, now)[0]; got.Remedy.Reason != ReasonNoRemoveVerb || got.Packages != nil {
		t.Errorf("older agent: %+v %+v", got, got.Remedy)
	}
}

// Two packages with the same release: each names the other, since the release stays until both are gone.
func TestPackagesThatShareARelease(t *testing.T) {
	f := leftovers()
	f.addPackage("Microsoft .NET Runtime - 8.0.34 (x64)", "dotnet-runtime-8.0.34-win-x64.exe")
	p := packageOf(t, f, "runtime-8.0.34-x64")
	if !p.Removable || !slices.Equal(p.SharedWith, []string{"Microsoft .NET 8.0.34 - Windows Server Hosting"}) {
		t.Errorf("%+v", p)
	}
}

func TestWithoutWingetLeavesItOut(t *testing.T) {
	f := leftovers()
	in := Collect(context.Background(), f, Options{WithoutWinget: true, Now: func() time.Time { return now }})
	if in.Winget.State != WingetNotAsked || slices.Contains(in.Warnings, WarnWingetUnavailable) {
		t.Errorf("%+v %q", in.Winget, in.Warnings)
	}
}
