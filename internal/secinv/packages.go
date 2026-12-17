package secinv

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The .NET packages of the uninstall list: what brought a release, and whether the host can do without it (ADR-0228).
// A release is never removed by itself, only with the package that brought it, so everything a package brings is judged
// together.

// DotnetPackage is one of Microsoft's .NET packages (ASP.NET Core Runtime, .NET Runtime, Desktop Runtime, Hosting
// Bundle) that brings at least one release found on this host.
type DotnetPackage struct {
	ID      string `json:"id"`   // "aspnetcore-8.0.31-x64", as a job names it (protocol.ScopeDotnet)
	Name    string `json:"name"` // as the uninstall list names it
	Version string `json:"version"`
	// Releases: what it brings of the releases found, as ReleaseName names them.
	Releases []string `json:"releases"`
	// SharedWith: other packages of this list that bring one of these releases too; that one stays until they are gone.
	SharedWith []string `json:"sharedWith"`
	// UsedBy: the applications something starts that take one of its releases, and the .NET SDKs of its major version:
	// an SDK keeps a runtime of its own and runs on it.
	UsedBy   []string `json:"usedBy"`
	LoadedBy []string `json:"loadedBy"`
	// UnhostedApplications: runtimeconfig files of applications nothing starts that would take one of its releases.
	UnhostedApplications []string `json:"unhostedApplications"`
	// SupersededBy: the newer patch of the same version line, when every release it brings has one installed beside it.
	// .NET then gives every application the newer one, so nothing needs this package, whatever the search did not see.
	SupersededBy string `json:"supersededBy,omitempty"`
	// Removable: nothing needs it as far as the inventory can tell. Blocked says why not (Block constants, or the
	// warning that leaves the check incomplete), Doubts what the check did not see (Doubt constants).
	Removable bool     `json:"removable"`
	Blocked   []string `json:"blocked"`
	Doubts    []string `json:"doubts"`

	// Uninstaller: the package's own installer in Windows' package cache, "" when it is not where it belongs. It never
	// leaves the host.
	Uninstaller string `json:"-"`
}

// Why a package cannot be removed.
const (
	BlockInUse        = "in_use"                   // a site, a service, a task, a running process or an SDK takes one of its releases
	BlockUnhosted     = "only_unhosted"            // applications nothing starts would take one of its releases
	BlockIISModule    = "iis_module"               // it brings the IIS module all ASP.NET Core sites use
	BlockDotnetHost   = "dotnet_host"              // it brings the dotnet.exe the other releases start with
	BlockNoInstaller  = "no_uninstaller"           // its own installer is not in the package cache
	BlockUnreadableRC = "runtimeconfig_unreadable" // an application's runtimeconfig.json could not be read
)

// blockingWarnings leave the check incomplete: what they hide could be an application that needs the package.
var blockingWarnings = []string{WarnNotElevated, WarnMachineRollForward, WarnIISConfigUnreadable, WarnTasksUnreadable,
	WarnScanIncomplete}

// What the check of a package without a newer patch beside it does not see.
const (
	DoubtUserProfiles = "user_profiles"          // the user profiles are not searched (security_inventory.all_drives)
	DoubtOtherFolders = "other_folders"          // only the known locations and security_inventory.roots are searched
	DoubtDirectories  = "directories_unreadable" // some folders could not be read (scan.unreadableDirectories)
	DoubtProcesses    = "processes_unreadable"   // some processes did not show their modules (scan.unreadableProcessNames)
)

// The kinds of packages, the first part of DotnetPackage.ID.
const (
	packageAspNetCore = "aspnetcore"
	packageRuntime    = "runtime"
	packageDesktop    = "desktop"
	packageHosting    = "hosting"
)

const (
	aspNetCoreFramework = "Microsoft.AspNetCore.App"
	desktopFramework    = "Microsoft.WindowsDesktop.App"
)

// packageNames: how the uninstall list names them, from .NET Core 3.1 on, with the version and the architecture.
// Previews are no match.
var packageNames = []struct {
	kind string
	name *regexp.Regexp
}{
	{packageAspNetCore, regexp.MustCompile(`^Microsoft ASP\.NET Core (` + releasePattern + `) - Shared Framework \((x64|x86)\)$`)},
	{packageAspNetCore, regexp.MustCompile(`^Microsoft ASP\.NET Core Runtime - (` + releasePattern + `) \((x64|x86)\)$`)},
	{packageRuntime, regexp.MustCompile(`^Microsoft \.NET(?: Core)? Runtime - (` + releasePattern + `) \((x64|x86)\)$`)},
	{packageDesktop, regexp.MustCompile(`^Microsoft Windows Desktop Runtime (?:- )?(` + releasePattern + `) \((x64|x86)\)$`)},
	{packageHosting, regexp.MustCompile(`^Microsoft \.NET(?: Core)? (` + releasePattern + `) - Windows Server Hosting$`)},
}

const releasePattern = `[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}`

// brings: the frameworks of each kind. The ASP.NET Core Runtime of Windows brings no .NET Runtime.
var brings = map[string][]string{
	packageAspNetCore: {aspNetCoreFramework},
	packageRuntime:    {BaseFramework},
	packageDesktop:    {BaseFramework, desktopFramework},
	packageHosting:    {BaseFramework, aspNetCoreFramework},
}

// cachedInstallers: the file names under which Windows keeps each kind's installer, with the version and the
// architecture. It is the name the installer was built with, not the one it is downloaded with: up to .NET 9 the two
// differ for ASP.NET Core and the Hosting Bundle.
var cachedInstallers = map[string][]string{
	packageAspNetCore: {"AspNetCoreSharedFrameworkBundle-{arch}.exe", "aspnetcore-runtime-{version}-win-{arch}.exe"},
	packageRuntime:    {"dotnet-runtime-{version}-win-{arch}.exe"},
	packageDesktop:    {"windowsdesktop-runtime-{version}-win-{arch}.exe"},
	packageHosting:    {"WindowsServerHostingBundle.exe", "dotnet-hosting-{version}-win.exe"},
}

// cachedInstaller: file is a name Windows keeps the installer of this package under.
func cachedInstaller(file, kind, version, arch string) bool {
	names := strings.NewReplacer("{version}", version, "{arch}", arch)
	return slices.ContainsFunc(cachedInstallers[kind], func(n string) bool { return strings.EqualFold(file, names.Replace(n)) })
}

// parsePackage: which package an entry of the uninstall list is; arch is "" for the Hosting Bundle, which brings both.
func parsePackage(name string) (kind, version, arch string, ok bool) {
	for _, n := range packageNames {
		if m := n.name.FindStringSubmatch(name); m != nil {
			if len(m) > 2 {
				arch = m[2]
			}
			return n.kind, m[1], arch, true
		}
	}
	return "", "", "", false
}

func packageID(kind, version, arch string) string {
	if arch == "" {
		return kind + "-" + version
	}
	return kind + "-" + version + "-" + arch
}

// ReleaseName names a release in DotnetPackage.Releases: "Microsoft.AspNetCore.App 8.0.31 (x64)".
func ReleaseName(name, version, arch string) string { return name + " " + version + " (" + arch + ")" }

// uninstallerOf: the package's installer where Windows keeps it, <ProgramData>\Package Cache\{GUID}\, under the name
// Microsoft gives it; "" for anything else. Not every name tells the version, so the folder has to be the one of this
// entry: its {GUID} is the entry's key. Only administrators can write there, and nothing else is ever started.
func (inv *inventory) uninstallerOf(p InstalledProduct, kind, version, arch string) string {
	path, cache := cleanPath(p.Bundle), joinPath(inv.env.programData, "Package Cache")
	if inv.env.programData == "" || !localPath(path) || !cachedInstaller(baseOf(path), kind, version, arch) ||
		!samePath(dirOf(dirOf(path)), cache) || !guidPattern.MatchString(baseOf(dirOf(path))) ||
		!strings.EqualFold(baseOf(dirOf(path)), baseOf(p.Key)) ||
		p.Publisher != "Microsoft Corporation" {
		return ""
	}
	if st, err := inv.sys.Stat(path); err != nil || st.Dir {
		return ""
	}
	return path
}

var guidPattern = regexp.MustCompile(`(?i)^\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$`)

// readPackages judges every .NET package of the uninstall list that brings a release found here. The entries of the
// parts a package consists of carry the same names; only the package itself names its installer (Bundle).
func (inv *inventory) readPackages() {
	type entry struct {
		DotnetPackage
		kind  string
		index []int // into inv.frameworks and inv.runtimes
	}
	var list []entry
	for _, p := range inv.products {
		kind, version, arch, ok := parsePackage(p.Name)
		id := packageID(kind, version, arch)
		if !ok || p.Bundle == "" || slices.ContainsFunc(list, func(e entry) bool { return e.ID == id }) {
			continue
		}
		e := entry{kind: kind, DotnetPackage: DotnetPackage{ID: id, Name: p.Name, Version: version, Releases: []string{},
			SharedWith: []string{}, UsedBy: []string{}, LoadedBy: []string{}, UnhostedApplications: []string{},
			Blocked: []string{}, Doubts: []string{}, Uninstaller: inv.uninstallerOf(p, kind, version, arch)}}
		for i, f := range inv.frameworks {
			if f.Version.Text == version && (arch == "" || f.Arch == arch) && slices.Contains(brings[kind], f.Name) {
				e.index = append(e.index, i)
				e.Releases = append(e.Releases, ReleaseName(f.Name, f.Version.Text, f.Arch))
			}
		}
		if len(e.index) > 0 {
			list = append(list, e)
		}
	}
	module := inv.aspNetCoreModule() != ""
	inv.packages = make([]DotnetPackage, 0, len(list))
	for i := range list {
		e := &list[i]
		superseded := true
		for _, x := range e.index {
			r := inv.runtimes[x]
			e.UsedBy = union(e.UsedBy, inv.sdks[sdkKey(r.Architecture, inv.frameworks[x].Version)])
			e.UsedBy, e.LoadedBy = union(e.UsedBy, r.UsedBy), union(e.LoadedBy, r.LoadedBy)
			e.UnhostedApplications = union(e.UnhostedApplications, r.UnhostedApplications)
			superseded = superseded && r.SupersededBy != ""
			for _, o := range list {
				if o.ID != e.ID && slices.Contains(o.index, x) && !slices.Contains(e.SharedWith, o.Name) {
					e.SharedWith = append(e.SharedWith, o.Name)
				}
			}
		}
		if superseded {
			e.SupersededBy = inv.runtimes[e.index[0]].SupersededBy
		}
		newerHosting := slices.ContainsFunc(list, func(o entry) bool {
			a, _ := parseFx(o.Version)
			b, _ := parseFx(e.Version)
			return o.kind == packageHosting && compareFx(a, b) > 0
		})
		block := func(code string, why bool) {
			if why {
				e.Blocked = append(e.Blocked, code)
			}
		}
		block(BlockInUse, len(e.UsedBy) > 0 || len(e.LoadedBy) > 0)
		block(BlockUnhosted, len(e.UnhostedApplications) > 0)
		block(BlockIISModule, e.kind == packageHosting && module && !newerHosting)
		block(BlockDotnetHost, inv.bringsHost(e.index, func(x int) bool {
			return slices.ContainsFunc(list, func(o entry) bool { return o.ID != e.ID && slices.Contains(o.index, x) })
		}))
		block(BlockNoInstaller, e.Uninstaller == "")
		for _, w := range blockingWarnings {
			block(w, slices.Contains(inv.warnings, w))
		}
		block(BlockUnreadableRC, slices.ContainsFunc(inv.apps, func(a appInfo) bool { return !a.Readable }))
		e.Removable = len(e.Blocked) == 0
		if !superseded {
			e.Doubts = inv.doubts()
		}
		inv.packages = append(inv.packages, e.DotnetPackage)
	}
	slices.SortFunc(inv.packages, func(a, b DotnetPackage) int { return strings.Compare(a.ID, b.ID) })
}

// bringsHost: one of these releases is the newest .NET Runtime of its architecture, no other package brings it too,
// and other releases stay behind. Every .NET Runtime package carries the dotnet.exe and the newest one's is the one in
// place, so that taking it away could leave the others without.
func (inv *inventory) bringsHost(index []int, shared func(int) bool) bool {
	for _, x := range index {
		f := inv.frameworks[x]
		if f.Name != BaseFramework || shared(x) {
			continue
		}
		newest, others := true, false
		for i, o := range inv.frameworks {
			if o.Arch != f.Arch || slices.Contains(index, i) {
				continue
			}
			others = true
			newest = newest && (o.Name != BaseFramework || compareFx(o.Version, f.Version) < 0)
		}
		if newest && others {
			return true
		}
	}
	return false
}

func (inv *inventory) doubts() []string {
	out := []string{}
	if inv.scan.Method != MethodAllDrives {
		out = append(out, DoubtUserProfiles, DoubtOtherFolders)
	}
	if inv.scan.UnreadableDirectories > 0 {
		out = append(out, DoubtDirectories)
	}
	if inv.scan.UnreadableProcesses > 0 {
		out = append(out, DoubtProcesses)
	}
	return out
}

// supersededBy: the newest patch of f's major.minor for its architecture, when it is newer than f; "" otherwise, also
// for a preview. An application that asks for this version line gets that one (resolve); one that insists on f's exact
// version (rollForward Disable) counts as a user of f.
func (inv *inventory) supersededBy(f framework) string {
	best := f
	for _, o := range inv.frameworks {
		if o.Name == f.Name && o.Arch == f.Arch && o.Version.major() == f.Version.major() &&
			o.Version.minor() == f.Version.minor() && !o.Version.Prerelease && compareFx(o.Version, best.Version) > 0 {
			best = o
		}
	}
	if best.Version.Text == f.Version.Text {
		return ""
	}
	return best.Version.Text
}

// installedSDKs: the .NET SDKs, per architecture and major version (sdkKey).
func installedSDKs(sys System, roots []dotnetRoot) map[string][]string {
	out := map[string][]string{}
	for _, r := range roots {
		entries, err := sys.ReadDir(joinPath(r.Path, "sdk"))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if v, ok := parseFx(e.Name); ok && e.Dir {
				key := sdkKey(r.Arch, v)
				out[key] = append(out[key], "sdk "+e.Name)
			}
		}
	}
	return out
}

func sdkKey(arch string, v fxVersion) string { return fmt.Sprintf("%s|%d", arch, v.major()) }
