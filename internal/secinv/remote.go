package secinv

import (
	"slices"
	"strings"
	"time"
)

// Inventory is the report without a list and its findings, with what checking findings needs besides: the uninstall
// list, winget's packages, where Windows and .NET lie, and what the host's policy lets an install do. The agent sends
// it to the hub (message system_inventory, design/security-findings.md 6); the hub checks a client's list against it
// with Match and reads nothing on the host (ADR-0216).
type Inventory struct {
	Format   int         `json:"format"`
	Host     Host        `json:"host"`
	Scan     Scan        `json:"scan"`
	Dotnet   Dotnet      `json:"dotnet"`
	OpenSSL  []Library   `json:"openssl"`
	Winget   WingetState `json:"winget"`
	Warnings []string    `json:"warnings"`
	// Products: the uninstall list, 64- and 32-bit. WingetPackages: winget's list of installed packages, empty
	// unless Winget.State is ok.
	Products       []InstalledProduct `json:"products"`
	WingetPackages []WingetPackage    `json:"wingetPackages"`
	// OlderCopies: the packages of them that stand beside their newest version, and which of them can go (ADR-0236).
	OlderCopies []OlderCopy `json:"olderCopies,omitempty"`
	// Runners: the folders of self-updating runners with the version their links point to and the versions beside it,
	// and which of those can go (ADR-0238).
	Runners []Runner `json:"runners,omitempty"`
	Folders Folders  `json:"folders"`
	Scopes  Scopes   `json:"scopes"`
}

// Folders: where the inventory found Windows and the .NET installations.
type Folders struct {
	Windows string       `json:"windows"`
	Dotnet  []DotnetRoot `json:"dotnet"`
}

// DotnetRoot is a .NET installation folder and the architecture it serves (x64, x86).
type DotnetRoot struct {
	Path         string `json:"path"`
	Architecture string `json:"architecture"`
}

// Match checks findings against an inventory the host reported, with the rules of Run, but without reading anything:
// a path the inventory does not cover is not_checked, and its finding unknown rather than guessed (ADR-0216). The
// inventory lists every release below a .NET installation's shared folder, so a path in a release folder it does not
// list is gone, as on the host; so is a path in a version folder of a runner that it does not list (ADR-0238). Scopes
// are the host's own, from the inventory.
func Match(in Inventory, findings []Finding, now time.Time) []FindingCheck {
	inv := &inventory{remote: true, env: environment{windows: in.Folders.Windows}, products: in.Products,
		winget: WingetList{State: in.Winget.State, Packages: in.WingetPackages}, runners: in.Runners}
	for _, r := range in.Folders.Dotnet {
		inv.roots = append(inv.roots, dotnetRoot{Path: r.Path, Arch: r.Architecture})
	}
	for _, r := range in.Dotnet.Runtimes {
		v, ok := parseFx(r.Version)
		if !ok {
			continue // a release the agent would not have listed
		}
		inv.frameworks = append(inv.frameworks, framework{Name: r.Name, Version: v, Path: r.Path, Arch: r.Architecture})
		inv.runtimes = append(inv.runtimes, r)
	}
	inv.packages = in.Dotnet.Packages
	inv.libraries = slices.Clone(in.OpenSSL)
	out := make([]FindingCheck, 0, len(findings))
	for _, f := range findings {
		out = append(out, inv.check(f, in.Scopes, now))
	}
	return out
}

// releaseFolder reports whether p lies in a release folder below <root>\shared\<framework>\ - a folder the inventory
// lists when it is there.
func (inv *inventory) releaseFolder(p string) bool {
	for _, r := range inv.roots {
		shared := joinPath(r.Path, "shared")
		if !under(p, shared) || samePath(p, shared) {
			continue
		}
		parts := strings.Split(cleanPath(p)[len(cleanPath(shared))+1:], `\`)
		if len(parts) >= 2 {
			_, ok := parseFx(parts[1])
			return ok
		}
	}
	return false
}
