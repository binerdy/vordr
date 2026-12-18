package protocol

import (
	"regexp"
	"strings"
)

// ScopeKind is what an install job covers.
type ScopeKind string

const (
	ScopeSecurity ScopeKind = "security"
	ScopeAll      ScopeKind = "all"
	// ScopePrograms: what winget would upgrade, never Windows Update (ADR-0227). Only Windows has it: apt does not tell
	// programs from the system.
	ScopePrograms ScopeKind = "programs"
	ScopeApp      ScopeKind = "app"
	// ScopePkg: pip/npm packages of one location the agent itself reported (design 11.4): "pkg:<location>" updates
	// every package there that has a candidate, "pkg:<location>/<name>" one of them.
	ScopePkg ScopeKind = "pkg"
	// ScopeDeps: "deps:<location>" moves the dependencies there that have findings to the newest release their
	// dependents allow (ADR-0104). The hub's signed vet names them; the agent offers only what it has installed.
	ScopeDeps ScopeKind = "deps"
	// ScopeImage: "image:<project>/<service>" moves one Compose service to the rebuild of its tag (ADR-0119): the
	// image the tag points to now, once it is min_age_days old, with the old one kept as the way back. ScopeImages:
	// "images" does that for every service the agent's policy allows that has such a rebuild; the agent picks them, the
	// job names none.
	ScopeImage  ScopeKind = "image"
	ScopeImages ScopeKind = "images"
	// ScopeDotnet: "dotnet:<package>" names one .NET package to remove, never one to install (VerbRemove, ADR-0228):
	// its kind, its version and its architecture, "dotnet:aspnetcore-8.0.31-x64" or "dotnet:hosting-8.0.34".
	ScopeDotnet ScopeKind = "dotnet"
	// ScopeOlder: "older:<winget package>/<version>" names an older copy of a program to uninstall while its newest version
	// stays, never one to install (VerbRemove, ADR-0236).
	ScopeOlder ScopeKind = "older"
	// ScopeRunner: "runner:<folder>/<version>" names a version a self-updating runner's update left beside the one it
	// runs, to take away (VerbRemove, ADR-0238). The folder is twelve hexadecimal digits of a hash of the runner's
	// folder, so that no path travels in a job.
	ScopeRunner ScopeKind = "runner"
	// ScopeOldFiles: "old_files:<folder>" names a watched folder of agent.yaml whose old files go (VerbRemove, ADR-0248).
	// The id is the folder's entry; the agent takes path, pattern and age from there, so that no path travels in a job.
	ScopeOldFiles ScopeKind = "old_files"
)

// Scope of an install job. App is the id of an entry in the agent's own app list, never a package name. Location and
// Package of a pkg scope name what the agent reported itself; it checks that they are its own, and it alone decides
// the version (its candidate), never the hub.
type Scope struct {
	Kind     ScopeKind
	App      string
	Location string
	Package  string // "" = every package of the location with a candidate; of a dotnet scope the .NET package, of an older scope "<winget package>/<version>", of a runner scope "<folder>/<version>", of an old_files scope the folder's id
	// Project and Service of an image scope name a Compose service by its labels; nothing else of the job reaches the
	// engine or a command line.
	Project string
	Service string
}

var (
	appIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	// PackageNamePattern: what PyPI (PEP 508) and npm (scoped too) accept as a name; nothing else becomes an argument.
	// It starts with a letter or digit, so that it can never be read as an option ("--index-url=...").
	PackageNamePattern = regexp.MustCompile(`^(?:@[A-Za-z0-9][A-Za-z0-9-._~]{0,99}/)?[A-Za-z0-9][A-Za-z0-9-._~]{0,213}$`)
	// ComposeProjectPattern and ComposeServicePattern: what Compose accepts as a project name (lowercase letters,
	// digits, "_" and "-") and a service name (also capitals and "."), each starting with a letter or digit, so that
	// neither can be read as an option. Bounded so that the tag that keeps the previous image,
	// "vordr-previous.<project>.<service>", stays within the 128 characters of a tag.
	ComposeProjectPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,55}$`)
	ComposeServicePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,55}$`)
)

// dotnetPackagePattern: the packages Microsoft installs .NET with - the ASP.NET Core Runtime, the .NET Runtime and the
// Desktop Runtime for one architecture, the Hosting Bundle for both. Nothing of it becomes a path or an argument: the
// agent looks it up among the packages it found itself.
var dotnetPackagePattern = regexp.MustCompile(
	`^(?:(?:aspnetcore|runtime|desktop)-[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}-(?:x64|x86)|hosting-[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})$`)

// ValidDotnetPackage reports whether id names a .NET package as a dotnet scope does.
func ValidDotnetPackage(id string) bool { return dotnetPackagePattern.MatchString(id) }

// olderCopyPattern: a winget package id and a version as the uninstall list writes them. Nothing of it becomes a path or
// an argument: the agent looks it up among the copies it found itself.
var olderCopyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}/[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)

// ValidOlderCopy reports whether key names an older copy as an older scope does.
func ValidOlderCopy(key string) bool { return olderCopyPattern.MatchString(key) }

// runnerVersionPattern: a hash of a runner's folder and a version as its version folders carry it (secinv.RunnerKey).
// Nothing of it becomes a path or an argument: the agent looks it up among the versions it found itself.
var runnerVersionPattern = regexp.MustCompile(`^[0-9a-f]{12}/[0-9]{1,9}(?:\.[0-9]{1,9}){1,3}$`)

// ValidRunnerVersion reports whether key names a version of a runner as a runner scope does.
func ValidRunnerVersion(key string) bool { return runnerVersionPattern.MatchString(key) }

// ValidAppID reports whether id is a well-formed app id (lowercase, digits, "_" and "-", at most 32 characters).
// Location ids follow the same rules.
func ValidAppID(id string) bool { return appIDPattern.MatchString(id) }

// ParseScope reads "security", "all", "programs", "app:<id>", "pkg:<location>", "pkg:<location>/<name>",
// "deps:<location>", "image:<project>/<service>", "images", "dotnet:<package>", "older:<winget package>/<version>",
// "runner:<folder>/<version>" or "old_files:<folder>".
func ParseScope(s string) (Scope, bool) {
	switch {
	case s == string(ScopeSecurity):
		return Scope{Kind: ScopeSecurity}, true
	case s == string(ScopeAll):
		return Scope{Kind: ScopeAll}, true
	case s == string(ScopePrograms):
		return Scope{Kind: ScopePrograms}, true
	case s == string(ScopeImages):
		return Scope{Kind: ScopeImages}, true
	case strings.HasPrefix(s, "image:"):
		project, service, ok := strings.Cut(strings.TrimPrefix(s, "image:"), "/")
		if !ok || !ComposeProjectPattern.MatchString(project) || !ComposeServicePattern.MatchString(service) {
			return Scope{}, false
		}
		return Scope{Kind: ScopeImage, Project: project, Service: service}, true
	case strings.HasPrefix(s, "app:") && ValidAppID(strings.TrimPrefix(s, "app:")):
		return Scope{Kind: ScopeApp, App: strings.TrimPrefix(s, "app:")}, true
	case strings.HasPrefix(s, "pkg:"):
		loc, name, named := strings.Cut(strings.TrimPrefix(s, "pkg:"), "/")
		if !ValidAppID(loc) || named && !PackageNamePattern.MatchString(name) {
			return Scope{}, false
		}
		return Scope{Kind: ScopePkg, Location: loc, Package: name}, true
	case strings.HasPrefix(s, "deps:") && ValidAppID(strings.TrimPrefix(s, "deps:")):
		return Scope{Kind: ScopeDeps, Location: strings.TrimPrefix(s, "deps:")}, true
	case strings.HasPrefix(s, "dotnet:") && ValidDotnetPackage(strings.TrimPrefix(s, "dotnet:")):
		return Scope{Kind: ScopeDotnet, Package: strings.TrimPrefix(s, "dotnet:")}, true
	case strings.HasPrefix(s, "older:") && ValidOlderCopy(strings.TrimPrefix(s, "older:")):
		return Scope{Kind: ScopeOlder, Package: strings.TrimPrefix(s, "older:")}, true
	case strings.HasPrefix(s, "runner:") && ValidRunnerVersion(strings.TrimPrefix(s, "runner:")):
		return Scope{Kind: ScopeRunner, Package: strings.TrimPrefix(s, "runner:")}, true
	case strings.HasPrefix(s, "old_files:") && ValidAppID(strings.TrimPrefix(s, "old_files:")):
		return Scope{Kind: ScopeOldFiles, Package: strings.TrimPrefix(s, "old_files:")}, true
	}
	return Scope{}, false
}

func (s Scope) String() string {
	switch s.Kind {
	case ScopeApp:
		return "app:" + s.App
	case ScopePkg:
		if s.Package != "" {
			return "pkg:" + s.Location + "/" + s.Package
		}
		return "pkg:" + s.Location
	case ScopeDeps:
		return "deps:" + s.Location
	case ScopeImage:
		return "image:" + s.Project + "/" + s.Service
	case ScopeDotnet:
		return "dotnet:" + s.Package
	case ScopeOlder:
		return "older:" + s.Package
	case ScopeRunner:
		return "runner:" + s.Package
	case ScopeOldFiles:
		return "old_files:" + s.Package
	}
	return string(s.Kind)
}

// Removes reports whether the scope names what a remove job takes away (ADR-0228, ADR-0236, ADR-0238, ADR-0248) rather
// than an install.
func (s Scope) Removes() bool {
	return s.Kind == ScopeDotnet || s.Kind == ScopeOlder || s.Kind == ScopeRunner || s.Kind == ScopeOldFiles
}

// Images reports whether the scope updates container images (ADR-0119) rather than packages.
func (s Scope) Images() bool { return s.Kind == ScopeImage || s.Kind == ScopeImages }
