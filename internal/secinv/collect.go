package secinv

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"slices"
	"strings"
	"time"
)

// Options of one inventory.
type Options struct {
	Node         string
	AgentVersion string
	// Roots: further folders with applications, searched with their subfolders (absolute local paths).
	Roots []string
	// AllDrives: search every local fixed disk, the user profiles included, instead of the known locations and Roots
	// only (ADR-0232).
	AllDrives bool
	// Findings: the findings the list has for this host, nil without a list. List describes the list.
	Findings []Finding
	List     *ListInfo
	Scopes   Scopes
	// WithoutWinget leaves winget out (WingetNotAsked): what uses .NET does not depend on it.
	WithoutWinget bool
	Now           func() time.Time
}

// Scopes: what this host's policy lets an install job do, so that a remedy says whether Vördr can carry it out.
type Scopes struct {
	Allowed []string          `json:"allowed"` // install.allowed_scopes
	Apps    map[string]string `json:"apps"`    // winget package id in lower case -> id of the app with source winget-package
	// Held: the winget package ids, in lower case, that install.hold keeps from every install (ADR-0229).
	Held []string `json:"held,omitempty"`
	// RemoveDotnet: a remove job may take away a .NET package nothing needs (remove.unused_dotnet, ADR-0228).
	RemoveDotnet bool `json:"removeDotnet,omitempty"`
	// RemoveOlder: a remove job may uninstall an older copy beside the newest version (remove.older_copies, ADR-0236).
	RemoveOlder bool `json:"removeOlder,omitempty"`
	// RemoveRunner: a remove job may take away a version a runner's update left (remove.older_runner_versions, ADR-0238).
	RemoveRunner bool `json:"removeRunner,omitempty"`
}

// environment: the folders the inventory starts from.
type environment struct {
	programFiles, programFiles86, programData, systemDrive, windows string
}

func readEnvironment(sys System) environment {
	e := environment{programFiles: sys.Getenv("ProgramFiles"), programFiles86: sys.Getenv("ProgramFiles(x86)"),
		programData: sys.Getenv("ProgramData"), systemDrive: sys.Getenv("SystemDrive"), windows: sys.Getenv("SystemRoot")}
	if e.systemDrive == "" {
		e.systemDrive = "C:"
	}
	if e.windows == "" {
		e.windows = e.systemDrive + `\Windows`
	}
	return e
}

// inventory is everything the checks of findings look at.
type inventory struct {
	// remote: an inventory the host reported, checked at the hub; sys is nil and nothing is read (Match).
	remote     bool
	sys        System
	env        environment
	roots      []dotnetRoot
	starters   []Starter
	modules    []Module
	products   []InstalledProduct
	frameworks []framework
	sdks       map[string][]string // installedSDKs
	apps       []appInfo
	runtimes   []Runtime // in the order of frameworks
	packages   []DotnetPackage
	older      []OlderCopy
	runners    []Runner
	libraries  []Library
	winget     WingetList
	warnings   []string
	scan       Scan
}

type appInfo struct {
	Application
	uses map[string]bool // useKey of every release it would run on
}

// Run reads the inventory and checks the findings against it.
func Run(ctx context.Context, sys System, opt Options) Report {
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	inv := collect(ctx, sys, opt, opt.Findings)
	in := inv.export(opt, started)
	rep := Report{Format: Format, Host: in.Host, Scan: in.Scan, FindingsList: opt.List, Dotnet: in.Dotnet,
		OpenSSL: in.OpenSSL, Winget: in.Winget, Findings: []FindingCheck{}, Warnings: in.Warnings}
	for _, f := range opt.Findings {
		rep.Findings = append(rep.Findings, inv.check(f, opt.Scopes, started))
	}
	rep.Scan.Seconds = math.Round(now().Sub(started).Seconds()*10) / 10
	return rep
}

// Collect reads the inventory without a list, with what a check of findings needs (Inventory): what the agent sends
// the hub, which checks a client's list against it with Match (ADR-0216).
func Collect(ctx context.Context, sys System, opt Options) Inventory {
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	inv := collect(ctx, sys, opt, nil)
	in := inv.export(opt, started)
	in.Scan.Seconds = math.Round(now().Sub(started).Seconds()*10) / 10
	return in
}

// export is the inventory as it is reported, with the support of every runtime as of started.
func (inv *inventory) export(opt Options, started time.Time) Inventory {
	in := Inventory{
		Format: Format,
		Host: Host{Name: inv.sys.Getenv("COMPUTERNAME"), Node: opt.Node, AgentVersion: opt.AgentVersion,
			Elevated: inv.sys.Elevated(), At: started.UTC().Format(time.RFC3339)},
		Scan:           inv.scan,
		Dotnet:         Dotnet{Runtimes: inv.runtimes, Applications: make([]Application, 0, len(inv.apps)), Packages: inv.packages},
		OpenSSL:        inv.libraries,
		Winget:         WingetState{State: inv.winget.State, Packages: len(inv.winget.Packages)},
		Warnings:       append([]string{}, inv.warnings...),
		Products:       append([]InstalledProduct{}, inv.products...),
		WingetPackages: append([]WingetPackage{}, inv.winget.Packages...),
		OlderCopies:    inv.older,
		Runners:        inv.runners,
		Folders:        Folders{Windows: inv.env.windows, Dotnet: []DotnetRoot{}},
		Scopes:         opt.Scopes,
	}
	for _, r := range inv.roots {
		in.Folders.Dotnet = append(in.Folders.Dotnet, DotnetRoot{Path: r.Path, Architecture: r.Arch})
	}
	if in.Scopes.Allowed == nil {
		in.Scopes.Allowed = []string{}
	}
	if in.Scopes.Apps == nil {
		in.Scopes.Apps = map[string]string{}
	}
	for _, a := range inv.apps {
		in.Dotnet.Applications = append(in.Dotnet.Applications, a.Application)
	}
	if v := inv.aspNetCoreModule(); v != "" {
		in.Dotnet.AspNetCoreModule = &v
	}
	for i := range inv.runtimes {
		inv.runtimes[i].Support, inv.runtimes[i].SupportEnds = support(inv.frameworks[i].Version.major(), started)
	}
	return in
}

func (inv *inventory) warn(code string) {
	if !slices.Contains(inv.warnings, code) {
		inv.warnings = append(inv.warnings, code)
	}
}

func collect(ctx context.Context, sys System, opt Options, findings []Finding) *inventory {
	inv := &inventory{sys: sys, env: readEnvironment(sys), scan: Scan{Method: MethodKnownLocations}}
	env := inv.env
	if !sys.Elevated() {
		inv.warn(WarnNotElevated)
	}
	if sys.MachineEnv("DOTNET_ROLL_FORWARD") != "" {
		inv.warn(WarnMachineRollForward)
	}

	inv.readStarters()
	var denied []string
	inv.modules, denied, inv.scan.ProtectedProcesses = sys.Modules()
	inv.scan.UnreadableProcessNames = []string{}
	if len(denied) > 0 {
		inv.scan.UnreadableProcesses = len(denied)
		slices.Sort(denied)
		inv.scan.UnreadableProcessNames = slices.Compact(denied)
	}
	if len(denied) > 0 || inv.scan.ProtectedProcesses > 0 {
		inv.warn(WarnModulesUnreadable)
	}
	inv.products = sys.Products()
	inv.readVersionFolders()
	inv.readRunners()

	// Where to look: the program folders, ProgramData and inetpub with their subfolders, the folders of the starters
	// and the version folders of the runners, and without subfolders System32, SysWOW64 and the folders of the findings'
	// paths.
	var recursive, flat []string
	for _, r := range opt.Roots {
		if r = cleanPath(r); localPath(r) {
			recursive = append(recursive, r)
		}
	}
	for _, s := range inv.starters {
		recursive = append(recursive, s.Dir)
	}
	for _, r := range inv.runners {
		// The search follows no link, so it reaches a runner's versions only here: externals of every version, bin of
		// those beside the current one. The current bin is the folder of the runner's service, searched as a starter's.
		if r.Current != "" {
			recursive = append(recursive, joinPath(r.Dir, "externals."+r.Current))
		}
		for _, v := range r.Beside {
			for _, f := range v.Folders {
				recursive = append(recursive, joinPath(r.Dir, f))
			}
		}
	}
	for _, d := range []string{env.programFiles, env.programFiles86, env.programData, joinPath(env.systemDrive, "inetpub")} {
		if d != "" {
			recursive = append(recursive, d)
		}
	}
	flat = append(flat, joinPath(env.windows, "System32"), joinPath(env.windows, "SysWOW64"))
	for _, f := range findings {
		for _, p := range f.Paths {
			if p = cleanPath(p); localPath(p) && sys.FixedDrive(p) {
				flat = append(flat, dirOf(p))
			}
		}
	}
	exclude, drives := []string{env.windows}, []string{env.systemDrive}
	if opt.AllDrives {
		// Every local fixed disk. Of Windows itself only the profiles of the accounts services run as.
		inv.scan.Method, inv.scan.UserProfiles = MethodAllDrives, true
		drives = sys.FixedDrives()
		if len(drives) == 0 {
			inv.warn(WarnScanIncomplete)
		}
		recursive = append(recursive, drives...)
		recursive = append(recursive, joinPath(env.windows, "ServiceProfiles"),
			joinPath(env.windows, "System32", "config", "systemprofile"),
			joinPath(env.windows, "SysWOW64", "config", "systemprofile"))
	} else {
		exclude = append(exclude, joinPath(env.systemDrive, "Users"))
	}
	for _, d := range drives {
		exclude = append(exclude, joinPath(d, "$Recycle.Bin"), joinPath(d, "System Volume Information"))
	}
	s := &search{sys: sys, files: map[string]string{}, seen: map[string]bool{}}
	for _, d := range recursive {
		s.walk(ctx, d, true, exclude)
	}
	for _, d := range flat {
		s.walk(ctx, d, false, nil)
	}
	if ctx.Err() != nil {
		inv.warn(WarnScanIncomplete) // the time ran out: what the search did not reach is missing from the report
	}
	inv.scan.UnreadableDirectories = s.unreadable
	inv.scan.Searched, inv.scan.Unsearched, inv.scan.UnsearchedCut = s.searched, s.unsearched, s.cut
	for _, x := range exclude {
		switch {
		case x == "":
		case !reportable(x):
			inv.scan.Unsearched, inv.scan.UnsearchedCut = nil, true
		default:
			inv.scan.Excluded = append(inv.scan.Excluded, x)
		}
	}

	inv.roots = []dotnetRoot{{Path: joinPath(env.programFiles, "dotnet"), Arch: "x64"}}
	if env.programFiles86 != "" {
		inv.roots = append(inv.roots, dotnetRoot{Path: joinPath(env.programFiles86, "dotnet"), Arch: "x86"})
	}
	if env.programFiles == "" {
		inv.roots = inv.roots[1:]
	}
	inv.frameworks = installedFrameworks(sys, inv.roots)
	inv.sdks = installedSDKs(sys, inv.roots)
	inv.readApplications(s.ordered())
	inv.readRuntimes()
	inv.readPackages()
	inv.readLibraries(s.ordered(), findings)
	inv.winget = WingetList{State: WingetNotAsked}
	if !opt.WithoutWinget {
		inv.winget = sys.Winget(ctx)
	}
	if inv.winget.State != WingetOK && inv.winget.State != WingetNotAsked {
		inv.warn(WarnWingetUnavailable)
	}
	inv.readOlderCopies()
	return inv
}

// readStarters finds what starts applications: the sites of IIS, the services and the scheduled tasks.
func (inv *inventory) readStarters() {
	sys, env := inv.sys, inv.env
	expand := func(s string) string { return expandPercent(s, sys.Getenv) }
	// What lies in Windows itself or on a drive root says nothing about one application.
	var starters []Starter
	iisConfig := joinPath(env.windows, "System32", "inetsrv", "config", "applicationHost.config")
	if raw, found, err := readSmall(sys, iisConfig, maxTaskBytes*16); found {
		if s, perr := iisStarters(raw, expand); err == nil && perr == nil {
			starters = append(starters, s...)
		} else {
			inv.warn(WarnIISConfigUnreadable)
		}
	}
	for _, svc := range sys.Services() {
		if exe, dll, ok := splitCommandLine(svc.ImagePath, expand); ok {
			starters = append(starters, Starter{Kind: "service", Name: svc.Name, Dir: commandDir(exe, dll)})
		}
	}
	tasks, unreadable := taskStarters(sys, joinPath(env.windows, "System32", "Tasks"), expand)
	if unreadable {
		inv.warn(WarnTasksUnreadable)
	}
	starters = append(starters, tasks...)
	for _, s := range starters {
		s.Dir = cleanPath(s.Dir)
		if localPath(s.Dir) && !under(s.Dir, env.windows) {
			inv.starters = append(inv.starters, s)
		}
	}
}

// readSmall reads a file up to max bytes. found is false when it does not exist.
func readSmall(sys System, path string, max int64) (raw []byte, found bool, err error) {
	f, err := sys.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	raw, err = io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(raw)) > max {
		err = errors.New("too large")
	}
	return raw, true, err
}

// search collects the files of interest: OpenSSL by name, and runtimeconfig.json of applications.
type search struct {
	sys        System
	files      map[string]string // pathKey -> path
	order      []string
	seen       map[string]bool
	unreadable int
	// What the inventory says of the search (Scan.Searched, Unsearched, UnsearchedCut).
	searched   []SearchedFolder
	unsearched []string
	cut        bool
}

func (s *search) skipped(path string) { skip(&s.unsearched, &s.cut, path) }

// skip notes a path the search did not enter or read; past MaxUnsearched, or with a path the report cannot carry, the
// whole list is cut and no missing library counts as gone.
func skip(list *[]string, cut *bool, path string) {
	switch {
	case *cut:
	case len(*list) >= MaxUnsearched || !reportable(path):
		*cut, *list = true, nil
	default:
		*list = append(*list, path)
	}
}

func wanted(name string) bool {
	return opensslName.MatchString(name) || strings.HasSuffix(strings.ToLower(name), ".runtimeconfig.json")
}

// walk searches start, with its subfolders when recurse is set. A folder named explicitly is searched in full, also
// below an excluded one (a service under the user profiles); junctions and links are not followed. Only a folder on a
// local fixed disk is searched: a network drive would make the agent connect as the machine account. A path the report
// cannot carry (reportable) counts as a folder that could not be read: the hub would refuse the whole inventory.
func (s *search) walk(ctx context.Context, start string, recurse bool, exclude []string) {
	start = cleanPath(start)
	if start == "" || !s.sys.FixedDrive(start) {
		return
	}
	if !slices.ContainsFunc(s.searched, func(f SearchedFolder) bool { return f.Recursive == recurse && samePath(f.Path, start) }) {
		if !reportable(start) {
			s.cut, s.unsearched = true, nil
		} else {
			s.searched = append(s.searched, SearchedFolder{Path: start, Recursive: recurse})
		}
	}
	var skip []string
	for _, x := range exclude {
		if x != "" && !under(start, x) {
			skip = append(skip, x)
		}
	}
	stack := []string{start}
	for len(stack) > 0 && ctx.Err() == nil {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		key := pathKey(dir) + "|" + map[bool]string{true: "r", false: "f"}[recurse]
		if s.seen[key] {
			continue
		}
		s.seen[key] = true
		entries, err := s.sys.ReadDir(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			s.unreadable++
			s.skipped(dir)
			continue
		}
		for _, e := range entries {
			path := joinPath(dir, e.Name)
			switch {
			case e.Reparse:
				if (e.Dir && recurse) || (!e.Dir && wanted(e.Name)) {
					s.skipped(path) // not followed: what lies behind it is not known
				}
			case e.Dir && recurse && !slices.ContainsFunc(skip, func(x string) bool { return under(path, x) }):
				if !reportable(path) {
					s.unreadable++
					s.skipped(dir) // the folder the report can name instead
					continue
				}
				stack = append(stack, path)
			case !e.Dir && wanted(e.Name):
				if !reportable(path) {
					s.unreadable++
					s.skipped(dir)
					continue
				}
				if k := pathKey(path); s.files[k] == "" {
					s.files[k] = path
					s.order = append(s.order, path)
				}
			}
		}
	}
}

// ordered: the files found, sorted by path.
func (s *search) ordered() []string {
	out := slices.Clone(s.order)
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(pathKey(a), pathKey(b)) })
	return out
}

func (inv *inventory) underDotnet(path string) bool {
	return slices.ContainsFunc(inv.roots, func(r dotnetRoot) bool { return under(path, r.Path) })
}

// hostedBy: the starters whose folder holds dir.
func (inv *inventory) hostedBy(dir string) []string {
	out := []string{}
	for _, s := range inv.starters {
		if l := s.Label(); under(dir, s.Dir) && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return out
}

func (inv *inventory) readApplications(files []string) {
	sdks := copiedSDKs(files)
	for _, file := range files {
		name := baseOf(file)
		if !strings.HasSuffix(strings.ToLower(name), ".runtimeconfig.json") || inv.underDotnet(file) ||
			copiedFramework(file) || slices.ContainsFunc(sdks, func(d string) bool { return under(file, d) }) {
			continue // the SDK and the shared frameworks bring their own; they are no application of this host
		}
		cfg, ok := readConfig(inv.sys, file)
		dir := dirOf(file)
		a := appInfo{Application: Application{Name: name[:len(name)-len(".runtimeconfig.json")], Directory: dir,
			RuntimeConfig: file, Readable: ok, SelfContained: cfg.SelfContained, Frameworks: []Requested{},
			HostedBy: inv.hostedBy(dir)}, uses: map[string]bool{}}
		if ok && cfg.RollForward != "" {
			rf := cfg.RollForward
			a.RollForward = &rf
		}
		if ok && !cfg.SelfContained {
			for _, fx := range cfg.Frameworks {
				r := Requested{Name: fx.Name, Requested: fx.Version}
				// A runtimeconfig does not say 32 or 64 bit: each architecture resolves the request among its own
				// releases, and the application counts for what it would take in either. ResolvesTo names the first,
				// 64-bit where there is one.
				for _, root := range inv.roots {
					chain := resolveChain(inv.sys, inv.frameworksOf(root.Arch), fx.Name, fx.Version, cfg.RollForward, 0)
					if len(chain) > 0 && r.ResolvesTo == nil {
						v := chain[0].Version.Text
						r.ResolvesTo = &v
					}
					for _, f := range chain {
						a.uses[useKey(*f)] = true
					}
				}
				a.Frameworks = append(a.Frameworks, r)
			}
		}
		inv.apps = append(inv.apps, a)
	}
}

// frameworksOf: the installed releases of one architecture.
func (inv *inventory) frameworksOf(arch string) []framework {
	var out []framework
	for _, f := range inv.frameworks {
		if f.Arch == arch {
			out = append(out, f)
		}
	}
	return out
}

// useKey: how an application remembers a release it would run on.
func useKey(f framework) string { return f.Name + "|" + f.Version.Text + "|" + f.Arch }

func (inv *inventory) readRuntimes() {
	inv.runtimes = make([]Runtime, 0, len(inv.frameworks))
	for _, f := range inv.frameworks {
		r := Runtime{Name: f.Name, Version: f.Version.Text, Architecture: f.Arch, Path: f.Path,
			InstalledBy: installedBy(f, inv.products), UsedBy: []string{}, UnhostedApplications: []string{},
			LoadedBy: []string{}, SupersededBy: inv.supersededBy(f)}
		users := 0
		for _, a := range inv.apps {
			if !a.uses[useKey(f)] {
				continue
			}
			users++
			if len(a.HostedBy) > 0 {
				r.UsedBy = append(r.UsedBy, a.Name+" ("+strings.Join(a.HostedBy, "; ")+")")
			} else {
				r.UnhostedApplications = append(r.UnhostedApplications, a.RuntimeConfig)
			}
		}
		for _, m := range inv.modules {
			if under(m.Path, f.Path) && !slices.Contains(r.LoadedBy, m.Label) {
				r.LoadedBy = append(r.LoadedBy, m.Label)
			}
		}
		slices.Sort(r.LoadedBy)
		switch {
		case len(r.UsedBy) > 0 || len(r.LoadedBy) > 0:
			r.Assessment = AssessInUse
		case users > 0:
			r.Assessment = AssessOnlyUnhosted
		default:
			r.Assessment = AssessNoUse
		}
		inv.runtimes = append(inv.runtimes, r)
	}
}

// owner: the installed product whose folder holds path, the innermost one.
func (inv *inventory) owner(path string) *InstalledProduct {
	var best *InstalledProduct
	for i := range inv.products {
		p := &inv.products[i]
		if p.Location != "" && localPath(cleanPath(p.Location)) && under(path, p.Location) &&
			(best == nil || len(cleanPath(p.Location)) > len(cleanPath(best.Location))) {
			best = p
		}
	}
	return best
}

// programFolder: the folder of the program a starter in dir belongs to. A program that starts from a folder bin has its
// other parts beside that folder, not in it. A folder that holds the programs of others, or a drive, is no program's.
func (inv *inventory) programFolder(dir string) string {
	parent := dirOf(dir)
	if !strings.EqualFold(baseOf(dir), "bin") || isDriveRoot(parent) {
		return dir
	}
	for _, shared := range []string{inv.env.programFiles, inv.env.programFiles86, inv.env.programData, inv.env.windows} {
		if shared != "" && under(shared, parent) {
			return dir
		}
	}
	return parent
}

// belongsTo: the starters whose program's folder holds path, and the applications whose folder does.
func (inv *inventory) belongsTo(path string) []string {
	out := []string{}
	left := inv.leftByRunner(path)
	for _, s := range inv.starters {
		if l, folder := s.Label(), inv.programFolder(s.Dir); under(path, folder) && !samePath(folder, left) && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	for _, a := range inv.apps {
		if l := "application " + a.Name; under(path, a.Directory) && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return out
}

// loadedBy: the processes that have loaded exactly this file.
func (inv *inventory) loadedBy(path string) []string {
	out := []string{}
	for _, m := range inv.modules {
		if samePath(m.Path, path) && !slices.Contains(out, m.Label) {
			out = append(out, m.Label)
		}
	}
	slices.Sort(out)
	return out
}

func (inv *inventory) readLibraries(files []string, findings []Finding) {
	inv.libraries = []Library{}
	for _, file := range files {
		if !opensslName.MatchString(baseOf(file)) {
			continue
		}
		st, err := inv.sys.Stat(file)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			skip(&inv.scan.Unsearched, &inv.scan.UnsearchedCut, file) // there, but not to be read: not gone
		}
		if err != nil || st.Dir {
			continue // gone since the folder was listed
		}
		vi := inv.sys.FileVersion(file)
		l := Library{Path: file, FileVersion: opt(vi.FileVersion), ProductVersion: opt(vi.ProductVersion),
			ProductName: opt(vi.ProductName), Company: opt(vi.Company), Size: st.Size,
			ModifiedUTC: st.Modified.UTC().Format(time.RFC3339), SHA256: opt(hashFile(inv.sys, file)),
			BelongsTo: inv.belongsTo(file), LoadedBy: inv.loadedBy(file), IdenticalTo: []string{}}
		if vi.FileVersion == "" {
			l.EmbeddedVersion = opt(embeddedOf(inv.sys, file))
		}
		owner := inv.owner(file)
		if owner == nil && len(l.BelongsTo) == 0 && !under(file, inv.env.windows) {
			l.BelongsTo = programsBeside(inv.sys, file)
		}
		if owner != nil {
			l.Owner = opt(strings.TrimSpace(owner.Name + " " + owner.Version))
		}
		for _, f := range findings {
			if slices.ContainsFunc(f.Paths, func(p string) bool { return samePath(p, file) }) {
				l.FindingPath = true
			}
		}
		switch {
		case len(l.LoadedBy) > 0:
			l.Assessment = AssessLoaded
		case len(l.BelongsTo) > 0:
			l.Assessment = AssessInAppFolder
		case owner != nil:
			l.Assessment = AssessPartOfProduct
		default:
			l.Assessment = AssessNoOwner
		}
		inv.libraries = append(inv.libraries, l)
	}
	// The same file in several places: often an installer that copied it into System32 as well.
	for i := range inv.libraries {
		for j := range inv.libraries {
			a, b := inv.libraries[i], inv.libraries[j]
			if i != j && a.SHA256 != nil && b.SHA256 != nil && *a.SHA256 == *b.SHA256 {
				inv.libraries[i].IdenticalTo = append(inv.libraries[i].IdenticalTo, b.Path)
			}
		}
	}
}

func (inv *inventory) aspNetCoreModule() string {
	path := joinPath(inv.env.programFiles, "IIS", "Asp.Net Core Module", "V2", "aspnetcorev2.dll")
	if inv.env.programFiles == "" {
		return ""
	}
	if _, err := inv.sys.Stat(path); err != nil {
		return ""
	}
	return inv.sys.FileVersion(path).FileVersion
}

// opt: nil for "", so that the report says null where nothing was found.
func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
