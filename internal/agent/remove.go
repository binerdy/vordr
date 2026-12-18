package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/source/winget"
	"github.com/psewar/vordr/internal/wire"
)

// Removing a .NET package nothing needs (verb remove, ADR-0228). The job names a package and its version; what that is
// on this host, whether something needs it and which program uninstalls it, the agent reads itself, right before. It
// never restarts the host.

// DotnetRemover is what a removal does on the host; tests hand in fakes.
type DotnetRemover struct {
	// Inventory reads the host anew, without winget, to decide before the removal.
	Inventory func(ctx context.Context) secinv.Inventory
	// Installed reads it after the removal, to verify. What is installed does not depend on the search for applications, so
	// it never searches all drives.
	Installed func(ctx context.Context) secinv.Inventory
	// Busy: Windows Installer is in another installation.
	Busy func() bool
	// OpenFile names a program or library below dir that a process has open, "" when there is none. It also sees the
	// processes that do not show their modules.
	OpenFile func(ctx context.Context, dir string) (string, error)
	// Uninstall starts a package's own installer to uninstall it, with a log at logFile.
	Uninstall func(ctx context.Context, installer, logFile string) runner.Result
}

// NewDotnetRemover is nil where nothing may be removed: without remove.unused_dotnet, on anything but Windows, and
// for an agent without an administrator's rights.
func NewDotnetRemover(cfg policy.Config, version string) *DotnetRemover {
	sys, ok := secinv.Local()
	if !cfg.Remove.UnusedDotnet || !ok || !sys.Elevated() {
		return nil
	}
	opt := securityOptions(cfg, version)
	opt.WithoutWinget = true
	installed := opt
	installed.AllDrives = false
	return &DotnetRemover{
		Inventory: func(ctx context.Context) secinv.Inventory { return collectSecurity(ctx, sys, opt) },
		Installed: func(ctx context.Context) secinv.Inventory { return collectSecurity(ctx, sys, installed) },
		Busy:      winget.New().Busy,
		OpenFile:  openFile,
		Uninstall: func(ctx context.Context, installer, logFile string) runner.Result {
			return runner.Exec{}.Run(ctx, nil, installer, uninstallArgs(logFile)...)
		},
	}
}

// uninstallArgs: what Microsoft's .NET installers take to uninstall themselves without a window. /norestart: without
// it, /quiet lets the installer restart the host on its own.
func uninstallArgs(logFile string) []string {
	return []string{"/uninstall", "/quiet", "/norestart", "/log", logFile}
}

// Exit codes of Microsoft's .NET installers (those of Windows Installer).
const (
	exitInstallerBusy   = 1618 // another installation is going on; nothing was changed
	exitRebootInitiated = 1641
	exitRebootRequired  = 3010
)

// Progress of a removal in percent: the check, the uninstall, the verification.
const (
	pctRemoveChecked     = 40
	pctRemoveUninstalled = 70
)

// removal is what a remove job takes away: a .NET package, an older copy of a program, or a runner's older version.
type removal interface {
	// check looks the job's package up on the host right before, and refuses with a code when it is not there (any
	// more), something needs it, or it cannot be told. name is what the run and its log call it.
	check(ctx context.Context) (name string, code protocol.Code, detail string)
	busy() bool
	// uninstall runs its uninstaller, with a log at logFile.
	uninstall(ctx context.Context, logFile string) runner.Result
	// verify says what the host looks like after it, never the exit code alone.
	verify(ctx context.Context, res runner.Result, ranOut bool) (protocol.Code, string)
}

// removalOf is the removal a remove job asks for, within the local policy; a code when there is none.
func (c *Client) removalOf(j protocol.Job) (removal, protocol.Code) {
	scope, _ := protocol.ParseScope(j.Scope) // VerifyJob accepts remove only with a scope that names what goes
	switch {
	case scope.Kind == protocol.ScopeOlder && !c.Cfg.Remove.OlderCopies,
		scope.Kind == protocol.ScopeDotnet && !c.Cfg.Remove.UnusedDotnet,
		scope.Kind == protocol.ScopeRunner && !c.Cfg.Remove.OlderRunnerVersions:
		return nil, protocol.CodeRejectedNotAllowed
	case scope.Kind == protocol.ScopeRunner && c.RunnerRemover != nil:
		return &runnerRemoval{r: c.RunnerRemover, key: scope.Package}, ""
	case scope.Kind == protocol.ScopeOlder && c.OlderRemover != nil:
		return &olderRemoval{r: c.OlderRemover, key: scope.Package}, ""
	case scope.Kind == protocol.ScopeDotnet && c.Remover != nil:
		return &dotnetRemoval{r: c.Remover, id: scope.Package}, ""
	}
	return nil, protocol.CodeRejectedUnsupported
}

// removeRun carries out a remove job: the local policy as for an install (design 6.1), what it names looked up on the
// host right before, the check that nothing needs it or has it open, its own uninstaller, and a second look that says
// whether it is gone.
func (c *Client) removeRun(j protocol.Job) (code protocol.Code, detail string, summary *wire.RunSummary, journaled bool) {
	if scope, _ := protocol.ParseScope(j.Scope); scope.Kind == protocol.ScopeOldFiles {
		return c.removeOldRun(j, scope.Package) // files, not a package: its own run (ADR-0248)
	}
	in := c.Cfg.Install
	what, code := c.removalOf(j)
	switch {
	case code != "":
		return code, "", nil, false
	case c.windowClosed(in.Window, j):
		return protocol.CodeRejectedOutsideWindow, "", nil, false
	case c.tooSoon():
		return protocol.CodeRejectedRateLimited, "", nil, false
	}
	if !c.checkMu.TryLock() {
		return protocol.CodeRejectedBusy, "", nil, false
	}
	defer c.checkMu.Unlock()

	say := c.progressSender(j.ID)
	say(phaseAt(protocol.PhasePrechecking, 0))
	timeout := time.Duration(in.TimeoutMin) * time.Minute
	root := c.root()
	ctx, cancel := context.WithTimeout(root, timeout)
	defer cancel()
	start := c.Now()
	name, code, detail := what.check(ctx)
	switch {
	case root.Err() != nil:
		return protocol.CodeInterrupted, "", nil, false
	case ctx.Err() != nil:
		return protocol.CodeTimeout, "install.timeout_min reached before anything was removed", nil, false
	case code != "":
		return code, detail, nil, false
	case what.busy():
		return protocol.CodeRejectedBusy, "Windows Installer is in another installation", nil, false
	}
	if err := c.startJournal(j, nil); err != nil {
		// Without the journal an interrupted run would go unnoticed; better not start.
		return protocol.CodeFailedPackageManager, "run journal not written: " + err.Error(), nil, false
	}
	journaled = true
	say(source.Progress{Phase: protocol.PhaseInstalling, Percent: pctRemoveChecked, Item: name})
	// An uninstall is never stopped half way by a stop request; only its own time limit ends it.
	after := context.WithoutCancel(root)
	runCtx, stop := context.WithTimeout(after, 2*timeout)
	res, log := c.uninstall(runCtx, name, what)
	ranOut := runCtx.Err() != nil
	stop()

	say(phaseAt(protocol.PhaseVerifying, pctRemoveUninstalled))
	code, detail = what.verify(after, res, ranOut)
	if c.Health != nil && (code == protocol.CodeOK || code == protocol.CodeOKRebootRequired) {
		say(phaseAt(protocol.PhaseVerifying, 97))
		if failed := c.Health.Settle(after); failed != "" {
			c.Log.Printf("job %s: health after the run: %s", j.ID, failed)
			code, detail = protocol.CodeFailedHealth, "health: "+failed
		}
	}
	summary = &wire.RunSummary{PackageCount: 1, Seconds: int(c.Now().Sub(start).Seconds()), Packages: []string{name}}
	summary.LogFile = c.writeRunLog(j.ID, log)
	c.Log.Printf("job %s remove %s: %s in %s, log %s", j.ID, j.Scope, name, time.Duration(summary.Seconds)*time.Second,
		summary.LogFile)
	c.checkLocked(after, sender(c.sendNow)) // and with it the inventory the hub offers the next removal from
	return code, detail, summary, journaled
}

// uninstall runs the uninstaller and returns its result with its log.
func (c *Client) uninstall(ctx context.Context, name string, what removal) (runner.Result, []byte) {
	dir, err := os.MkdirTemp(c.Cfg.StateDir, "remove-")
	if err != nil {
		return runner.Result{Err: err}, nil
	}
	defer os.RemoveAll(dir) // an installer may write a log per part beside its own
	logFile := filepath.Join(dir, "uninstall.log")
	res := what.uninstall(ctx, logFile)
	log, err := os.ReadFile(logFile)
	if err != nil {
		c.Log.Printf("uninstall log of %s: %v", name, err)
	}
	return res, log
}

// stillThere is the result of an uninstall after which the package is still installed.
func stillThere(name string, res runner.Result, ranOut bool) (protocol.Code, string) {
	how := fmt.Sprintf("exit code %d", res.ExitCode)
	if !res.Ran() {
		how = res.Err.Error()
	}
	switch {
	case ranOut:
		return protocol.CodeTimeout, "time limit reached while uninstalling " + name
	case res.Ran() && res.ExitCode == exitInstallerBusy:
		return protocol.CodeRejectedBusy, "Windows Installer is in another installation"
	case !res.Ran() || res.ExitCode != 0 && !wantsReboot(res):
		return protocol.CodeFailedPackageManager, name + ": " + how
	}
	return protocol.CodeFailedVerification, name + " is still installed (" + how + ")"
}

// wantsReboot: files that were open go with the next restart.
func wantsReboot(res runner.Result) bool {
	return res.Ran() && (res.ExitCode == exitRebootRequired || res.ExitCode == exitRebootInitiated)
}

// dotnetRemoval is the removal of a .NET package nothing needs (ADR-0228).
type dotnetRemoval struct {
	r   *DotnetRemover
	id  string // the package as the job names it
	pkg secinv.DotnetPackage
}

func (d *dotnetRemoval) check(ctx context.Context) (string, protocol.Code, string) {
	in := d.r.Inventory(ctx)
	pkg, code, detail := removable(in, d.id)
	if code == "" {
		code, detail = d.r.inUse(ctx, in, pkg)
	}
	d.pkg = pkg
	return pkg.Name, code, detail
}

func (d *dotnetRemoval) busy() bool { return d.r.Busy() }

func (d *dotnetRemoval) uninstall(ctx context.Context, logFile string) runner.Result {
	return d.r.Uninstall(ctx, d.pkg.Uninstaller, logFile)
}

func (d *dotnetRemoval) verify(ctx context.Context, res runner.Result, ranOut bool) (protocol.Code, string) {
	return removed(d.pkg, d.r.Installed(ctx), res, ranOut)
}

// removable finds the package in an inventory; a code when it is not there or cannot go.
func removable(in secinv.Inventory, id string) (secinv.DotnetPackage, protocol.Code, string) {
	i := slices.IndexFunc(in.Dotnet.Packages, func(p secinv.DotnetPackage) bool { return p.ID == id })
	if i < 0 {
		return secinv.DotnetPackage{}, protocol.CodeRejectedChanged, id + " is not installed (any more)"
	}
	p := in.Dotnet.Packages[i]
	if p.Removable {
		return p, "", ""
	}
	detail := p.Name + ": " + strings.Join(p.Blocked, ", ")
	if users := slices.Concat(p.UsedBy, p.LoadedBy, p.UnhostedApplications); len(users) > 0 {
		detail += " (" + strings.Join(users[:min(len(users), maxUsersNamed)], "; ") + ")"
	}
	for _, b := range p.Blocked {
		switch b {
		case secinv.BlockInUse, secinv.BlockUnhosted, secinv.BlockIISModule, secinv.BlockDotnetHost:
			return p, protocol.CodeRejectedInUse, detail
		}
	}
	return p, protocol.CodeRejectedChanged, detail // the check is incomplete, or its installer is gone
}

// maxUsersNamed: how many of a package's users a refusal names; the host's next inventory has them all.
const maxUsersNamed = 5

// inUse asks for open files in every release folder the package brings.
func (r *DotnetRemover) inUse(ctx context.Context, in secinv.Inventory, p secinv.DotnetPackage) (protocol.Code, string) {
	for _, rt := range in.Dotnet.Runtimes {
		if !slices.Contains(p.Releases, secinv.ReleaseName(rt.Name, rt.Version, rt.Architecture)) {
			continue
		}
		switch path, err := r.OpenFile(ctx, rt.Path); {
		case err != nil:
			return protocol.CodeRejectedChanged, "cannot tell whether " + rt.Path + " is in use: " + err.Error()
		case path != "":
			return protocol.CodeRejectedInUse, "a process has " + path + " open"
		}
	}
	return "", ""
}

// removed is the result of an uninstall: what the inventory after it says, never the exit code alone.
func removed(p secinv.DotnetPackage, in secinv.Inventory, res runner.Result, ranOut bool) (protocol.Code, string) {
	if slices.ContainsFunc(in.Dotnet.Packages, func(x secinv.DotnetPackage) bool { return x.ID == p.ID }) ||
		slices.ContainsFunc(in.Products, func(x secinv.InstalledProduct) bool { return x.Name == p.Name && x.Bundle != "" }) {
		return stillThere(p.Name, res, ranOut)
	}
	if wantsReboot(res) {
		return protocol.CodeOKRebootRequired, ""
	}
	var left []string
	for _, rt := range in.Dotnet.Runtimes {
		name := secinv.ReleaseName(rt.Name, rt.Version, rt.Architecture)
		other := slices.ContainsFunc(in.Dotnet.Packages, func(x secinv.DotnetPackage) bool { return slices.Contains(x.Releases, name) })
		if slices.Contains(p.Releases, name) && !other {
			left = append(left, name)
		}
	}
	if len(left) > 0 {
		return protocol.CodeFailedVerification, p.Name + " is uninstalled, but something else keeps " + strings.Join(left, ", ")
	}
	return protocol.CodeOK, ""
}
