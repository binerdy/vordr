package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/source/winget"
)

// Uninstalling an older copy of a program whose newest version is installed beside it (verb remove, ADR-0236). The job
// names winget's package and the version; which entry of Windows Installer that is, and whether its uninstall would
// take anything else along, the agent reads itself, right before. It never restarts the host and closes no program.

// OlderRemover is what uninstalling an older copy does on the host; tests hand in fakes.
type OlderRemover struct {
	// Copies reads the older copies anew, with winget asked.
	Copies func(ctx context.Context) []secinv.OlderCopy
	// Busy: Windows Installer is in another installation.
	Busy func() bool
	// OpenFile names the first of these programs and libraries that a process has open, "" when there is none.
	OpenFile func(ctx context.Context, files []string) (string, error)
	// Uninstall has Windows Installer uninstall the product, with a log at logFile.
	Uninstall func(ctx context.Context, productCode, logFile string) runner.Result
	// Installed: the uninstall list still has the product.
	Installed func(productCode string) bool
	// Exists reports whether a file is there.
	Exists func(path string) bool
}

// NewOlderRemover is nil where no older copy may be uninstalled: without remove.older_copies, on anything but Windows,
// and for an agent without an administrator's rights.
func NewOlderRemover(cfg policy.Config) *OlderRemover {
	sys, ok := secinv.Local()
	if !cfg.Remove.OlderCopies || !ok || !sys.Elevated() {
		return nil
	}
	msiexec := filepath.Join(os.Getenv("SystemRoot"), "System32", "msiexec.exe")
	return &OlderRemover{
		Copies: func(ctx context.Context) []secinv.OlderCopy {
			ctx, cancel := context.WithTimeout(ctx, SecurityInventoryTimeout)
			defer cancel()
			return secinv.OlderCopies(ctx, sys)
		},
		Busy:     winget.New().Busy,
		OpenFile: openFileOf,
		Uninstall: func(ctx context.Context, productCode, logFile string) runner.Result {
			return runner.Exec{}.Run(ctx, nil, msiexec, msiUninstallArgs(productCode, logFile)...)
		},
		Installed: func(productCode string) bool { return secinv.Listed(sys, productCode) },
		Exists:    func(path string) bool { _, err := os.Stat(path); return err == nil },
	}
}

// msiUninstallArgs: without a window, without a restart, and without closing the programs that have its files open,
// which Windows Installer does by itself when nobody can be asked.
func msiUninstallArgs(productCode, logFile string) []string {
	return []string{"/x", productCode, "/qn", "/norestart", "/l*v", logFile, "MSIRESTARTMANAGERCONTROL=Disable"}
}

type olderRemoval struct {
	r    *OlderRemover
	key  string // the copy as the job names it
	copy secinv.OlderCopy
}

func (o *olderRemoval) check(ctx context.Context) (string, protocol.Code, string) {
	copies := o.r.Copies(ctx)
	fits := func(c secinv.OlderCopy) bool { return c.Key() == o.key }
	i := slices.IndexFunc(copies, func(c secinv.OlderCopy) bool { return fits(c) && c.Removable })
	if i < 0 {
		i = slices.IndexFunc(copies, fits)
	}
	if i < 0 {
		return "", protocol.CodeRejectedChanged, o.key + " is not installed beside a newer version (any more)"
	}
	o.copy = copies[i]
	name := o.name()
	if !o.copy.Removable {
		detail := name + ": " + strings.Join(o.copy.Blocked, ", ")
		if users := o.copy.UsedBy; len(users) > 0 {
			detail += " (" + strings.Join(users[:min(len(users), maxUsersNamed)], "; ") + ")"
		}
		if slices.Contains(o.copy.Blocked, secinv.BlockInUse) {
			return name, protocol.CodeRejectedInUse, detail
		}
		return name, protocol.CodeRejectedChanged, detail
	}
	switch path, err := o.r.OpenFile(ctx, o.copy.Files); {
	case err != nil:
		return name, protocol.CodeRejectedChanged, "cannot tell whether " + name + " is in use: " + err.Error()
	case path != "":
		return name, protocol.CodeRejectedInUse, "a process has " + path + " open"
	}
	return name, "", ""
}

// name: the entry of the uninstall list, with the version where the entry does not say it.
func (o *olderRemoval) name() string {
	if strings.Contains(o.copy.Name, o.copy.Version) {
		return o.copy.Name
	}
	return o.copy.Name + " " + o.copy.Version
}

func (o *olderRemoval) busy() bool { return o.r.Busy() }

func (o *olderRemoval) uninstall(ctx context.Context, logFile string) runner.Result {
	return o.r.Uninstall(ctx, o.copy.ProductCode, logFile)
}

// verify: the copy is gone, and the newest version has every file it had. An uninstall may do more than its package
// says; then the newest version has to be repaired, and the run says so.
func (o *olderRemoval) verify(_ context.Context, res runner.Result, ranOut bool) (protocol.Code, string) {
	var lost []string
	for _, f := range o.copy.Kept {
		if !o.r.Exists(f) {
			lost = append(lost, f)
		}
	}
	if len(lost) > 0 {
		named := strings.Join(lost[:min(len(lost), maxFilesNamed)], ", ")
		if more := len(lost) - maxFilesNamed; more > 0 {
			named += fmt.Sprintf(" and %d more", more)
		}
		return protocol.CodeFailedVerification, "repair " + o.copy.ID + " " + o.copy.Newest + ": uninstalling " + o.name() +
			" took files of it: " + named
	}
	switch {
	case o.r.Installed(o.copy.ProductCode):
		return stillThere(o.name(), res, ranOut)
	case wantsReboot(res):
		return protocol.CodeOKRebootRequired, ""
	}
	return protocol.CodeOK, ""
}

// maxFilesNamed: how many lost files a result names; the run's log has them all.
const maxFilesNamed = 3
