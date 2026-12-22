package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/secinv"
)

// Taking away a version that a self-updating runner's update left beside the one it runs (verb remove, ADR-0238). The
// job names it by a hash of the runner's folder and the version; which folders those are, which version the runner
// runs and whether anything uses them, the agent reads itself, right before. It deletes nothing but those folders, and
// restarts nothing but the runner's own service, where agent.yaml allows it (ADR-0255).

// RunnerRemover is what taking away a runner's older version does on the host; tests hand in fakes.
type RunnerRemover struct {
	// Runners reads the runners anew.
	Runners func() []secinv.Runner
	// OpenFile names a program or library below dir that a process has open, "" when there is none.
	OpenFile func(ctx context.Context, dir string) (string, error)
	// Link names the first junction or link below dir, "" when there is none.
	Link func(ctx context.Context, dir string) (string, error)
	// Rename, RemoveAll and Exists act on the folders; Exists does not follow a link.
	Rename    func(from, to string) error
	RemoveAll func(path string) error
	Exists    func(path string) bool
	// ServiceProgram is the program the service's process runs, with every link resolved; "" when the service does not run.
	ServiceProgram func(service string) (string, error)
	// Job names the process of a job that a runner below dir works on, "" when there is none.
	Job func(dir string) (string, error)
	// Restart stops the service and starts it again; nil without remove.restart_runner_service.
	Restart func(ctx context.Context, service string) error
}

// NewRunnerRemover is nil where no runner's version may be taken away: without remove.older_runner_versions, on anything
// but Windows, and for an agent without an administrator's rights.
func NewRunnerRemover(cfg policy.Config) *RunnerRemover {
	sys, ok := secinv.Local()
	if !cfg.Remove.OlderRunnerVersions || !ok || !sys.Elevated() {
		return nil
	}
	r := &RunnerRemover{
		Runners:   func() []secinv.Runner { return secinv.Runners(sys) },
		OpenFile:  openFile,
		Link:      firstLink,
		Rename:    os.Rename,
		RemoveAll: os.RemoveAll,
		Exists:    func(path string) bool { _, err := os.Lstat(path); return err == nil },

		ServiceProgram: serviceProgram,
		Job:            jobProcess,
	}
	if cfg.Remove.RestartRunnerService {
		r.Restart = restartService
	}
	return r
}

// firstLink names the first junction or link below dir. A runner's version holds none of its own; one there leads
// somewhere else, and the removal is refused rather than trusted not to follow it.
func firstLink(ctx context.Context, dir string) (string, error) {
	var found string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case path != dir && d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0: // Go reports a junction as irregular
			found = path
			return fs.SkipAll
		}
		return ctx.Err()
	})
	return found, err
}

// removingSuffix marks a version folder moved aside for its removal. An update of the runner that cleans up takes it
// away as well; it is never a version folder.
const removingSuffix = ".vordr-removing"

// runnerRemoval is the removal of a version a runner's update left (ADR-0238).
type runnerRemoval struct {
	r       *RunnerRemover
	key     string // the version as the job names it
	runner  secinv.Runner
	version secinv.RunnerVersion
	moved   []string // the folders as moved aside

	restart   bool   // the runner's service still runs from the version and is restarted first
	refused   string // why nothing was removed, found after the check
	restarted error  // the service did not come back
}

func (u *runnerRemoval) check(ctx context.Context) (string, protocol.Code, string) {
	for _, r := range u.r.Runners() {
		if i := slices.IndexFunc(r.Beside, func(v secinv.RunnerVersion) bool { return v.Key == u.key }); i >= 0 {
			u.runner, u.version = r, r.Beside[i]
		}
	}
	if u.version.Key == "" {
		return "", protocol.CodeRejectedChanged, u.key + " is no version beside a runner's current one (any more)"
	}
	name := u.name()
	if !u.version.Removable {
		detail := name + ": " + strings.Join(u.version.Blocked, ", ")
		if users := u.version.UsedBy; len(users) > 0 {
			detail += " (" + strings.Join(users[:min(len(users), maxUsersNamed)], "; ") + ")"
		}
		if slices.Contains(u.version.Blocked, secinv.BlockInUse) {
			return name, protocol.CodeRejectedInUse, detail
		}
		return name, protocol.CodeRejectedChanged, detail
	}
	for _, f := range u.folders() {
		switch link, err := u.r.Link(ctx, f); {
		case err != nil:
			return name, protocol.CodeRejectedChanged, "cannot read " + f + ": " + err.Error()
		case link != "":
			return name, protocol.CodeRejectedChanged, link + " is a junction or a link; the removal follows none"
		}
		switch path, err := u.r.OpenFile(ctx, f); {
		case err != nil:
			return name, protocol.CodeRejectedChanged, "cannot tell whether " + f + " is in use: " + err.Error()
		case path != "" && !u.restart:
			if why := u.askRestart(); why != "" {
				return name, protocol.CodeRejectedInUse, "a process has " + path + " open" + why
			}
			u.restart = true
		}
	}
	return name, "", ""
}

// askRestart: "" when a restart of the runner's service may let go of the version, else why not. The update of a runner
// replaces what its service starts, but not the service's own process: that runs from the version before until it
// restarts.
func (u *runnerRemoval) askRestart() string {
	program, err := u.r.ServiceProgram(u.runner.Service)
	switch {
	case err != nil:
		return "; cannot tell what service " + u.runner.Service + " runs: " + err.Error()
	case !u.holds(program):
		return "; it is not the runner's service"
	case u.r.Restart == nil:
		return "; service " + u.runner.Service + " still runs from this version, remove.restart_runner_service allows its restart"
	}
	return u.working()
}

// working: why the service cannot be restarted now, "" when no job runs. Its stop would cancel the job.
func (u *runnerRemoval) working() string {
	switch job, err := u.r.Job(u.runner.Dir); {
	case err != nil:
		return "; cannot tell whether the runner works on a job: " + err.Error()
	case job != "":
		return "; the runner works on a job (" + job + "), its service is not restarted"
	}
	return ""
}

// holds: path lies in a folder of the version.
func (u *runnerRemoval) holds(path string) bool {
	return slices.ContainsFunc(u.folders(), func(f string) bool {
		prefix := strings.ToLower(f + string(filepath.Separator))
		return strings.HasPrefix(strings.ToLower(path), prefix)
	})
}

// letGo restarts the runner's service and looks again; false when nothing may be removed.
func (u *runnerRemoval) letGo(ctx context.Context, log *strings.Builder) bool {
	if why := u.working(); why != "" {
		u.refused = "service " + u.runner.Service + " still runs from " + u.name() + why
		return false
	}
	fmt.Fprintf(log, "restart service %s, which still runs from %s\n", u.runner.Service, u.version.Version)
	if err := u.r.Restart(ctx, u.runner.Service); err != nil {
		fmt.Fprintf(log, "service %s: %v\n", u.runner.Service, err)
		u.restarted = err
		return false
	}
	fmt.Fprintf(log, "service %s runs again\n", u.runner.Service)
	for _, f := range u.folders() {
		switch path, err := u.r.OpenFile(ctx, f); {
		case err != nil:
			u.refused = "cannot tell whether " + f + " is in use: " + err.Error()
			return false
		case path != "":
			u.refused = "a process has " + path + " open, also after the restart of service " + u.runner.Service
			return false
		}
	}
	return true
}

// name: the runner's folder and the version, as the run and its log call it.
func (u *runnerRemoval) name() string { return u.runner.Dir + " " + u.version.Version }

func (u *runnerRemoval) folders() []string {
	out := make([]string, 0, len(u.version.Folders))
	for _, f := range u.version.Folders {
		out = append(out, filepath.Join(u.runner.Dir, f))
	}
	return out
}

// busy: no installer runs. An update of the runner that is under way shows as a newer version folder, which is never
// removable, and as a current one that it does not take away.
func (u *runnerRemoval) busy() bool { return false }

// uninstall moves the folders aside first, all or none: Windows does not move a folder that holds a file in use, and up
// to then nothing is lost. Then it deletes them. Its log names every step.
func (u *runnerRemoval) uninstall(ctx context.Context, logFile string) runner.Result {
	var log strings.Builder
	defer func() { _ = os.WriteFile(logFile, []byte(log.String()), 0o600) }()
	if u.restart && !u.letGo(ctx, &log) {
		return runner.Result{}
	}
	for _, f := range u.folders() {
		to := f + removingSuffix
		if u.r.Exists(to) { // left by a removal that was cut off
			if err := u.r.RemoveAll(to); err != nil {
				fmt.Fprintf(&log, "delete %s: %v\n", to, err)
				return u.moveBack(&log, fmt.Errorf("%s: %w", to, err))
			}
		}
		if err := u.r.Rename(f, to); err != nil {
			fmt.Fprintf(&log, "move %s aside: %v\n", f, err)
			return u.moveBack(&log, fmt.Errorf("%s: %w", f, err))
		}
		u.moved = append(u.moved, to)
		fmt.Fprintf(&log, "moved %s to %s\n", f, to)
	}
	var errs []error
	for _, m := range u.moved {
		if err := u.r.RemoveAll(m); err != nil {
			fmt.Fprintf(&log, "delete %s: %v\n", m, err)
			errs = append(errs, err)
			continue
		}
		fmt.Fprintf(&log, "deleted %s\n", m)
	}
	return runner.Result{Err: errors.Join(errs...)}
}

// moveBack puts the folders moved so far back in their place: the removal takes all or none.
func (u *runnerRemoval) moveBack(log *strings.Builder, cause error) runner.Result {
	for i := len(u.moved) - 1; i >= 0; i-- {
		back := strings.TrimSuffix(u.moved[i], removingSuffix)
		if err := u.r.Rename(u.moved[i], back); err != nil {
			fmt.Fprintf(log, "move %s back: %v\n", u.moved[i], err)
			continue
		}
		fmt.Fprintf(log, "moved %s back\n", back)
	}
	u.moved = nil
	return runner.Result{Err: cause}
}

// verify: every folder of the version is gone, moved aside or not. When none could be moved aside, nothing was deleted:
// Windows kept a file in it in use.
func (u *runnerRemoval) verify(_ context.Context, res runner.Result, ranOut bool) (protocol.Code, string) {
	switch {
	case u.restarted != nil:
		return protocol.CodeFailedHealth, "service " + u.runner.Service + ": " + u.restarted.Error() + "; nothing was removed"
	case u.refused != "":
		return protocol.CodeRejectedInUse, u.refused + "; nothing was removed"
	}
	var left []string
	for _, f := range u.folders() {
		if u.r.Exists(f) || u.r.Exists(f+removingSuffix) {
			left = append(left, f)
		}
	}
	switch {
	case len(left) == 0:
		return protocol.CodeOK, ""
	case u.moved == nil && res.Err != nil:
		return protocol.CodeRejectedInUse, "Windows did not move " + strings.Join(left, ", ") + " aside (" + res.Err.Error() +
			"); nothing was removed"
	case ranOut:
		return protocol.CodeTimeout, "time limit reached while removing " + u.name()
	}
	how := ""
	if res.Err != nil {
		how = " (" + res.Err.Error() + ")"
	}
	return protocol.CodeFailedVerification, u.name() + " is not gone: " + strings.Join(left, ", ") + how
}
