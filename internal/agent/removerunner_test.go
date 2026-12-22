package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/secinv"
)

// fakeRunner is a runner's folder on disk, with 5.282.0 current and 4.273.0 left beside it, each with a file in bin and
// externals. What the inventory would say of it is runners; the folders are real, and so is moving and deleting them.
type fakeRunner struct {
	dir     string
	runners []secinv.Runner
	open    string
	link    string
	asked   []string // the folders asked about before the removal
	rename  func(from, to string) error

	program   string       // what the runner's service runs
	jobs      []string     // per question whether a job runs; none after the last
	restarts  []string     // the services restarted
	onRestart func() error // what a restart does
}

func newFakeRunner(t *testing.T) *fakeRunner {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"bin.4.273.0", "externals.4.273.0", "bin.5.282.0", "externals.5.282.0"} {
		if err := os.MkdirAll(filepath.Join(dir, f, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f, "sub", "lib.dll"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return &fakeRunner{dir: dir, rename: os.Rename, runners: []secinv.Runner{{Dir: dir, Service: "runner-a", Current: "5.282.0",
		Beside: []secinv.RunnerVersion{{Key: secinv.RunnerKey(dir, "4.273.0"), Version: "4.273.0",
			Folders: []string{"bin.4.273.0", "externals.4.273.0"}, Removable: true}}}}}
}

func (f *fakeRunner) key() string { return f.runners[0].Beside[0].Key }

func (f *fakeRunner) remover() *RunnerRemover {
	return &RunnerRemover{
		Runners: func() []secinv.Runner { return f.runners },
		OpenFile: func(_ context.Context, dir string) (string, error) {
			f.asked = append(f.asked, dir)
			return f.open, nil
		},
		Link:           func(context.Context, string) (string, error) { return f.link, nil },
		Rename:         func(from, to string) error { return f.rename(from, to) },
		RemoveAll:      os.RemoveAll,
		Exists:         func(path string) bool { _, err := os.Lstat(path); return err == nil },
		ServiceProgram: func(string) (string, error) { return f.program, nil },
		Job: func(string) (string, error) {
			if len(f.jobs) == 0 {
				return "", nil
			}
			job := f.jobs[0]
			f.jobs = f.jobs[1:]
			return job, nil
		},
		Restart: func(_ context.Context, service string) error {
			f.restarts = append(f.restarts, service)
			return f.onRestart()
		},
	}
}

// updatedRunner is a runner after its update: its service's own process still runs from the version before, and lets go
// of it with a restart (ADR-0255).
func updatedRunner(t *testing.T) *fakeRunner {
	t.Helper()
	f := newFakeRunner(t)
	f.program = filepath.Join(f.dir, "bin.4.273.0", "AgentService.exe")
	f.open = f.program
	f.onRestart = func() error {
		f.program, f.open = filepath.Join(f.dir, "bin.5.282.0", "AgentService.exe"), ""
		return nil
	}
	return f
}

func (f *fakeRunner) there(names ...string) bool {
	for _, n := range names {
		if _, err := os.Stat(filepath.Join(f.dir, n)); err != nil {
			return false
		}
	}
	return true
}

func runnerClient(t *testing.T, f *fakeRunner) (*Client, *outbox) {
	t.Helper()
	c, out := removeClient(t, nil, policy.Install{})
	c.Cfg.Remove = policy.Remove{OlderRunnerVersions: true}
	c.RunnerRemover = f.remover()
	return c, out
}

func runnerJob(key string) protocol.Job {
	return protocol.Job{ID: "j1", Verb: protocol.VerbRemove, Scope: "runner:" + key}
}

// The version left beside goes, and only its folders: the current one stays (ADR-0238). The log names every step.
func TestRemoveTakesAwayARunnersOlderVersion(t *testing.T) {
	f := newFakeRunner(t)
	c, out := runnerClient(t, f)
	c.change(runnerJob(f.key()), out.send, c.removeRun)
	st := out.final()
	if st.Code != protocol.CodeOK || st.Summary == nil || !slices.Equal(st.Summary.Packages, []string{f.dir + " 4.273.0"}) {
		t.Fatalf("result: %+v", st)
	}
	if f.there("bin.4.273.0") || f.there("externals.4.273.0") || f.there("bin.4.273.0"+removingSuffix) ||
		!f.there("bin.5.282.0", "externals.5.282.0") {
		t.Error("what is left is not as it should be")
	}
	if want := []string{filepath.Join(f.dir, "bin.4.273.0"), filepath.Join(f.dir, "externals.4.273.0")}; !slices.Equal(f.asked, want) {
		t.Errorf("asked about %q", f.asked)
	}
	raw, err := os.ReadFile(st.Summary.LogFile)
	if err != nil || strings.Count(string(raw), "deleted ") != 2 {
		t.Errorf("log: %q %v", raw, err)
	}
}

// Everything that refuses before: nothing is moved or deleted.
func TestRemoveRefusesARunnersVersion(t *testing.T) {
	for name, c := range map[string]struct {
		change func(f *fakeRunner, c *Client)
		want   protocol.Code
	}{
		"not allowed in agent.yaml": {func(_ *fakeRunner, c *Client) { c.Cfg.Remove = policy.Remove{OlderCopies: true} },
			protocol.CodeRejectedNotAllowed},
		"an agent that cannot": {func(_ *fakeRunner, c *Client) { c.RunnerRemover = nil }, protocol.CodeRejectedUnsupported},
		"gone since":           {func(f *fakeRunner, _ *Client) { f.runners[0].Beside = nil }, protocol.CodeRejectedChanged},
		"in use": {func(f *fakeRunner, _ *Client) {
			v := &f.runners[0].Beside[0]
			v.Removable, v.Blocked, v.UsedBy = false, []string{secinv.BlockInUse}, []string{"service old"}
		}, protocol.CodeRejectedInUse},
		"the links do not agree": {func(f *fakeRunner, _ *Client) {
			v := &f.runners[0].Beside[0]
			v.Removable, v.Blocked = false, []string{secinv.BlockCurrentUnclear}
		}, protocol.CodeRejectedChanged},
		"a file open":   {func(f *fakeRunner, _ *Client) { f.open = "lib.dll" }, protocol.CodeRejectedInUse},
		"a link inside": {func(f *fakeRunner, _ *Client) { f.link = "sub" }, protocol.CodeRejectedChanged},
		"another run":   {func(_ *fakeRunner, c *Client) { c.checkMu.Lock() }, protocol.CodeRejectedBusy},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeRunner(t)
			cl, out := runnerClient(t, f)
			key := f.key()
			c.change(f, cl)
			cl.change(runnerJob(key), out.send, cl.removeRun)
			if st := out.final(); st.Code != c.want || st.InstallStarted != nil {
				t.Errorf("%+v, want %s", st, c.want)
			}
			if !f.there("bin.4.273.0", "externals.4.273.0", "bin.5.282.0", "externals.5.282.0") {
				t.Error("something was taken away")
			}
		})
	}
}

// The runner's service still runs from the version its update left: it is restarted once, then the version goes.
func TestRemoveRestartsTheRunnersServiceFirst(t *testing.T) {
	f := updatedRunner(t)
	c, out := runnerClient(t, f)
	c.change(runnerJob(f.key()), out.send, c.removeRun)
	st := out.final()
	if st.Code != protocol.CodeOK || !slices.Equal(f.restarts, []string{"runner-a"}) {
		t.Fatalf("%+v, restarted %q", st, f.restarts)
	}
	if f.there("bin.4.273.0") || f.there("externals.4.273.0") || !f.there("bin.5.282.0", "externals.5.282.0") {
		t.Error("what is left is not as it should be")
	}
	raw, err := os.ReadFile(st.Summary.LogFile)
	if err != nil || !strings.Contains(string(raw), "service runner-a runs again") {
		t.Errorf("log: %q %v", raw, err)
	}
}

// A version nothing holds goes without a restart.
func TestRemoveLeavesTheRunnersServiceAlone(t *testing.T) {
	f := updatedRunner(t)
	f.open = ""
	c, out := runnerClient(t, f)
	c.change(runnerJob(f.key()), out.send, c.removeRun)
	if st := out.final(); st.Code != protocol.CodeOK || len(f.restarts) != 0 {
		t.Errorf("%+v, restarted %q", st, f.restarts)
	}
}

// What keeps the version and its service as they are, or leaves the version in place after the restart.
func TestARunnersVersionStaysWithItsService(t *testing.T) {
	for name, c := range map[string]struct {
		change   func(f *fakeRunner, r *RunnerRemover)
		want     protocol.Code
		detail   string
		restarts int
	}{
		"not allowed in agent.yaml": {func(_ *fakeRunner, r *RunnerRemover) { r.Restart = nil },
			protocol.CodeRejectedInUse, "remove.restart_runner_service", 0},
		"another program has it open": {func(f *fakeRunner, _ *RunnerRemover) {
			f.program = filepath.Join(f.dir, "bin.5.282.0", "AgentService.exe")
		}, protocol.CodeRejectedInUse, "not the runner's service", 0},
		"the service does not run": {func(f *fakeRunner, _ *RunnerRemover) { f.program = "" },
			protocol.CodeRejectedInUse, "not the runner's service", 0},
		"a folder whose name only begins alike": {func(f *fakeRunner, _ *RunnerRemover) {
			f.program = filepath.Join(f.dir, "bin.4.273.01", "AgentService.exe")
		}, protocol.CodeRejectedInUse, "not the runner's service", 0},
		"it cannot be told what the service runs": {func(_ *fakeRunner, r *RunnerRemover) {
			r.ServiceProgram = func(string) (string, error) { return "", errors.New("denied") }
		}, protocol.CodeRejectedInUse, "denied", 0},
		"it cannot be told whether a job runs": {func(_ *fakeRunner, r *RunnerRemover) {
			r.Job = func(string) (string, error) { return "", errors.New("denied") }
		}, protocol.CodeRejectedInUse, "denied", 0},
		"a job runs": {func(f *fakeRunner, _ *RunnerRemover) { f.jobs = []string{"Agent.Worker.exe, PID 7"} },
			protocol.CodeRejectedInUse, "works on a job", 0},
		"a job began after the check": {func(f *fakeRunner, _ *RunnerRemover) { f.jobs = []string{"", "Agent.Worker.exe, PID 7"} },
			protocol.CodeRejectedInUse, "works on a job", 0},
		"something else holds it as well": {func(f *fakeRunner, _ *RunnerRemover) { f.onRestart = func() error { return nil } },
			protocol.CodeRejectedInUse, "also after the restart", 1},
		"the service does not come back": {func(f *fakeRunner, _ *RunnerRemover) {
			f.onRestart = func() error { return errors.New("it does not run again") }
		}, protocol.CodeFailedHealth, "runner-a: it does not run again", 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := updatedRunner(t)
			cl, out := runnerClient(t, f)
			c.change(f, cl.RunnerRemover)
			cl.change(runnerJob(f.key()), out.send, cl.removeRun)
			if st := out.final(); st.Code != c.want || !strings.Contains(st.Detail, c.detail) || len(f.restarts) != c.restarts {
				t.Errorf("%+v, restarted %q", st, f.restarts)
			}
			if !f.there("bin.4.273.0", "externals.4.273.0", "bin.5.282.0", "externals.5.282.0") {
				t.Error("something was taken away")
			}
		})
	}
}

// All folders or none: when Windows does not move the second aside, the first goes back to its place.
func TestARunnersVersionGoesWhole(t *testing.T) {
	f := newFakeRunner(t)
	f.rename = func(from, to string) error {
		if strings.HasSuffix(from, "externals.4.273.0") {
			return errors.New("in use")
		}
		return os.Rename(from, to)
	}
	c, out := runnerClient(t, f)
	c.change(runnerJob(f.key()), out.send, c.removeRun)
	if st := out.final(); st.Code != protocol.CodeRejectedInUse || !strings.Contains(st.Detail, "nothing was removed") {
		t.Errorf("%+v", st)
	}
	if !f.there("bin.4.273.0", "externals.4.273.0") || f.there("bin.4.273.0"+removingSuffix) {
		t.Error("not back in place")
	}
}

// A link inside a version is found without following it.
func TestFirstLink(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := firstLink(context.Background(), dir); got != "" || err != nil {
		t.Errorf("none: %q %v", got, err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "a", "link")); err != nil {
		t.Skip("this system makes no link here:", err)
	}
	if got, err := firstLink(context.Background(), dir); got != filepath.Join(dir, "a", "link") || err != nil {
		t.Errorf("one: %q %v", got, err)
	}
}
