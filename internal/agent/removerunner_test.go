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
	return &fakeRunner{dir: dir, rename: os.Rename, runners: []secinv.Runner{{Dir: dir, Current: "5.282.0",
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
		Link:      func(context.Context, string) (string, error) { return f.link, nil },
		Rename:    func(from, to string) error { return f.rename(from, to) },
		RemoveAll: os.RemoveAll,
		Exists:    func(path string) bool { _, err := os.Lstat(path); return err == nil },
	}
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
