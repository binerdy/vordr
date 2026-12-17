package agent

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/secinv"
)

const (
	olderKey  = "Example.App/4.1.0"
	olderName = "Example 4.1.0 (64-bit)"
	olderCode = "{11111111-1111-4111-8111-111111111111}"
	olderFile = `C:\Program Files\Example 4.1.0\app.exe`
	newerFile = `C:\Program Files\Example\app.exe`
)

// fakeCopies is a host with Example 4.1.0 beside 4.1.1. uninstall says what Windows Installer does.
type fakeCopies struct {
	copies    []secinv.OlderCopy
	installed bool
	missing   []string // files that are not there (any more)
	open      string
	openErr   error
	busy      bool
	asked     []string // the files asked about before the uninstall
	calls     []string // the products uninstalled
	uninstall func(f *fakeCopies) runner.Result
}

func newFakeCopies() *fakeCopies {
	return &fakeCopies{installed: true,
		copies: []secinv.OlderCopy{{ID: "Example.App", Name: olderName, Version: "4.1.0", Newest: "4.1.1", Removable: true,
			ProductCode: olderCode, Files: []string{olderFile}, Kept: []string{newerFile}}},
		uninstall: func(f *fakeCopies) runner.Result {
			f.installed = false
			return runner.Result{}
		}}
}

func (f *fakeCopies) remover() *OlderRemover {
	return &OlderRemover{
		Copies: func(context.Context) []secinv.OlderCopy { return f.copies },
		Busy:   func() bool { return f.busy },
		OpenFile: func(_ context.Context, files []string) (string, error) {
			f.asked = files
			return f.open, f.openErr
		},
		Uninstall: func(_ context.Context, code, logFile string) runner.Result {
			f.calls = append(f.calls, code)
			_ = os.WriteFile(logFile, []byte("msi log\n"), 0o600)
			return f.uninstall(f)
		},
		Installed: func(code string) bool { return f.installed && code == olderCode },
		Exists:    func(path string) bool { return !slices.Contains(f.missing, path) },
	}
}

func olderClient(t *testing.T, f *fakeCopies) (*Client, *outbox) {
	t.Helper()
	c, out := removeClient(t, nil, policy.Install{})
	c.Cfg.Remove = policy.Remove{OlderCopies: true}
	c.OlderRemover = f.remover()
	return c, out
}

func olderJob() protocol.Job {
	return protocol.Job{ID: "j1", Verb: protocol.VerbRemove, Scope: "older:" + olderKey}
}

func TestRemoveUninstallsAnOlderCopy(t *testing.T) {
	f := newFakeCopies()
	c, out := olderClient(t, f)
	c.change(olderJob(), out.send, c.removeRun)
	st := out.final()
	if st.Code != protocol.CodeOK || st.Summary == nil || !slices.Equal(st.Summary.Packages, []string{olderName}) ||
		st.InstallStarted == nil {
		t.Fatalf("result: %+v", st)
	}
	if !slices.Equal(f.calls, []string{olderCode}) || !slices.Equal(f.asked, []string{olderFile}) {
		t.Errorf("uninstalled %q after asking about %q", f.calls, f.asked)
	}
	if raw, err := os.ReadFile(st.Summary.LogFile); err != nil || string(raw) != "msi log\n" {
		t.Errorf("log: %q %v", raw, err)
	}
	// It changed packages: the next run waits for the minimum interval.
	f.installed = true
	c.change(olderJob(), out.send, c.removeRun)
	if st := out.final(); st.Code != protocol.CodeRejectedRateLimited || len(f.calls) != 1 {
		t.Errorf("right after it: %+v", st)
	}
}

// Everything that refuses: nothing is started, and the run does not count for the minimum interval.
func TestRemoveRefusesAnOlderCopy(t *testing.T) {
	blocked := func(why string, users ...string) func(*fakeCopies, *Client) {
		return func(f *fakeCopies, _ *Client) {
			f.copies[0].Removable, f.copies[0].Blocked, f.copies[0].UsedBy = false, []string{why}, users
		}
	}
	for name, c := range map[string]struct {
		change func(f *fakeCopies, c *Client)
		want   protocol.Code
		detail string
	}{
		"not allowed in agent.yaml": {func(_ *fakeCopies, c *Client) { c.Cfg.Remove = policy.Remove{UnusedDotnet: true} },
			protocol.CodeRejectedNotAllowed, ""},
		"an agent that cannot": {func(_ *fakeCopies, c *Client) { c.OlderRemover = nil }, protocol.CodeRejectedUnsupported, ""},
		"outside the window": {func(_ *fakeCopies, c *Client) {
			c.Cfg.Install.Window = &policy.Window{Days: []string{"sun"}, Start: "03:00", End: "04:00"}
		}, protocol.CodeRejectedOutsideWindow, ""},
		"another run":          {func(_ *fakeCopies, c *Client) { c.checkMu.Lock() }, protocol.CodeRejectedBusy, ""},
		"another installation": {func(f *fakeCopies, _ *Client) { f.busy = true }, protocol.CodeRejectedBusy, "Windows Installer"},
		"gone since":           {func(f *fakeCopies, _ *Client) { f.copies = nil }, protocol.CodeRejectedChanged, olderKey},
		"another version since": {func(f *fakeCopies, _ *Client) { f.copies[0].Version = "4.0.1" },
			protocol.CodeRejectedChanged, olderKey},
		"used since": {blocked(secinv.BlockInUse, "service ExampleSvc"), protocol.CodeRejectedInUse, "service ExampleSvc"},
		"it would take files of the newest": {blocked(secinv.BlockShared), protocol.CodeRejectedChanged,
			olderName + ": " + secinv.BlockShared},
		"for a single account": {blocked(secinv.BlockOtherAccount), protocol.CodeRejectedChanged, secinv.BlockOtherAccount},
		"a process has it open": {func(f *fakeCopies, _ *Client) { f.open = olderFile },
			protocol.CodeRejectedInUse, "app.exe"},
		"open files cannot be told": {func(f *fakeCopies, _ *Client) { f.openErr = errors.New("access denied") },
			protocol.CodeRejectedChanged, "access denied"},
	} {
		f := newFakeCopies()
		cl, out := olderClient(t, f)
		cl.Now = func() time.Time { return time.Date(2026, 12, 2, 12, 0, 0, 0, time.Local) } // a Wednesday
		c.change(f, cl)
		cl.change(olderJob(), out.send, cl.removeRun)
		st := out.final()
		if st.Code != c.want || !strings.Contains(st.Detail, c.detail) || st.InstallStarted != nil {
			t.Errorf("%s: %+v, want %s", name, st, c.want)
		}
		if len(f.calls) != 0 || cl.tooSoon() {
			t.Errorf("%s: uninstalled %q", name, f.calls)
		}
	}
}

// Of two copies of one version the one that can go is meant.
func TestRemoveTakesTheOlderCopyThatCanGo(t *testing.T) {
	f := newFakeCopies()
	stays := secinv.OlderCopy{ID: "Example.App", Name: "Example 4.1.0", Version: "4.1.0", Blocked: []string{secinv.BlockNotMSI}}
	f.copies = append([]secinv.OlderCopy{stays}, f.copies...)
	c, out := olderClient(t, f)
	c.change(olderJob(), out.send, c.removeRun)
	if st := out.final(); st.Code != protocol.CodeOK || !slices.Equal(f.calls, []string{olderCode}) {
		t.Errorf("%+v, uninstalled %q", st, f.calls)
	}
}

// What the host looks like afterwards decides, not the exit code; a lost file of the newest version comes first.
func TestRemoveOlderResult(t *testing.T) {
	exit := func(code int, gone bool, lost ...string) func(f *fakeCopies) runner.Result {
		return func(f *fakeCopies) runner.Result {
			f.installed, f.missing = !gone, lost
			return runner.Result{ExitCode: code}
		}
	}
	for name, c := range map[string]struct {
		run    func(f *fakeCopies) runner.Result
		want   protocol.Code
		detail string
	}{
		"gone":                              {exit(0, true), protocol.CodeOK, ""},
		"gone, open files go with a reboot": {exit(3010, true), protocol.CodeOKRebootRequired, ""},
		"still installed though it says ok": {exit(0, false), protocol.CodeFailedVerification, "still installed"},
		"still installed after an error":    {exit(1603, false), protocol.CodeFailedPackageManager, "exit code 1603"},
		"another installation came first":   {exit(1618, false), protocol.CodeRejectedBusy, ""},
		"the newest version lost a file": {exit(0, true, newerFile), protocol.CodeFailedVerification,
			"repair Example.App 4.1.1: uninstalling " + olderName + " took files of it: " + newerFile},
		"it did not start": {func(*fakeCopies) runner.Result { return runner.Result{Err: errors.New("not found")} },
			protocol.CodeFailedPackageManager, "not found"},
	} {
		f := newFakeCopies()
		f.uninstall = c.run
		cl, out := olderClient(t, f)
		cl.change(olderJob(), out.send, cl.removeRun)
		if st := out.final(); st.Code != c.want || !strings.Contains(st.Detail, c.detail) || st.InstallStarted == nil {
			t.Errorf("%s: %+v, want %s %q", name, st, c.want, c.detail)
		}
	}
}

// A name without its version gets it, so that a run says which copy it was.
func TestTheNameOfAnOlderCopy(t *testing.T) {
	for name, want := range map[string]string{olderName: olderName, "Example": "Example 4.1.0"} {
		if got := (&olderRemoval{copy: secinv.OlderCopy{Name: name, Version: "4.1.0"}}).name(); got != want {
			t.Errorf("%q: %q", name, got)
		}
	}
}

// Each of the two removers alone makes the agent announce remove; none is there without its switch.
func TestRemoveIsAnnouncedWithAnOlderRemover(t *testing.T) {
	c, _ := olderClient(t, newFakeCopies())
	if !slices.Contains(c.Verbs(), protocol.VerbRemove) {
		t.Error("not announced")
	}
	if NewOlderRemover(policy.Config{Remove: policy.Remove{UnusedDotnet: true}}) != nil {
		t.Error("a remover without remove.older_copies")
	}
}

// Windows Installer restarts nothing, asks nothing and closes nobody's program.
func TestTheOlderCopysUninstallIsQuiet(t *testing.T) {
	want := []string{"/x", olderCode, "/qn", "/norestart", "/l*v", `C:\x.log`, "MSIRESTARTMANAGERCONTROL=Disable"}
	if args := msiUninstallArgs(olderCode, `C:\x.log`); !slices.Equal(args, want) {
		t.Errorf("%q", args)
	}
}
