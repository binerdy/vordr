package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

const (
	leftoverID   = "aspnetcore-8.0.31-x64"
	leftoverName = "Microsoft ASP.NET Core 8.0.31 - Shared Framework (x64)"
	leftoverPath = `C:\Program Files\dotnet\shared\Microsoft.AspNetCore.App\8.0.31`
	cachedSetup  = `C:\ProgramData\Package Cache\{0b8e581b-80f0-4f0e-a6df-5d87ea13de97}\AspNetCoreSharedFrameworkBundle-x64.exe`
)

// fakeDotnet is a host with ASP.NET Core 8.0.31 left behind. uninstall says what its installer does.
type fakeDotnet struct {
	pkg       secinv.DotnetPackage
	installed bool // its entry in the uninstall list
	release   bool // its release folder
	shared    bool // another package brings the same release
	open      string
	openErr   error
	busy      bool
	reads     int
	calls     []string // what was started, and where its log goes
	uninstall func(f *fakeDotnet) runner.Result
}

func newFakeDotnet() *fakeDotnet {
	return &fakeDotnet{installed: true, release: true,
		pkg: secinv.DotnetPackage{ID: leftoverID, Name: leftoverName, Version: "8.0.31", Removable: true,
			Releases:    []string{secinv.ReleaseName("Microsoft.AspNetCore.App", "8.0.31", "x64")},
			Uninstaller: cachedSetup},
		uninstall: func(f *fakeDotnet) runner.Result {
			f.installed, f.release = false, false
			return runner.Result{}
		}}
}

func (f *fakeDotnet) inventory(context.Context) secinv.Inventory {
	f.reads++
	in := secinv.Inventory{Format: secinv.Format}
	if f.release {
		in.Dotnet.Runtimes = []secinv.Runtime{{Name: "Microsoft.AspNetCore.App", Version: "8.0.31", Architecture: "x64",
			Path: leftoverPath}}
	}
	if f.installed {
		in.Dotnet.Packages = append(in.Dotnet.Packages, f.pkg)
		in.Products = []secinv.InstalledProduct{{Name: leftoverName, Bundle: cachedSetup}}
	}
	if f.shared {
		in.Dotnet.Packages = append(in.Dotnet.Packages, secinv.DotnetPackage{ID: "hosting-8.0.31", Releases: f.pkg.Releases})
	}
	return in
}

func (f *fakeDotnet) remover() *DotnetRemover {
	return &DotnetRemover{Inventory: f.inventory, Installed: f.inventory, Busy: func() bool { return f.busy },
		OpenFile: func(_ context.Context, dir string) (string, error) {
			if dir != leftoverPath {
				return "", errors.New("asked for " + dir)
			}
			return f.open, f.openErr
		},
		Uninstall: func(_ context.Context, installer, logFile string) runner.Result {
			f.calls = append(f.calls, installer)
			_ = os.WriteFile(logFile, []byte("uninstall log\n"), 0o600)
			return f.uninstall(f)
		}}
}

func removeClient(t *testing.T, f *fakeDotnet, in policy.Install) (*Client, *outbox) {
	t.Helper()
	in.MinIntervalH, in.TimeoutMin = 6, 60 // and one run at a time unless in.Burst says otherwise
	cfg := policy.Config{Node: "host-a", StateDir: t.TempDir(), Install: in, Remove: policy.Remove{UnusedDotnet: true}}
	c := NewClient(cfg, nil, "test", facts.Host{}, &fakeChecker{}, log.New(io.Discard, "", 0))
	if f != nil {
		c.Remover = f.remover()
	}
	out := &outbox{}
	c.setSender(out.send)
	return c, out
}

func removeJob() protocol.Job {
	return protocol.Job{ID: "j1", Verb: protocol.VerbRemove, Scope: "dotnet:" + leftoverID}
}

func TestRemoveTakesAPackageAwayAndVerifies(t *testing.T) {
	f := newFakeDotnet()
	c, out := removeClient(t, f, policy.Install{})
	c.change(removeJob(), out.send, c.removeRun)
	st := out.final()
	if st.Code != protocol.CodeOK || st.Summary == nil || !slices.Equal(st.Summary.Packages, []string{leftoverName}) ||
		st.Summary.PackageCount != 1 || st.InstallStarted == nil {
		t.Fatalf("result: %+v", st)
	}
	if !slices.Equal(f.calls, []string{cachedSetup}) || f.reads != 2 {
		t.Errorf("started %q, read %d times", f.calls, f.reads)
	}
	if raw, err := os.ReadFile(st.Summary.LogFile); err != nil || string(raw) != "uninstall log\n" {
		t.Errorf("log: %q %v", raw, err)
	}
	var phases []protocol.Phase
	for _, s := range out.statuses() {
		if s.Phase != "" {
			phases = append(phases, s.Phase)
		}
	}
	if !slices.Equal(phases, []protocol.Phase{protocol.PhasePrechecking, protocol.PhaseInstalling, protocol.PhaseVerifying}) {
		t.Errorf("phases: %q", phases)
	}
	if left, _ := os.ReadDir(c.Cfg.StateDir); slices.ContainsFunc(left, func(e os.DirEntry) bool { return strings.HasPrefix(e.Name(), "remove-") }) {
		t.Error("the installer's temporary logs stay")
	}
	// It changed packages: the next run waits for the minimum interval.
	f.installed, f.release = true, true
	c.change(removeJob(), out.send, c.removeRun)
	if st := out.final(); st.Code != protocol.CodeRejectedRateLimited || len(f.calls) != 1 {
		t.Errorf("right after it: %+v", st)
	}
}

// The search for applications decides before the removal; afterwards only what is installed is read (ADR-0232).
func TestRemoveSearchesOnlyBefore(t *testing.T) {
	f := newFakeDotnet()
	c, out := removeClient(t, f, policy.Install{})
	var order []string
	c.Remover.Inventory = func(ctx context.Context) secinv.Inventory {
		order = append(order, "search")
		return f.inventory(ctx)
	}
	c.Remover.Installed = func(ctx context.Context) secinv.Inventory {
		order = append(order, "installed")
		return f.inventory(ctx)
	}
	c.change(removeJob(), out.send, c.removeRun)
	if st := out.final(); st.Code != protocol.CodeOK || !slices.Equal(order, []string{"search", "installed"}) {
		t.Errorf("%+v, read %q", st, order)
	}
}

// Everything that refuses a removal: nothing is started, and the run does not count for the minimum interval.
func TestRemoveRefuses(t *testing.T) {
	closed := &policy.Window{Days: []string{"sun"}, Start: "03:00", End: "04:00"}
	for name, c := range map[string]struct {
		change func(f *fakeDotnet, c *Client)
		want   protocol.Code
		detail string
	}{
		"not allowed in agent.yaml": {func(_ *fakeDotnet, c *Client) { c.Cfg.Remove.UnusedDotnet = false },
			protocol.CodeRejectedNotAllowed, ""},
		"an agent that cannot": {func(_ *fakeDotnet, c *Client) { c.Remover = nil }, protocol.CodeRejectedUnsupported, ""},
		"outside the window":   {func(_ *fakeDotnet, c *Client) { c.Cfg.Install.Window = closed }, protocol.CodeRejectedOutsideWindow, ""},
		"another run":          {func(_ *fakeDotnet, c *Client) { c.checkMu.Lock() }, protocol.CodeRejectedBusy, ""},
		"another installation": {func(f *fakeDotnet, _ *Client) { f.busy = true }, protocol.CodeRejectedBusy, "Windows Installer"},
		"gone since":           {func(f *fakeDotnet, _ *Client) { f.installed = false }, protocol.CodeRejectedChanged, leftoverID},
		"used since": {func(f *fakeDotnet, _ *Client) {
			f.pkg.Removable, f.pkg.Blocked, f.pkg.UsedBy = false, []string{secinv.BlockInUse}, []string{"shop (service shop)"}
		}, protocol.CodeRejectedInUse, "shop (service shop)"},
		"an application nothing starts since": {func(f *fakeDotnet, _ *Client) {
			f.pkg.Removable, f.pkg.Blocked = false, []string{secinv.BlockUnhosted}
		}, protocol.CodeRejectedInUse, secinv.BlockUnhosted},
		"an incomplete check": {func(f *fakeDotnet, _ *Client) {
			f.pkg.Removable, f.pkg.Blocked = false, []string{secinv.WarnScanIncomplete}
		}, protocol.CodeRejectedChanged, secinv.WarnScanIncomplete},
		"a process without visible modules has it open": {func(f *fakeDotnet, _ *Client) { f.open = leftoverPath + `\x.dll` },
			protocol.CodeRejectedInUse, "x.dll"},
		"open files cannot be told": {func(f *fakeDotnet, _ *Client) { f.openErr = errors.New("access denied") },
			protocol.CodeRejectedChanged, "access denied"},
	} {
		f := newFakeDotnet()
		cl, out := removeClient(t, f, policy.Install{})
		cl.Now = func() time.Time { return time.Date(2026, 12, 2, 12, 0, 0, 0, time.Local) } // a Wednesday
		c.change(f, cl)
		cl.change(removeJob(), out.send, cl.removeRun)
		st := out.final()
		if st.Code != c.want || !strings.Contains(st.Detail, c.detail) || st.InstallStarted != nil {
			t.Errorf("%s: %+v, want %s", name, st, c.want)
		}
		if len(f.calls) != 0 || cl.tooSoon() {
			t.Errorf("%s: started %q", name, f.calls)
		}
	}
}

// A removal takes one of install.burst, as an install does (ADR-0230).
func TestRemoveTakesOneOfTheBurst(t *testing.T) {
	f := newFakeDotnet()
	c, out := removeClient(t, f, policy.Install{Burst: 2})
	for i, want := range []protocol.Code{protocol.CodeOK, protocol.CodeOK, protocol.CodeRejectedRateLimited} {
		f.installed, f.release = true, true
		c.change(removeJob(), out.send, c.removeRun)
		if st := out.final(); st.Code != want {
			t.Fatalf("removal %d: %+v, want %s", i+1, st, want)
		}
	}
}

// A reason opens the window, as for an install.
func TestRemoveOutsideTheWindowWithAReason(t *testing.T) {
	f := newFakeDotnet()
	c, out := removeClient(t, f, policy.Install{Window: &policy.Window{Days: []string{"sun"}, Start: "03:00", End: "04:00"}})
	c.Now = func() time.Time { return time.Date(2026, 12, 2, 12, 0, 0, 0, time.Local) }
	j := removeJob()
	j.OutsideWindow = "finding to close"
	c.change(j, out.send, c.removeRun)
	if st := out.final(); st.Code != protocol.CodeOK {
		t.Errorf("%+v", st)
	}
}

// The second inventory decides, not the installer's exit code; a needed restart is said, never done.
func TestRemoveResult(t *testing.T) {
	exit := func(code int, gone, releaseGone bool) func(f *fakeDotnet) runner.Result {
		return func(f *fakeDotnet) runner.Result {
			f.installed, f.release = !gone, !releaseGone
			return runner.Result{ExitCode: code}
		}
	}
	for name, c := range map[string]struct {
		run    func(f *fakeDotnet) runner.Result
		shared bool
		want   protocol.Code
	}{
		"gone":                                  {exit(0, true, true), false, protocol.CodeOK},
		"gone after an odd exit code":           {exit(5, true, true), false, protocol.CodeOK},
		"gone, open files go with a restart":    {exit(3010, true, false), false, protocol.CodeOKRebootRequired},
		"still installed though it says ok":     {exit(0, false, false), false, protocol.CodeFailedVerification},
		"still installed, needs a restart":      {exit(3010, false, false), false, protocol.CodeFailedVerification},
		"still installed after an error":        {exit(1603, false, false), false, protocol.CodeFailedPackageManager},
		"another installation came first":       {exit(1618, false, false), false, protocol.CodeRejectedBusy},
		"its release stays, nobody says why":    {exit(0, true, false), false, protocol.CodeFailedVerification},
		"its release stays for another package": {exit(0, true, false), true, protocol.CodeOK},
		"the installer did not start": {func(*fakeDotnet) runner.Result { return runner.Result{Err: errors.New("not found")} },
			false, protocol.CodeFailedPackageManager},
	} {
		f := newFakeDotnet()
		f.uninstall, f.shared = c.run, c.shared
		cl, out := removeClient(t, f, policy.Install{})
		cl.change(removeJob(), out.send, cl.removeRun)
		if st := out.final(); st.Code != c.want || st.InstallStarted == nil {
			t.Errorf("%s: %+v, want %s", name, st, c.want)
		}
	}
}

// remove is announced only where agent.yaml allows it and the agent can.
func TestRemoveIsAnnouncedOnlyWithARemover(t *testing.T) {
	c, _ := removeClient(t, nil, policy.Install{})
	if slices.Contains(c.Verbs(), protocol.VerbRemove) {
		t.Error("announced without a remover")
	}
	c.Remover = newFakeDotnet().remover()
	if !slices.Contains(c.Verbs(), protocol.VerbRemove) {
		t.Error("not announced")
	}
	if NewDotnetRemover(policy.Config{}, "test") != nil {
		t.Error("a remover without remove.unused_dotnet")
	}
}

// Microsoft's installer restarts the host on its own with /quiet alone.
func TestUninstallNeverRestartsTheHost(t *testing.T) {
	if args := uninstallArgs(`C:\x.log`); !slices.Equal(args, []string{"/uninstall", "/quiet", "/norestart", "/log", `C:\x.log`}) {
		t.Errorf("%q", args)
	}
}

// A remove job reaches the remover through the signed job as any other.
func TestRemoveJobIsHandled(t *testing.T) {
	f := newFakeDotnet()
	c, out := removeClient(t, f, policy.Install{})
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Cfg.Hub.PublicKey = base64.StdEncoding.EncodeToString(pub)
	j := removeJob()
	j.Node, j.IssuedAt, j.ExpiresAt = "host-a", c.Now(), c.Now().Add(time.Minute)
	sj, err := protocol.SignJob(j, func(b []byte) []byte { return ed25519.Sign(key, b) })
	if err != nil {
		t.Fatal(err)
	}
	c.handleJob(context.Background(), sj, out.send)
	if st := out.final(); st.Code != protocol.CodeOK || st.T != wire.TJobStatus {
		t.Errorf("%+v", st)
	}
}
