package hub

import (
	"slices"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/wire"
)

// Packages the host's agent.yaml holds (install.hold, ADR-0229).

const holdReason = "its server stays on 2.x"

// heldReport: a Windows host's report at at - open winget updates nobody decided about, and one package agent.yaml
// holds where held is set.
func heldReport(at time.Time, open int, held bool) wire.Report {
	src := source.Report{Source: "winget", State: protocol.SourceUpToDate, CheckedAt: at}
	for i := range open {
		src.Packages = append(src.Packages, source.Package{Name: "Example.App" + string(rune('A'+i)), From: "1", To: "2"})
	}
	if held {
		src.Packages = append(src.Packages, source.Package{Name: "Example.BackupClient", From: "2.7.1", To: "3.2.0",
			Major: true, KeptBack: true, Hold: holdReason})
		src.KeptBack, src.KeptBackWhy = 1, protocol.KeptBackHeld
	}
	if src.Pending = len(src.Packages); src.Pending > 0 {
		src.State = protocol.SourceUpdatesAvailable
	}
	return wire.Report{T: wire.TReport, CheckedAt: at, Sources: []source.Report{src}}
}

func windowsFixture(t *testing.T) *viewFixture { return windowsFixtureWith(t, "all") }

// windowsFixtureWith: a Windows host whose install button takes scope.
func windowsFixtureWith(t *testing.T, scope string) *viewFixture {
	t.Helper()
	f := newViewFixture(t)
	f.host(t, "pc", []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall},
		wire.PolicySummary{AllowedScopes: []string{scope}, DefaultScope: scope}, true)
	return f
}

// A held package stays pending and kept back, the view names it with the operator's reason, and the install button
// does not count it, whether it takes everything or only winget's programs (ADR-0227).
func TestHeldPackagesAreShownAndNotInstallable(t *testing.T) {
	for _, scope := range []string{"all", "programs"} {
		t.Run(scope, func(t *testing.T) { heldShownAndNotInstallable(t, scope) })
	}
}

func heldShownAndNotInstallable(t *testing.T, scope string) {
	f := windowsFixtureWith(t, scope)
	_ = f.srv.Reg.SetReport("pc", heldReport(f.now, 1, true))
	v := f.view(t, "pc", f.now)
	if *v.Pending != 2 || *v.Installable != 1 || *v.KeptBack != 1 || v.KeptBackWhy != protocol.KeptBackHeld {
		t.Fatalf("pending %d installable %d kept back %d (%s)", *v.Pending, *v.Installable, *v.KeptBack, v.KeptBackWhy)
	}
	want := []wire.HeldPackageView{{Name: "Example.BackupClient", From: "2.7.1", To: "3.2.0", Reason: holdReason}}
	if !slices.Equal(v.HeldPackages, want) {
		t.Fatalf("held packages: %+v", v.HeldPackages)
	}
	if p := v.System.Packages; len(p) != 2 || p[0].Held || !p[1].Held {
		t.Fatalf("packages: %+v", p)
	}
	_ = f.srv.Reg.SetReport("pc", heldReport(f.now, 0, true))
	if v := f.view(t, "pc", f.now); *v.Installable != 0 || *v.Pending != 1 {
		t.Fatalf("only held: installable %d, pending %d", *v.Installable, *v.Pending)
	}
	_ = f.srv.Reg.SetReport("pc", heldReport(f.now, 1, false))
	if v := f.view(t, "pc", f.now); v.HeldPackages != nil || v.KeptBack != nil {
		t.Fatalf("none held: %+v %v", v.HeldPackages, v.KeptBack)
	}
}

// Leaving a held package is decided: it never makes the host stale. Any other pending update does, from when it
// appeared, and a package agent.yaml no longer holds counts from the next report on.
func TestHeldPackagesAreNotStale(t *testing.T) {
	f := windowsFixture(t)
	start := f.now
	_ = f.srv.Reg.SetReportAt("pc", heldReport(start, 0, true), start)
	if v := f.view(t, "pc", start.Add(30*day)); stale(v) {
		t.Fatalf("only a held package, 30 days on: %+v", v.Problem)
	}
	_ = f.srv.Reg.SetReportAt("pc", heldReport(start.Add(30*day), 1, true), start.Add(30*day))
	if v := f.view(t, "pc", start.Add(36*day)); stale(v) {
		t.Fatalf("an update next to it, 6 days on: %+v", v.Problem)
	}
	if v := f.view(t, "pc", start.Add(38*day)); !stale(v) {
		t.Fatal("an update next to it, 8 days on: not stale")
	}
	// Installed: only the held one is left, and the problem ends.
	_ = f.srv.Reg.SetReportAt("pc", heldReport(start.Add(38*day), 0, true), start.Add(38*day))
	if v := f.view(t, "pc", start.Add(60*day)); stale(v) {
		t.Fatalf("only the held one left: %+v", v.Problem)
	}
	// No longer held: it counts from the report that says so.
	free := heldReport(start.Add(60*day), 0, true)
	free.Sources[0].KeptBack, free.Sources[0].KeptBackWhy = 0, protocol.KeptBackNone
	free.Sources[0].Packages[0].KeptBack, free.Sources[0].Packages[0].Hold = false, ""
	_ = f.srv.Reg.SetReportAt("pc", free, start.Add(60*day))
	if v := f.view(t, "pc", start.Add(66*day)); stale(v) {
		t.Fatalf("freed, 6 days on: %+v", v.Problem)
	}
	if v := f.view(t, "pc", start.Add(68*day)); !stale(v) {
		t.Fatal("freed, 8 days on: not stale")
	}
}

// Only a hold is a decision: what another reason keeps back still counts as pending too long.
func TestOtherKeptBackStaysStale(t *testing.T) {
	f := windowsFixture(t)
	rep := heldReport(f.now, 0, true)
	for _, why := range []protocol.KeptBackReason{protocol.KeptBackNone, protocol.KeptBackInstallMode, protocol.KeptBackOtherBranch} {
		rep.Sources[0].KeptBackWhy = why
		_ = f.srv.Reg.SetReportAt("pc", rep, f.now)
		if v := f.view(t, "pc", f.now.Add(8*day)); !stale(v) {
			t.Errorf("%q: not stale", why)
		}
	}
}

// A hold in agent.yaml and a hold at the hub (ADR-0208) on one host: each leaves out its own update only, and ending
// the hub's hold starts the clock for the release.
func TestHeldPackageNextToAHeldRelease(t *testing.T) {
	f := windowsFixture(t)
	rep := branchReport(f.now, "1.3.0", 0)
	rep.Sources = append(rep.Sources, heldReport(f.now, 0, true).Sources...)
	_ = f.srv.Reg.SetReportAt("pc", rep, f.now)
	if v := f.view(t, "pc", f.now.Add(8*day)); !stale(v) {
		t.Fatal("the release is not held: not stale")
	}
	if code := f.srv.Reg.HoldRelease("pc", "1.3.0", "ha:test", f.now); code != AdminOK {
		t.Fatal(code)
	}
	if v := f.view(t, "pc", f.now.Add(8*day)); stale(v) {
		t.Fatalf("both held: %+v", v.Problem)
	}
	if code := f.srv.Reg.HoldRelease("pc", "", "cli", f.now); code != AdminOK {
		t.Fatal(code)
	}
	if v := f.view(t, "pc", f.now.Add(8*day)); !stale(v) {
		t.Fatal("the release is free again: not stale")
	}
}
