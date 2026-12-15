package hub

import (
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/wire"
)

// windowsReport: a Windows host with two programs pending at winget and three updates at Windows Update, one of them
// a security update.
func windowsReport(at time.Time) wire.Report {
	return wire.Report{T: wire.TReport, CheckedAt: at, Sources: []source.Report{
		{Source: source.Winget, State: protocol.SourceUpdatesAvailable, Pending: 2,
			Packages: []source.Package{{Name: "jqlang.jq", From: "1.7", To: "1.8"}, {Name: "Example.App", From: "1", To: "2"}}},
		{Source: "winupdate", State: protocol.SourceUpdatesAvailable, Pending: 3, Security: 1,
			Packages: []source.Package{{Name: "KB5000001", To: "Update 1", Security: true}, {Name: "KB5000002", To: "Update 2"},
				{Name: "KB5000003", To: "Update 3"}}}}}
}

// ADR-0227: with the default scope programs the button takes winget's updates, not those of Windows Update, which the
// host still reports as pending.
func TestInstallableOfProgramsIsWingets(t *testing.T) {
	install := []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall}
	for _, c := range []struct {
		scope string
		want  int
	}{{"programs", 2}, {"all", 5}, {"security", 1}} {
		f := newViewFixture(t)
		f.host(t, "h", install, wire.PolicySummary{AllowedScopes: []string{c.scope}, DefaultScope: c.scope}, true)
		_ = f.srv.Reg.SetReport("h", windowsReport(f.now))
		if v := f.view(t, "h", f.now); v.Installable == nil || *v.Installable != c.want || v.Pending == nil || *v.Pending != 5 {
			t.Errorf("default scope %s: installable %v pending %v, want %d of 5", c.scope, v.Installable, v.Pending, c.want)
		}
	}
	f := newViewFixture(t) // a host without winget has no programs to install
	f.host(t, "h", install, wire.PolicySummary{AllowedScopes: []string{"programs"}, DefaultScope: "programs"}, true)
	_ = f.srv.Reg.SetReport("h", aptReport(f.now, 5, 2, nil))
	if v := f.view(t, "h", f.now); v.Installable == nil || *v.Installable != 0 {
		t.Errorf("without winget: installable %v, want 0", v.Installable)
	}
}

// ADR-0106: installable is what the install button would take under the host's policy.
func TestInstallableFollowsTheInstallButton(t *testing.T) {
	install := []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall}
	cases := []struct {
		name  string
		verbs []protocol.Verb
		pol   wire.PolicySummary
		want  int
	}{
		{"default scope all", install, wire.PolicySummary{AllowedScopes: []string{"security", "all"}, DefaultScope: "all"}, 5},
		{"default scope security", install, wire.PolicySummary{AllowedScopes: []string{"security"}, DefaultScope: "security"}, 2},
		{"only the security button", install, wire.PolicySummary{AllowedScopes: []string{"security"}, DefaultScope: "all"}, 2},
		{"no install button", []protocol.Verb{protocol.VerbCheck}, wire.PolicySummary{}, 0},
		{"install not allowed", install, wire.PolicySummary{DefaultScope: "all"}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newViewFixture(t)
			f.host(t, "h", c.verbs, c.pol, true)
			_ = f.srv.Reg.SetReport("h", aptReport(f.now, 5, 2, nil))
			v := f.view(t, "h", f.now)
			if v.Installable == nil || *v.Installable != c.want {
				t.Fatalf("installable %v, want %d", v.Installable, c.want)
			}
		})
	}
	// Unknown exactly when pending is: a failed check.
	f := newViewFixture(t)
	f.host(t, "h", install, cases[0].pol, true)
	failed := aptReport(f.now, 0, 0, nil)
	failed.Sources[0].State, failed.Sources[0].Code = protocol.SourceCheckFailed, protocol.CodePrecheckRepoUnreachable
	_ = f.srv.Reg.SetReport("h", failed)
	if v := f.view(t, "h", f.now); v.Installable != nil || v.Pending != nil {
		t.Fatalf("failed check: installable %v pending %v", v.Installable, v.Pending)
	}
}
