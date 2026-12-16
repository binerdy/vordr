package hub

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// Removing an unused .NET package through the hub (ADR-0228): what it offers, to whom, and what the view says.

// withPackages is winInventory after an update left ASP.NET Core 8.0.31 behind; the policy allows removing.
func withPackages() secinv.Inventory {
	in := winInventory()
	in.Scopes.RemoveDotnet = true
	in.Scan.UnreadableProcesses, in.Scan.UnreadableProcessNames = 1, []string{"csrss.exe"}
	in.Dotnet.Runtimes = append(in.Dotnet.Runtimes, secinv.Runtime{Name: "Microsoft.AspNetCore.App", Version: "8.0.31",
		Architecture: "x64", Path: `C:\Program Files\dotnet\shared\Microsoft.AspNetCore.App\8.0.31`, Assessment: secinv.AssessNoUse,
		Support: secinv.SupportEnded, SupersededBy: "8.0.34"})
	in.Dotnet.Packages = []secinv.DotnetPackage{
		{ID: "aspnetcore-8.0.31-x64", Name: "Microsoft ASP.NET Core 8.0.31 - Shared Framework (x64)", Version: "8.0.31",
			Releases: []string{"Microsoft.AspNetCore.App 8.0.31 (x64)"}, SupersededBy: "8.0.34", Removable: true},
		{ID: "runtime-8.0.11-x64", Name: "Microsoft .NET Runtime - 8.0.11 (x64)", Version: "8.0.11",
			Releases: []string{"Microsoft.NETCore.App 8.0.11 (x64)"}, Removable: true,
			Doubts: []string{secinv.DoubtUserProfiles, secinv.DoubtProcesses}},
		{ID: "hosting-10.0.2", Name: "Microsoft .NET 10.0.2 - Windows Server Hosting", Version: "10.0.2",
			Releases: []string{"Microsoft.NETCore.App 10.0.2 (x64)"}, UsedBy: []string{"web (site Default)"},
			Blocked: []string{secinv.BlockInUse, secinv.BlockIISModule}},
	}
	return in
}

var removeVerbs = []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall, protocol.VerbRemove}

func TestTheHubOffersTheRemovalOfUnusedPackages(t *testing.T) {
	f, _ := securityFixture(t)
	f.host(t, "win", removeVerbs, wire.PolicySummary{OutsideWindow: true}, true)
	if err := f.srv.Security.SetInventory("win", withPackages()); err != nil {
		t.Fatal(err)
	}
	want := []string{"aspnetcore-8.0.31-x64", "runtime-8.0.11-x64"}
	if c := f.view(t, "win", f.now).Capabilities; !slices.Equal(c.RemoveDotnet, want) || !c.OutsideWindow {
		t.Fatalf("capabilities: %+v", c)
	}
	for cmd, want := range map[string]AdminCode{
		"remove_dotnet:aspnetcore-8.0.31-x64": AdminOK,
		"remove_dotnet:hosting-10.0.2":        AdminNotAllowed, // in use
		"remove_dotnet:aspnetcore-8.0.34-x64": AdminNotAllowed, // not what the host reported
		"remove_dotnet:chrome":                AdminBadRequest,
		"remove_dotnet:":                      AdminBadRequest,
	} {
		verb, scope, code := f.srv.Resolve("win", cmd)
		if code != want || code == AdminOK && (verb != protocol.VerbRemove || scope != "dotnet:aspnetcore-8.0.31-x64") {
			t.Errorf("%s: %s %s %s, want %s", cmd, verb, scope, code, want)
		}
	}

	// An agent that does not announce remove, as one before it or one whose agent.yaml does not allow it, gets no offer.
	f.host(t, "older", []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall}, wire.PolicySummary{}, true)
	if err := f.srv.Security.SetInventory("older", withPackages()); err != nil {
		t.Fatal(err)
	}
	if c := f.view(t, "older", f.now).Capabilities; c.RemoveDotnet != nil {
		t.Errorf("offered without the verb: %+v", c)
	}
	if _, _, code := f.srv.Resolve("older", "remove_dotnet:aspnetcore-8.0.31-x64"); code != AdminVerbUnsupported {
		t.Errorf("without the verb: %s", code)
	}
	// An inventory of a policy that does not allow it offers nothing either.
	in := withPackages()
	in.Scopes.RemoveDotnet = false
	if err := f.srv.Security.SetInventory("win", in); err != nil {
		t.Fatal(err)
	}
	if c := f.view(t, "win", f.now).Capabilities; c.RemoveDotnet != nil {
		t.Errorf("offered against the policy: %+v", c)
	}
}

// Role operate may remove, observe may not; the host's window and minimum interval hold as for an install.
func TestWhoMayRemoveAndWhen(t *testing.T) {
	f, _ := securityFixture(t)
	f.host(t, "win", removeVerbs, wire.PolicySummary{MinIntervalH: 6, TZ: "UTC",
		Window: &wire.WindowInfo{Days: []string{"sun"}, Start: "03:00", End: "04:00"}}, true)
	if err := f.srv.Security.SetInventory("win", withPackages()); err != nil {
		t.Fatal(err)
	}
	f.now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC) // a Wednesday
	send := func(client *haSession) string {
		return f.srv.haCommand(client, wire.Command{T: wire.TCommand, RequestID: "1", Node: "win",
			Command: "remove_dotnet:aspnetcore-8.0.31-x64"}).Code
	}
	if code := send(f.haClient(t, "viewer", RoleObserve)); code != string(AdminRoleForbids) {
		t.Errorf("observe: %s", code)
	}
	operate := f.haClient(t, "cockpit", RoleOperate)
	if code := send(operate); code != string(AdminOutsideWindow) {
		t.Errorf("outside the window, an agent without reasons: %s", code)
	}
	f.now = time.Date(2026, 12, 6, 3, 30, 0, 0, time.UTC) // the Sunday after, in the window
	if code := send(operate); code != string(AdminNotConnected) {
		t.Errorf("in the window, the host away: %s", code)
	}
	if err := f.srv.Reg.SetLastInstall("win", f.now.Add(-time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if code := send(operate); code != string(AdminRateLimited) {
		t.Errorf("an hour after the last run: %s", code)
	}
}

// The view names the package of a finding and since when nothing used it; the time survives a restart, and a use ends it.
func TestTheViewSaysSinceWhenAPackageIsUnused(t *testing.T) {
	f, dir := securityFixture(t)
	f.host(t, "win", removeVerbs, wire.PolicySummary{}, true)
	first := f.now.UTC()
	list := []secinv.Finding{{Software: "asp.net_core", Vendor: "microsoft", Version: "8.0.31",
		Paths: []string{`c:\program files\dotnet\shared\microsoft.aspnetcore.app\8.0.31\microsoft.aspnetcore.dll`}}}
	if err := f.srv.Security.SetList("win", list); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.srv.Security.SetInventory("win", withPackages()); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(24 * time.Hour)
	}
	again, err := NewSecurityFindings(dir, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []*SecurityFindings{f.srv.Security, again} {
		v := sec.View("win")
		if len(v.Findings) != 1 || !slices.Equal(v.Findings[0].Packages, []string{"aspnetcore-8.0.31-x64"}) ||
			!v.Findings[0].Remedy.Automatable || v.Findings[0].Remedy.Scope != "dotnet:aspnetcore-8.0.31-x64" {
			t.Fatalf("finding: %+v", v.Findings)
		}
		if len(v.Packages) != 3 || v.Packages[0].SupersededBy != "8.0.34" || !v.Packages[0].Removable ||
			v.Packages[0].UnusedSince == nil || !v.Packages[0].UnusedSince.Equal(first) {
			t.Fatalf("package: %+v", v.Packages)
		}
		if used := v.Packages[2]; used.UnusedSince != nil || used.Removable || !slices.Equal(used.UsedBy, []string{"web (site Default)"}) {
			t.Fatalf("in use: %+v", used)
		}
		if !slices.Equal(v.UnreadableProcesses, []string{"csrss.exe"}) {
			t.Fatalf("processes: %q", v.UnreadableProcesses)
		}
	}
	// Used once in between: the time starts again.
	used := withPackages()
	used.Dotnet.Packages[0].Removable, used.Dotnet.Packages[0].Blocked = false, []string{secinv.BlockUnhosted}
	for _, in := range []secinv.Inventory{used, withPackages()} {
		if err := f.srv.Security.SetInventory("win", in); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.srv.Security.View("win").Packages; !got[0].UnusedSince.Equal(f.now) || !got[1].UnusedSince.Equal(first) {
		t.Errorf("since: %v %v", got[0].UnusedSince, got[1].UnusedSince)
	}
}

// A package under an id no command could name is never offered or shown, and many packages stay within the view's size.
func TestPackagesOfAnAgentAreBounded(t *testing.T) {
	f, _ := securityFixture(t)
	f.host(t, "win", removeVerbs, wire.PolicySummary{}, true)
	in := withPackages()
	in.Dotnet.Packages = []secinv.DotnetPackage{{ID: `x" --purge`, Removable: true}}
	for i := range wire.MaxSecurityPackages + 50 {
		in.Dotnet.Packages = append(in.Dotnet.Packages, secinv.DotnetPackage{ID: fmt.Sprintf("hosting-8.0.%d", i),
			Name: strings.Repeat("n", 900), Removable: true})
	}
	if err := f.srv.Security.SetInventory("win", in); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Security.SetList("win", winList()); err != nil {
		t.Fatal(err)
	}
	if got := f.srv.Security.Removable("win"); len(got) != wire.MaxSecurityPackages || got[0] != "hosting-8.0.0" {
		t.Errorf("offered %d, first %v", len(got), got[:1])
	}
	v := f.srv.Security.View("win")
	if raw, _ := json.Marshal(v); len(raw) > wire.MaxSecurityFindingsBytes || !v.Cut || len(v.Packages) == 0 {
		t.Errorf("%d bytes, cut %v, %d packages", len(raw), v.Cut, len(v.Packages))
	}
}
