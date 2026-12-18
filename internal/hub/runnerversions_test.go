package hub

import (
	"slices"
	"testing"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// A version a runner's update left is offered to a command where the host's last inventory finds it removable (ADR-0238):
// nothing without the verb or against the host's policy, and no version a job could not name. The finding on it names
// the same key as its remedy's scope.
func TestTheHubOffersToRemoveARunnersOlderVersion(t *testing.T) {
	f, _ := securityFixture(t)
	f.host(t, "win", removeVerbs, wire.PolicySummary{OutsideWindow: true}, true)
	const dir = `C:\agents\a1`
	key := secinv.RunnerKey(dir, "4.273.0")
	runners := func(allowed bool) secinv.Inventory {
		in := winInventory()
		in.Scopes.RemoveRunner = allowed
		in.OpenSSL = append(in.OpenSSL, secinv.Library{Path: dir + `\externals.4.273.0\git\libcrypto-3-x64.dll`,
			FileVersion: new("3.5.5.0"), BelongsTo: []string{}, LoadedBy: []string{}, IdenticalTo: []string{}})
		in.Runners = []secinv.Runner{{Dir: dir, Service: "runner.example.a1", Current: "5.282.0", Beside: []secinv.RunnerVersion{
			{Key: key, Version: "4.273.0", Folders: []string{"bin.4.273.0", "externals.4.273.0"}, UsedBy: []string{},
				Removable: true, Blocked: []string{}},
			{Key: secinv.RunnerKey(dir, "5.283.1"), Version: "5.283.1", Folders: []string{"bin.5.283.1"}, UsedBy: []string{},
				Blocked: []string{secinv.BlockNotOlder}},
			{Key: "C:/odd", Version: "1.0", Folders: []string{}, UsedBy: []string{}, Removable: true, Blocked: []string{}},
		}}}
		return in
	}
	if err := f.srv.Security.SetInventory("win", runners(true)); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Security.SetList("win", []secinv.Finding{{Software: "OpenSSL", Version: "3.5.5",
		Paths: []string{dir + `\externals.4.273.0\git\libcrypto-3-x64.dll`}}}); err != nil {
		t.Fatal(err)
	}
	v := f.view(t, "win", f.now)
	if !slices.Equal(v.Capabilities.RemoveRunner, []string{key}) {
		t.Errorf("capabilities: %+v", v.Capabilities)
	}
	if fd := v.SecurityFindings.Findings[0]; fd.Remedy == nil || fd.Remedy.Scope != "runner:"+key || !fd.Remedy.Automatable {
		t.Errorf("finding: %+v %+v", fd, fd.Remedy)
	}
	for cmd, want := range map[string]AdminCode{
		"remove_runner:" + key:                              AdminOK,
		"remove_runner:" + secinv.RunnerKey(dir, "5.283.1"): AdminNotAllowed, // newer than the current one
		"remove_runner:" + secinv.RunnerKey(dir, "4.0.0"):   AdminNotAllowed, // not there
		"remove_runner:C:/odd":                              AdminBadRequest,
		"remove_runner:":                                    AdminBadRequest,
	} {
		verb, scope, code := f.srv.Resolve("win", cmd)
		if code != want || code == AdminOK && (verb != protocol.VerbRemove || scope != "runner:"+key) {
			t.Errorf("%s: %s %s %s, want %s", cmd, verb, scope, code, want)
		}
	}
	// The policy does not allow it.
	if err := f.srv.Security.SetInventory("win", runners(false)); err != nil {
		t.Fatal(err)
	}
	if c := f.view(t, "win", f.now).Capabilities; c.RemoveRunner != nil {
		t.Errorf("against the policy: %+v", c)
	}
	if _, _, code := f.srv.Resolve("win", "remove_runner:"+key); code != AdminNotAllowed {
		t.Errorf("against the policy: %s", code)
	}
	// An agent that does not announce remove.
	f.host(t, "older", []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall}, wire.PolicySummary{}, true)
	if err := f.srv.Security.SetInventory("older", runners(true)); err != nil {
		t.Fatal(err)
	}
	if c := f.view(t, "older", f.now).Capabilities; c.RemoveRunner != nil {
		t.Errorf("offered without the verb: %+v", c)
	}
	if _, _, code := f.srv.Resolve("older", "remove_runner:"+key); code != AdminVerbUnsupported {
		t.Errorf("without the verb: %s", code)
	}
}
