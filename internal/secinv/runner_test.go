package secinv

import (
	"context"
	"regexp"
	"slices"
	"testing"
	"time"
)

const (
	runnerDir = `C:\agents\a1`
	gitLib    = `\git\mingw64\bin\libcrypto-3-x64.dll`
)

// withRunner is a host where a runner's update moved from 4.273.0 to 5.282.0: bin and externals link to the folders of
// 5.282.0, those of 4.273.0 stayed beside them. Each version brings its own OpenSSL with its git.
func withRunner() *fakeSys {
	f := newFake()
	f.services = []Service{{Name: "runner.example.a1", ImagePath: `"` + runnerDir + `\bin\AgentService.exe"`}}
	for _, v := range []string{"4.273.0", "5.282.0"} {
		f.file(runnerDir+`\bin.`+v+`\Agent.Listener.exe`, "x")
	}
	f.file(runnerDir+`\externals.4.273.0`+gitLib, "old").version = VersionInfo{FileVersion: "3.5.5.0"}
	f.file(runnerDir+`\externals.5.282.0`+gitLib, "new").version = VersionInfo{FileVersion: "3.5.7.0"}
	f.link(runnerDir+`\bin`, runnerDir+`\bin.5.282.0`)
	f.link(runnerDir+`\externals`, runnerDir+`\externals.5.282.0`)
	return f
}

// moveTo points both links of the runner at a version.
func (f *fakeSys) moveTo(version string) {
	f.links[pathKey(runnerDir+`\bin`)] = runnerDir + `\bin.` + version
	f.links[pathKey(runnerDir+`\externals`)] = runnerDir + `\externals.` + version
}

// drop takes a folder and everything in it away.
func (f *fakeSys) drop(dir string) {
	for k, p := range f.dirs {
		if under(p, dir) {
			delete(f.dirs, k)
		}
	}
	for k, ff := range f.files {
		if under(ff.path, dir) {
			delete(f.files, k)
		}
	}
}

var runnerKeyPattern = regexp.MustCompile(`^[0-9a-f]{12}/4\.273\.0$`)

// The version an update left beside the one the links lead to can go (ADR-0238). It is named without a path.
func TestARunnersOlderVersionCanGo(t *testing.T) {
	got := Runners(withRunner())
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	r := got[0]
	if r.Dir != runnerDir || r.Service != "runner.example.a1" || r.Current != "5.282.0" || len(r.Beside) != 1 {
		t.Fatalf("%+v", r)
	}
	v := r.Beside[0]
	if !v.Removable || len(v.Blocked) != 0 || v.Version != "4.273.0" || v.Key != RunnerKey(runnerDir, "4.273.0") ||
		!runnerKeyPattern.MatchString(v.Key) || !slices.Equal(v.Folders, []string{"bin.4.273.0", "externals.4.273.0"}) {
		t.Errorf("%+v", v)
	}
	if RunnerKey(`c:\AGENTS\A1`, "4.273.0") != v.Key || RunnerKey(`C:\agents\a2`, "4.273.0") == v.Key {
		t.Error("the key is the folder's, whatever its case")
	}
}

// What is not certain stays: a version newer than the current one (an update under way), every version where the links
// do not agree, one something starts from or has loaded, and any where the check is incomplete.
func TestARunnersVersionThatStays(t *testing.T) {
	f := withRunner()
	f.file(runnerDir+`\bin.5.283.1\Agent.Listener.exe`, "x")
	f.dir(runnerDir + `\externals.5.283.1`)
	got := Runners(f)[0]
	if len(got.Beside) != 2 || !got.Beside[0].Removable || got.Beside[1].Version != "5.283.1" ||
		!slices.Equal(got.Beside[1].Blocked, []string{BlockNotOlder}) {
		t.Errorf("a newer version: %+v", got.Beside)
	}

	f = withRunner()
	f.links[pathKey(runnerDir+`\externals`)] = runnerDir + `\externals.4.273.0`
	got = Runners(f)[0]
	if got.Current != "" || len(got.Beside) != 2 {
		t.Fatalf("links that do not agree: %+v", got)
	}
	for _, v := range got.Beside {
		if v.Removable || !slices.Equal(v.Blocked, []string{BlockCurrentUnclear}) {
			t.Errorf("links that do not agree: %+v", v)
		}
	}

	f = withRunner()
	f.links[pathKey(runnerDir+`\bin`)] = `D:\elsewhere\bin.5.282.0`
	if got := Runners(f)[0]; got.Current != "" {
		t.Errorf("a link that leads out of the runner's folder: %+v", got)
	}

	f = withRunner()
	f.services = append(f.services, Service{Name: "old", ImagePath: runnerDir + `\bin.4.273.0\Agent.Listener.exe run`})
	f.modules = []Module{{Path: runnerDir + `\externals.4.273.0` + gitLib, Label: "git.exe (PID 7)"}}
	v := Runners(f)[0].Beside[0]
	if v.Removable || !slices.Equal(v.Blocked, []string{BlockInUse}) ||
		!slices.Equal(v.UsedBy, []string{"service old", "git.exe (PID 7)"}) {
		t.Errorf("in use: %+v", v)
	}

	f = withRunner()
	f.user = true
	if v := Runners(f)[0].Beside[0]; v.Removable || !slices.Equal(v.Blocked, []string{WarnNotElevated}) {
		t.Errorf("not elevated: %+v", v)
	}
}

// A runner is found by its service; another service, a link that is a link of its own, or a folder named like a version
// that is no folder of its own is none of it.
func TestWhatIsNoRunner(t *testing.T) {
	f := withRunner()
	f.services = append(f.services, Service{Name: "other", ImagePath: `C:\Tools\bin\Service.exe`},
		Service{Name: "root", ImagePath: `C:\bin\AgentService.exe`})
	f.link(runnerDir+`\bin.4.200.0`, `D:\elsewhere`)
	f.file(runnerDir+`\externals.4.100.0`, "a file")
	got := Runners(f)
	if len(got) != 1 || len(got[0].Beside) != 1 {
		t.Errorf("%+v", got)
	}
}

// The inventory searches the runner's version folders, which no link leads the search to. A finding in the version left
// beside goes with it: by a job where agent.yaml allows it (ADR-0238). Below the link, a path is the file in the version
// it leads to.
func TestAFindingInARunnersOlderVersion(t *testing.T) {
	f := withRunner()
	in := Collect(context.Background(), f, Options{Node: "host-a"})
	if len(in.Runners) != 1 || len(in.OpenSSL) != 2 {
		t.Fatalf("runners %+v, libraries %+v", in.Runners, in.OpenSSL)
	}
	for _, l := range in.OpenSSL {
		left := under(l.Path, runnerDir+`\externals.4.273.0`)
		if slices.Contains(l.BelongsTo, "service runner.example.a1") == left {
			t.Errorf("only the current version belongs to the runner's service: %+v", l)
		}
	}
	finding := Finding{Software: "OpenSSL", Version: "3.5.5", Paths: []string{runnerDir + `\externals` + gitLib,
		runnerDir + `\externals.4.273.0` + gitLib}}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	got := Match(in, []Finding{finding}, now)[0]
	if got.Status != StatusPresent || got.Remedy == nil || got.Remedy.Kind != KindRemoveCandidate ||
		got.Remedy.Reason != ReasonRemoveNotAllowed || got.Remedy.Automatable {
		t.Fatalf("not allowed: %+v %+v", got, got.Remedy)
	}
	if e := got.Evidence[0]; e.Exists == nil || !*e.Exists || e.FileVersion == nil || *e.FileVersion != "3.5.7.0" {
		t.Errorf("below the link: %+v", e)
	}
	in.Scopes.RemoveRunner = true
	got = Match(in, []Finding{finding}, now)[0]
	if r := got.Remedy; !r.Automatable || r.Scope != "runner:"+RunnerKey(runnerDir, "4.273.0") || r.Reason != "" {
		t.Errorf("allowed: %+v", r)
	}
	if local := Run(context.Background(), f, Options{Findings: []Finding{finding}, Scopes: in.Scopes}).Findings[0]; local.Status != StatusPresent ||
		local.Remedy.Scope != got.Remedy.Scope {
		t.Errorf("on the host: %+v %+v", local, local.Remedy)
	}

	f.services = append(f.services, Service{Name: "old", ImagePath: runnerDir + `\bin.4.273.0\Agent.Listener.exe`})
	in = Collect(context.Background(), f, Options{Node: "host-a", Scopes: Scopes{RemoveRunner: true}})
	if r := Match(in, []Finding{finding}, now)[0].Remedy; r.Automatable || r.Reason != ReasonStillNeeded {
		t.Errorf("in use: %+v", r)
	}
}

// Once the version is gone, so is the finding: at the hub, which reads nothing on the host, because the inventory lists
// every version folder of the runner; below the link the version it leads to answers.
func TestAFindingGoesWithTheRunnersOlderVersion(t *testing.T) {
	f := withRunner()
	f.drop(runnerDir + `\bin.4.273.0`)
	f.drop(runnerDir + `\externals.4.273.0`)
	in := Collect(context.Background(), f, Options{Node: "host-a"})
	finding := Finding{Software: "OpenSSL", Version: "3.5.5", Paths: []string{runnerDir + `\externals` + gitLib,
		runnerDir + `\externals.4.273.0` + gitLib}}
	got := Match(in, []Finding{finding}, time.Now())[0]
	if got.Status != StatusFixed || got.Remedy != nil {
		t.Fatalf("%+v %+v", got, got.Remedy)
	}
	if e := got.Evidence[1]; e.Exists == nil || *e.Exists {
		t.Errorf("the version folder is gone: %+v", e)
	}
	if local := Run(context.Background(), f, Options{Findings: []Finding{finding}}).Findings[0]; local.Status != StatusFixed {
		t.Errorf("on the host: %+v", local)
	}

	// A library in a version folder the runner still has, but which the search, gone through the folder, did not find,
	// is not there either (ADR-0239).
	f = withRunner()
	in = Collect(context.Background(), f, Options{Node: "host-a"})
	other := Finding{Software: "OpenSSL", Version: "3.5.5", Paths: []string{runnerDir + `\externals.4.273.0\other\libssl-3-x64.dll`}}
	if got := Match(in, []Finding{other}, time.Now())[0]; got.Status != StatusNotFound {
		t.Errorf("not listed in a folder that is there: %+v", got)
	}
}

// Before the update the finding lies in the version the runner runs: it comes with the runner's update, and nothing of
// it is offered for removal.
func TestAFindingInARunnersCurrentVersion(t *testing.T) {
	f := withRunner()
	f.moveTo("4.273.0")
	f.drop(runnerDir + `\bin.5.282.0`)
	f.drop(runnerDir + `\externals.5.282.0`)
	in := Collect(context.Background(), f, Options{Node: "host-a", Scopes: Scopes{RemoveRunner: true}})
	if len(in.Runners) != 1 || in.Runners[0].Current != "4.273.0" || len(in.Runners[0].Beside) != 0 {
		t.Fatalf("%+v", in.Runners)
	}
	finding := Finding{Software: "OpenSSL", Version: "3.5.5", Paths: []string{runnerDir + `\externals` + gitLib}}
	got := Match(in, []Finding{finding}, time.Now())[0]
	if got.Status != StatusPresent || got.Remedy.Kind != KindApplicationUpdate || got.Remedy.Reason != ReasonOwnerUpdates {
		t.Errorf("%+v %+v", got, got.Remedy)
	}
}
