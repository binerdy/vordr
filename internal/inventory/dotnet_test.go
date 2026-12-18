package inventory

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/versions"
)

const shopDeps = `{
  "runtimeTarget": {"name": ".NETCoreApp,Version=v8.0"},
  "targets": {
    ".NETCoreApp,Version=v8.0": {
      "Shop/1.0.0": {"dependencies": {"Example.Web": "2.1.0", "Shop.Core": "1.0.0"}},
      "Shop.Core/1.0.0": {"dependencies": {"Example.Json": "13.0.3"}},
      "Example.Web/2.1.0": {"dependencies": {"Example.Logging": "8.0.0", "Example.Json": "13.0.3"}},
      "Example.Logging/8.0.0": {"dependencies": {"Example.Primitives": "8.0.1"}},
      "Example.Primitives/8.0.1": {},
      "Example.Json/13.0.3": {},
      "Bad Name/1.0.0": {}
    }
  },
  "libraries": {
    "Shop/1.0.0": {"type": "project"},
    "Shop.Core/1.0.0": {"type": "project"},
    "Example.Web/2.1.0": {"type": "package", "sha512": "x"},
    "Example.Logging/8.0.0": {"type": "package"},
    "Example.Primitives/8.0.1": {"type": "package"},
    "Example.Json/13.0.3": {"type": "package"},
    "Example.Runtime/8.0.0": {"type": "runtimepack"},
    "Bad Name/1.0.0": {"type": "package"}
  }
}`

// The packages come from deps.json: direct are those the application's own projects name, the others carry the
// direct one they came with; runtime packs and projects are no NuGet packages, a name the gallery would refuse stays
// on the host (ADR-0243).
func TestDotnetApp(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "Shop.deps.json"), shopDeps)
	loc := read("dotnet-shop", KindDotnetApp, dir)
	want := []string{"Example.Json@13.0.3!", "Example.Logging@8.0.0<Example.Web", "Example.Primitives@8.0.1<Example.Web",
		"Example.Web@2.1.0!"}
	if loc.Ecosystem != versions.NuGet || loc.Code != "" || loc.Skipped != 1 || !slices.Equal(pkgs(loc), want) {
		t.Errorf("got %s %q skipped %d %v", loc.Ecosystem, loc.Code, loc.Skipped, pkgs(loc))
	}
	if Updatable(KindDotnetApp) {
		t.Error("Vördr does not update a .NET application's packages")
	}
}

func TestDotnetAppUnreadable(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "Broken.deps.json"), `{"libraries": [`)
	if loc := read("x", KindDotnetApp, dir); loc.Code != CodeUnreadable || len(loc.Packages) != 0 {
		t.Errorf("broken deps.json: %+v", loc)
	}
	if loc := read("x", KindDotnetApp, t.TempDir()); loc.Code != CodeUnreadable {
		t.Errorf("no deps.json: %+v", loc)
	}
}

// A .NET application is read only for a hub that takes NuGet; in a folder that is also an npm project it gets a
// location of its own, "-nuget", and the npm one keeps its id.
func TestDotnetAppOnlyForAHubThatTakesNuGet(t *testing.T) {
	apps := t.TempDir()
	write(t, filepath.Join(apps, "shop", "Shop.deps.json"), shopDeps)
	write(t, filepath.Join(apps, "shop", "package.json"), `{"dependencies":{"chalk":"^5"}}`)
	npmPkg(t, filepath.Join(apps, "shop", "node_modules", "chalk"), "chalk", "5.6.1")
	configured := []Configured{{ID: "apps", Path: filepath.Join(apps, "*")}}
	ids := func(o Options) []string {
		var out []string
		for _, l := range Collect(o) {
			out = append(out, l.ID+" "+l.Kind)
		}
		return out
	}
	if got := ids(Options{Configured: configured}); !slices.Equal(got, []string{"apps-shop npm-dir"}) {
		t.Errorf("without NuGet: %v", got)
	}
	got := ids(Options{Configured: configured, Extra: []versions.Ecosystem{versions.NuGet}})
	if want := []string{"apps-shop npm-dir", "apps-shop-nuget dotnet-app"}; !slices.Equal(got, want) {
		t.Errorf("with NuGet: %v", got)
	}
}

func TestDotnetAppsDetected(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "opt", "Shop", "Shop.deps.json"), shopDeps)
	write(t, filepath.Join(root, "opt", "tool", "README"), "")
	ps := []place{{filepath.Join(root, "opt", "*"), KindDotnetApp, func(p []string) string { return "dotnet-" + p[0] }}}
	if got := detect(ps); len(got) != 1 || got[0].ID != "dotnet-shop" || got[0].Kind != KindDotnetApp {
		t.Errorf("got %+v", got)
	}
	var linux, windows int
	for _, p := range places("linux", "", "") {
		if p.kind == KindDotnetApp {
			linux++
		}
	}
	for _, p := range places("windows", "D:", `D:\Program Files`) {
		if p.kind == KindDotnetApp {
			windows++
		}
	}
	if linux != 3 || windows != 4 {
		t.Errorf("places: linux %d, windows %d", linux, windows)
	}
}

// NuGet packages have no registry the agent asks: they are not counted as failed, and nothing is asked.
func TestOutdatedLeavesNuGetAlone(t *testing.T) {
	f, reg := newFakeRegistry(t)
	locs := []Location{{ID: "dotnet-shop", Kind: KindDotnetApp, Ecosystem: versions.NuGet,
		Packages: []Package{{Name: "Example.Web", Version: "2.1.0", Direct: true}}}}
	if n := Outdated(context.Background(), reg, locs, now, 7*24*time.Hour, 0, 10); n != 0 ||
		locs[0].OutdatedFailed != 0 || locs[0].NotInRegistry != 0 || len(f.asked) != 0 {
		t.Errorf("failed %d, %+v, asked %v", n, locs[0], f.asked)
	}
}
