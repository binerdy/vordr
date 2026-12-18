package hub

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/inventory"
	"github.com/psewar/vordr/internal/versions"
	"github.com/psewar/vordr/internal/wire"
)

// The hub asks agents for NuGet packages only with NuGet in osv.ecosystems (ADR-0243).
func TestFeatureEcosystemNuGet(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 6, 3, 0, 0, 0, time.UTC)}
	o := newOSVServer(t)
	nuget := wire.FeatureEcosystem("NuGet")
	for ecos, want := range map[string]bool{"PyPI,npm": false, "PyPI,npm,NuGet": true, "NuGet": true, "Debian": false} {
		s := &Server{Packages: newTestPackages(t, t.TempDir(), o, strings.Split(ecos, ","), clk)}
		if got := slices.Contains(s.features(), nuget); got != want {
			t.Errorf("%s: %s %v, want %v", ecos, nuget, got, want)
		}
	}
	if s := (&Server{Packages: newTestPackages(t, t.TempDir(), nil, nil, clk)}); slices.Contains(s.features(), nuget) {
		t.Error("announced without OSV data")
	}
}

func TestExtraEcosystemsAreOSVEcosystems(t *testing.T) {
	for ecos, ok := range map[string]bool{"NuGet": true, "nuget": false, "Go": true, "golang": false, "crates.io": true, "cargo": false, "RubyGems": true, "rubygems": false, "Maven": true, "maven": false} {
		cfg := &OSVConfig{Ecosystems: []string{ecos}}
		cfg.applyDefaults()
		if got := len(cfg.check()) == 0; got != ok {
			t.Errorf("%s: accepted %v, want %v: %v", ecos, got, ok, cfg.check())
		}
	}
}

// A .NET application's packages are matched like pip's: NuGet ids ignore case, 1.2 is 1.2.0.0, and the fix is the
// vendor's to ship (by_hand), as Vördr does not update them.
func TestNuGetPackagesAreMatched(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 6, 3, 0, 0, 0, time.UTC)}
	o := newOSVServer(t)
	o.publish("NuGet", dumpOf(t, []string{
		`{"id":"GHSA-0000-1111-2222","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2026-100002"],` +
			`"affected":[{"package":{"ecosystem":"NuGet","name":"Example.Json"},"ranges":[{"type":"ECOSYSTEM",` +
			`"events":[{"introduced":"0"},{"fixed":"13.0.1"}]}]}]}`,
	}))
	p := newTestPackages(t, t.TempDir(), o, []string{"NuGet"}, clk)
	_ = p.SetInventory("h", wire.Inventory{T: wire.TInventory, CheckedAt: clk.now(), Locations: []inventory.Location{
		{ID: "dotnet-shop", Kind: inventory.KindDotnetApp, Ecosystem: versions.NuGet, Path: "/opt/shop",
			Packages: []inventory.Package{
				{Name: "example.json", Version: "12.0.3", Via: "Example.Web"},
				{Name: "Example.Web", Version: "2.1", Direct: true},
			}},
		{ID: "dotnet-other", Kind: inventory.KindDotnetApp, Ecosystem: versions.NuGet, Path: "/opt/other",
			Packages: []inventory.Package{{Name: "Example.Json", Version: "13.0.1.0", Direct: true}}},
	}})
	p.refreshAll(context.Background(), func() {})
	v := p.View("h")
	if v == nil || v.Vulnerable == nil || *v.Vulnerable != 1 || len(v.Findings) != 1 {
		t.Fatalf("view: %+v", v)
	}
	f := v.Findings[0]
	if f.Location != "dotnet-shop" || f.FixedIn != "13.0.1" || f.Reach != wire.ReachByHand || f.Via != "Example.Web" {
		t.Errorf("finding: %+v", f)
	}
}
