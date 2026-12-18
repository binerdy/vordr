package hub

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/inventory"
	"github.com/psewar/vordr/internal/versions"
	"github.com/psewar/vordr/internal/wire"
)

// With Go in osv.ecosystems the hub asks for Go programs and matches their modules and the standard library they
// were built with (ADR-0244); a pseudo-version is a pre-release before its release.
func TestGoModulesAreMatched(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 6, 3, 0, 0, 0, time.UTC)}
	o := newOSVServer(t)
	o.publish("Go", dumpOf(t, []string{
		`{"id":"GO-2026-0001","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2026-100003"],` +
			`"affected":[{"package":{"ecosystem":"Go","name":"stdlib"},"ranges":[{"type":"SEMVER",` +
			`"events":[{"introduced":"0"},{"fixed":"1.24.9"}]}]}]}`,
		`{"id":"GO-2026-0002","modified":"2026-11-01T00:00:00Z",` +
			`"affected":[{"package":{"ecosystem":"Go","name":"example.org/net"},"ranges":[{"type":"SEMVER",` +
			`"events":[{"introduced":"0"},{"fixed":"0.31.0"}]}]}]}`,
	}))
	p := newTestPackages(t, t.TempDir(), o, []string{"PyPI", "Go"}, clk)
	if s := (&Server{Packages: p}); !slices.Contains(s.features(), wire.FeatureEcosystem("Go")) ||
		slices.Contains(s.features(), wire.FeatureEcosystem("NuGet")) {
		t.Errorf("features: %v", s.features())
	}
	_ = p.SetInventory("h", wire.Inventory{T: wire.TInventory, CheckedAt: clk.now(), Locations: []inventory.Location{
		{ID: "go-usr-local-bin", Kind: inventory.KindGoBinaries, Ecosystem: versions.Go, Path: "/usr/local/bin",
			Packages: []inventory.Package{
				{Name: "example.org/tool", Version: "1.4.0", Direct: true},
				{Name: "stdlib", Version: "1.24.2", Via: "example.org/tool"},
				{Name: "example.org/net", Version: "0.31.0-0.20260101000000-abcdefabcdef", Via: "example.org/tool"},
				{Name: "example.org/net", Version: "0.31.0", Via: "example.org/other"},
			}},
	}})
	p.refreshAll(context.Background(), func() {})
	v := p.View("h")
	if v == nil || v.Vulnerable == nil || *v.Vulnerable != 2 {
		t.Fatalf("view: %+v", v)
	}
	for _, f := range v.Findings {
		if f.Via != "example.org/tool" || f.Reach != wire.ReachByHand {
			t.Errorf("finding: %+v", f)
		}
	}
}
