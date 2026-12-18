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

// With RubyGems in osv.ecosystems the hub asks for gem homes and matches their gems in Gem::Version's order: a
// pre-release of the fixed version is still affected (ADR-0246).
func TestGemsAreMatched(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 6, 3, 0, 0, 0, time.UTC)}
	o := newOSVServer(t)
	o.publish("RubyGems", dumpOf(t, []string{
		`{"id":"GHSA-3333-4444-5555","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2026-100005"],` +
			`"affected":[{"package":{"ecosystem":"RubyGems","name":"rack"},"ranges":[{"type":"ECOSYSTEM",` +
			`"events":[{"introduced":"3.0.0"},{"fixed":"3.0.9"}]}]}]}`,
	}))
	p := newTestPackages(t, t.TempDir(), o, []string{"RubyGems"}, clk)
	if s := (&Server{Packages: p}); !slices.Contains(s.features(), wire.FeatureEcosystem("RubyGems")) {
		t.Errorf("features: %v", s.features())
	}
	_ = p.SetInventory("h", wire.Inventory{T: wire.TInventory, CheckedAt: clk.now(), Locations: []inventory.Location{
		{ID: "gems-3-3-0", Kind: inventory.KindGemHome, Ecosystem: versions.RubyGems, Path: "/var/lib/gems/3.3.0",
			Packages: []inventory.Package{
				{Name: "rack", Version: "3.0.9.rc1"},
				{Name: "rack", Version: "3.0.9"},
				{Name: "rack", Version: "2.2.8"},
			}},
	}})
	p.refreshAll(context.Background(), func() {})
	v := p.View("h")
	if v == nil || v.Vulnerable == nil || *v.Vulnerable != 1 || v.Findings[0].Version != "3.0.9.rc1" ||
		v.Findings[0].Reach != wire.ReachByHand {
		t.Fatalf("view: %+v", v)
	}
}
