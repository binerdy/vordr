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

// With Maven in osv.ecosystems the hub asks for Java archives and matches their artifacts in Maven's order: a release
// candidate of the fixed version is still affected, "2.15.0.1" is past it (ADR-0247).
func TestMavenArtifactsAreMatched(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 6, 3, 0, 0, 0, time.UTC)}
	o := newOSVServer(t)
	o.publish("Maven", dumpOf(t, []string{
		`{"id":"GHSA-6666-7777-8888","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2026-100006"],` +
			`"affected":[{"package":{"ecosystem":"Maven","name":"org.example:example-json"},"ranges":[{"type":"ECOSYSTEM",` +
			`"events":[{"introduced":"2.0.0"},{"fixed":"2.15.0"}]}]}]}`,
	}))
	p := newTestPackages(t, t.TempDir(), o, []string{"Maven"}, clk)
	if s := (&Server{Packages: p}); !slices.Contains(s.features(), wire.FeatureEcosystem("Maven")) {
		t.Errorf("features: %v", s.features())
	}
	_ = p.SetInventory("h", wire.Inventory{T: wire.TInventory, CheckedAt: clk.now(), Locations: []inventory.Location{
		{ID: "java-shop", Kind: inventory.KindJavaArchives, Ecosystem: versions.Maven, Path: "/opt/shop",
			Packages: []inventory.Package{
				{Name: "org.example.shop:shop", Version: "1.4.0", Direct: true},
				{Name: "org.example:example-json", Version: "2.15.0-rc1", Via: "org.example.shop:shop"},
				{Name: "org.example:example-json", Version: "2.15.0.1", Via: "legacy"},
				{Name: "org.example:example-json", Version: "1.9", Via: "old"},
			}},
	}})
	p.refreshAll(context.Background(), func() {})
	v := p.View("h")
	if v == nil || v.Vulnerable == nil || *v.Vulnerable != 1 || v.Findings[0].Version != "2.15.0-rc1" ||
		v.Findings[0].Reach != wire.ReachByHand {
		t.Fatalf("view: %+v", v)
	}
}
