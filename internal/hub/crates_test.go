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

// With crates.io in osv.ecosystems the hub asks for Rust programs and matches their crates (ADR-0245).
func TestCratesAreMatched(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 6, 3, 0, 0, 0, time.UTC)}
	o := newOSVServer(t)
	o.publish("crates.io", dumpOf(t, []string{
		`{"id":"RUSTSEC-2026-0001","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2026-100004"],` +
			`"affected":[{"package":{"ecosystem":"crates.io","name":"regex"},"ranges":[{"type":"SEMVER",` +
			`"events":[{"introduced":"0"},{"fixed":"1.10.3"}]}]}]}`,
	}))
	p := newTestPackages(t, t.TempDir(), o, []string{"crates.io"}, clk)
	if s := (&Server{Packages: p}); !slices.Contains(s.features(), wire.FeatureEcosystem("crates.io")) {
		t.Errorf("features: %v", s.features())
	}
	_ = p.SetInventory("h", wire.Inventory{T: wire.TInventory, CheckedAt: clk.now(), Locations: []inventory.Location{
		{ID: "rust-usr-local-bin", Kind: inventory.KindRustBinaries, Ecosystem: versions.CratesIO, Path: "/usr/local/bin",
			Packages: []inventory.Package{
				{Name: "example-tool", Version: "14.1.0", Direct: true},
				{Name: "regex", Version: "1.10.2", Via: "example-tool"},
				{Name: "regex", Version: "1.10.3", Via: "other-tool"},
			}},
	}})
	p.refreshAll(context.Background(), func() {})
	v := p.View("h")
	if v == nil || v.Vulnerable == nil || *v.Vulnerable != 1 || v.Findings[0].Version != "1.10.2" ||
		v.Findings[0].Reach != wire.ReachByHand {
		t.Fatalf("view: %+v", v)
	}
}
