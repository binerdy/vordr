package agent

import (
	"slices"
	"testing"

	"github.com/psewar/vordr/internal/versions"
	"github.com/psewar/vordr/internal/wire"
)

// The agent asks for an ecosystem beyond PyPI and npm only when the hub announced it (ADR-0243).
func TestExtraEcosystemsOnlyWhenAnnounced(t *testing.T) {
	c := &Client{}
	c.setFeatures([]string{wire.FeatureInventory})
	if got := c.extraEcosystems(); len(got) != 0 {
		t.Errorf("not announced: %v", got)
	}
	c.setFeatures([]string{wire.FeatureInventory, wire.FeatureEcosystem("NuGet"), wire.FeatureEcosystem("Unknown")})
	if got := c.extraEcosystems(); !slices.Equal(got, []versions.Ecosystem{versions.NuGet}) {
		t.Errorf("announced: %v", got)
	}
}
