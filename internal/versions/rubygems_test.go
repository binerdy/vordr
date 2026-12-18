package versions

import "testing"

// The order of Gem::Version's documentation and tests: letters make a pre-release that sorts before the release,
// "-" is ".pre.", trailing zeros do not count.
func TestGemOrder(t *testing.T) {
	ordered := []string{"0.9", "1.0.a", "1.0.a.2", "1.0.b1", "1.0.rc1", "1.0", "1.0.0.1", "1.0.1", "1.1.pre", "1.1",
		"1.2.3-1", "1.2.3", "1.10", "2.0.0.beta", "2.0.0.rc1", "2.0.0", "10"}
	for i := 0; i+1 < len(ordered); i++ {
		if c, ok := Compare(RubyGems, ordered[i], ordered[i+1]); !ok || c != -1 {
			t.Errorf("%s < %s: got %d %v", ordered[i], ordered[i+1], c, ok)
		}
	}
	for _, same := range [][2]string{{"1.0", "1"}, {"1.0.0", "1"}, {"1.2.3-1", "1.2.3.pre.1"}, {"01.2", "1.2"},
		{"1.0.a.0", "1.0.a"}} {
		if c, ok := Compare(RubyGems, same[0], same[1]); !ok || c != 0 {
			t.Errorf("%s = %s: got %d %v", same[0], same[1], c, ok)
		}
	}
	for _, bad := range []string{"", ">= 1.0", "v1.0", "1..0", "1.0-", "a.1"} {
		if Valid(RubyGems, bad) {
			t.Errorf("%q read as a version", bad)
		}
	}
	if pre, ok := Prerelease(RubyGems, "7.1.0.beta1"); !pre || !ok {
		t.Error("a pre-release not seen")
	}
	if pre, _ := Prerelease(RubyGems, "7.1.0"); pre {
		t.Error("a release taken for a pre-release")
	}
	if NormalizeName(RubyGems, "Rack") != "Rack" {
		t.Error("gem names are exact")
	}
}
