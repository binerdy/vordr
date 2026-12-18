package versions

import "testing"

func TestNuGetOrder(t *testing.T) {
	ordered := []string{"0.9", "1.0.0-alpha", "1.0.0-Alpha.2", "1.0.0-beta", "1.0.0-rc.1", "1.0", "1.0.0.1", "1.0.1",
		"1.2.0", "1.10.0", "13.0.1", "13.0.3.4"}
	for i := 0; i+1 < len(ordered); i++ {
		if c, ok := Compare(NuGet, ordered[i], ordered[i+1]); !ok || c != -1 {
			t.Errorf("%s < %s: got %d %v", ordered[i], ordered[i+1], c, ok)
		}
	}
	for _, same := range [][2]string{{"1.0", "1.0.0.0"}, {"1.0.0-BETA", "1.0.0-beta"}, {"2.1.0+build.5", "2.1.0"}, {"01.2", "1.2"}} {
		if c, ok := Compare(NuGet, same[0], same[1]); !ok || c != 0 {
			t.Errorf("%s = %s: got %d %v", same[0], same[1], c, ok)
		}
	}
	for _, bad := range []string{"", "v1.0", "1.0.0.0.0", "[1.0,2.0)", "1.0-", "latest", "1..0"} {
		if Valid(NuGet, bad) {
			t.Errorf("%q read as a version", bad)
		}
	}
	if pre, ok := Prerelease(NuGet, "6.0.0-preview.7"); !pre || !ok {
		t.Error("a pre-release not seen")
	}
	if NormalizeName(NuGet, " Newtonsoft.JSON ") != "newtonsoft.json" {
		t.Error("NuGet ids ignore case")
	}
	if !NuGet.Known() {
		t.Error("NuGet unknown")
	}
}
