package versions

import "testing"

// The examples of Maven's version order specification and of ComparableVersion's tests for qualifiers.
func TestMavenOrder(t *testing.T) {
	for _, ordered := range [][]string{
		{"1", "1.1"},
		{"1-snapshot", "1", "1-sp"},
		{"1-foo2", "1-foo10"},
		{"1-foo", "1-1", "1.1"},
		{"1-ga.1", "1-sp.1"},
		{"1-sp-1", "1-ga-1"},
		{"1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2", "1-m11", "1-rc", "1-cr2",
			"1-rc123", "1-SNAPSHOT", "1", "1-sp", "1-sp2", "1-sp123", "1-abc", "1-def", "1-pom-1", "1-1-snapshot", "1-1",
			"1-2", "1-123"},
		{"2.0.0-M1", "2.0.0-RC1", "2.0.0", "2.0.0.1", "2.0.1", "2.10.0"},
		{"5.3.30", "6.0.0-M2", "6.0.0"},
		{"2.17.0", "2.17.1"},
	} {
		for i := 0; i+1 < len(ordered); i++ {
			if c, ok := Compare(Maven, ordered[i], ordered[i+1]); !ok || c != -1 {
				t.Errorf("%s < %s: got %d %v", ordered[i], ordered[i+1], c, ok)
			}
			if c, _ := Compare(Maven, ordered[i+1], ordered[i]); c != 1 {
				t.Errorf("%s > %s: got %d", ordered[i+1], ordered[i], c)
			}
		}
	}
	for _, same := range [][2]string{{"1.ga", "1"}, {"1-ga", "1"}, {"1-0", "1"}, {"1.0", "1"}, {"1.0.0", "1"},
		{"1-final", "1"}, {"1.foo", "1-foo"}, {"1-a1", "1-alpha-1"}, {"1cr", "1rc"}} {
		if c, ok := Compare(Maven, same[0], same[1]); !ok || c != 0 {
			t.Errorf("%s = %s: got %d %v", same[0], same[1], c, ok)
		}
	}
	for _, bad := range []string{"", "[1.0,2.0)", "1.0 2.0", "${project.version}"} {
		if Valid(Maven, bad) {
			t.Errorf("%q read as a version", bad)
		}
	}
	for v, want := range map[string]bool{"2.0.0-RC1": true, "1.0-SNAPSHOT": true, "1.0.Final": false, "1.0-sp1": false,
		"2.0.0": false, "1.0-jre": false} {
		if pre, ok := Prerelease(Maven, v); pre != want || !ok {
			t.Errorf("pre-release %s: %v %v", v, pre, ok)
		}
	}
}
