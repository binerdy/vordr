package versions

import (
	"regexp"
	"strings"
)

// NuGetVersion is a parsed NuGet version as NuGet.Versioning reads it: one to four numbers (major, minor, patch,
// revision; a missing one is 0), an optional pre-release after "-", build metadata after "+" that takes no part in the
// order. Labels compare without regard to case, as NuGet does.
type NuGetVersion struct {
	Numbers [4]string // digits without leading zeros
	Pre     []string
}

var nugetPattern = regexp.MustCompile(`^([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:\.([0-9]+))?` +
	`(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// ParseNuGet reads a version; ok is false for a range or anything else.
func ParseNuGet(s string) (NuGetVersion, bool) {
	m := nugetPattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return NuGetVersion{}, false
	}
	var v NuGetVersion
	for i := range v.Numbers {
		v.Numbers[i] = trimZeros(m[i+1])
	}
	if m[5] != "" {
		v.Pre = strings.Split(strings.ToLower(m[5]), ".")
	}
	return v, true
}

func (v NuGetVersion) IsPrerelease() bool { return len(v.Pre) > 0 }

// CompareNuGet orders a and b: -1, 0 or 1, by the numbers, then a release after its pre-releases, then the labels as
// semver orders them.
func CompareNuGet(a, b NuGetVersion) int {
	for i := range a.Numbers {
		if c := cmpDigits(a.Numbers[i], b.Numbers[i]); c != 0 {
			return c
		}
	}
	return CompareSemver(Semver{Major: "0", Minor: "0", Patch: "0", Pre: a.Pre}, Semver{Major: "0", Minor: "0", Patch: "0", Pre: b.Pre})
}
