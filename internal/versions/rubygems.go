package versions

import (
	"regexp"
	"strings"
)

// GemVersion is a version as RubyGems' Gem::Version reads it: segments of digits or letters ("1.0.0.pre2" is 1, 0, 0,
// pre, 2), a "-" read as ".pre.", trailing zeros of the numeric part and of the rest dropped when ordering.
type GemVersion struct {
	segments []string // digits without leading zeros, or letters
}

var gemPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
var gemSegment = regexp.MustCompile(`[0-9]+|[a-zA-Z]+`)

// ParseGem reads a version; ok is false for a requirement (">= 1") or anything else Gem::Version refuses.
func ParseGem(s string) (GemVersion, bool) {
	s = strings.TrimSpace(s)
	if !gemPattern.MatchString(s) {
		return GemVersion{}, false
	}
	var v GemVersion
	for _, seg := range gemSegment.FindAllString(strings.ReplaceAll(s, "-", ".pre."), -1) {
		if allDigits(seg) {
			seg = trimZeros(seg)
		}
		v.segments = append(v.segments, seg)
	}
	return v, true
}

// IsPrerelease: any letter makes a pre-release, as in Gem::Version#prerelease?.
func (v GemVersion) IsPrerelease() bool {
	for _, s := range v.segments {
		if !allDigits(s) {
			return true
		}
	}
	return false
}

// canonical: the numeric part and the rest from the first letter on, each without trailing zeros (canonical_segments).
func (v GemVersion) canonical() []string {
	cut := len(v.segments)
	for i, s := range v.segments {
		if !allDigits(s) {
			cut = i
			break
		}
	}
	trim := func(s []string) []string {
		for len(s) > 0 && s[len(s)-1] == "0" {
			s = s[:len(s)-1]
		}
		return s
	}
	return append(trim(append([]string(nil), v.segments[:cut]...)), trim(append([]string(nil), v.segments[cut:]...))...)
}

// CompareGem orders a and b as Gem::Version#<=>: segment by segment, a missing one is 0, letters before digits,
// letters by bytes.
func CompareGem(a, b GemVersion) int {
	x, y := a.canonical(), b.canonical()
	for i := 0; i < max(len(x), len(y)); i++ {
		l, r := "0", "0"
		if i < len(x) {
			l = x[i]
		}
		if i < len(y) {
			r = y[i]
		}
		if l == r {
			continue
		}
		ld, rd := allDigits(l), allDigits(r)
		switch {
		case !ld && rd:
			return -1
		case ld && !rd:
			return 1
		case ld:
			return cmpDigits(l, r)
		}
		return strings.Compare(l, r)
	}
	return 0
}
