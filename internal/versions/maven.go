package versions

import (
	"strconv"
	"strings"
)

// MavenVersion is a version as Maven's ComparableVersion reads it, the order OSV's Maven data is written for: items
// split at ".", "-" and the change between digits and letters, a "-" or that change opening a sub-list, and trailing
// null items (0, "", "final", "ga") dropped from every list.
type MavenVersion struct{ items mavenList }

type mavenItem interface{ isNull() bool }

type (
	mavenInt    string // digits without leading zeros
	mavenString string // a qualifier, its aliases resolved
	mavenList   []mavenItem
)

func (i mavenInt) isNull() bool    { return i == "0" }
func (s mavenString) isNull() bool { return s.comparable() == mavenRelease }
func (l mavenList) isNull() bool   { return len(l) == 0 }

var mavenQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

var mavenRelease = strconv.Itoa(5) // the index of "" among mavenQualifiers

// comparable: a known qualifier's index, or after all of them the qualifier itself.
func (s mavenString) comparable() string {
	for i, q := range mavenQualifiers {
		if string(s) == q {
			return strconv.Itoa(i)
		}
	}
	return strconv.Itoa(len(mavenQualifiers)) + "-" + string(s)
}

func newMavenString(s string, followedByDigit bool) mavenString {
	if followedByDigit && len(s) == 1 {
		switch s {
		case "a":
			s = "alpha"
		case "b":
			s = "beta"
		case "m":
			s = "milestone"
		}
	}
	switch s {
	case "ga", "final", "release":
		s = ""
	case "cr":
		s = "rc"
	}
	return mavenString(s)
}

func mavenParseItem(isDigit bool, s string) mavenItem {
	if isDigit {
		return mavenInt(trimZeros(s))
	}
	return newMavenString(s, false)
}

// ParseMaven reads a version; ok is false for an empty one, a range ("[1.0,2.0)") or one with a character Maven
// versions do not use.
func ParseMaven(s string) (MavenVersion, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || len(s) > 128 {
		return MavenVersion{}, false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c == '.' || c == '-' || c == '_' || c == '+') {
			return MavenVersion{}, false
		}
	}
	root := &mavenList{}
	cur := root
	stack := []*mavenList{root}
	open := func() {
		next := &mavenList{}
		*cur = append(*cur, next)
		cur = next
		stack = append(stack, cur)
	}
	isDigit := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.' || c == '-':
			if i == start {
				*cur = append(*cur, mavenInt("0"))
			} else {
				*cur = append(*cur, mavenParseItem(isDigit, s[start:i]))
			}
			start = i + 1
			if c == '-' {
				open()
			}
		case c >= '0' && c <= '9':
			if !isDigit && i > start {
				*cur = append(*cur, newMavenString(s[start:i], true))
				start = i
				open()
			}
			isDigit = true
		default:
			if isDigit && i > start {
				*cur = append(*cur, mavenParseItem(true, s[start:i]))
				start = i
				open()
			}
			isDigit = false
		}
	}
	if len(s) > start {
		if !isDigit && len(*cur) > 0 { // 1.0.0.X1 < 1.0.0-X2: a trailing ".X" is read as "-X"
			open()
		}
		*cur = append(*cur, mavenParseItem(isDigit, s[start:]))
	}
	for i := len(stack) - 1; i >= 0; i-- {
		stack[i].normalize()
	}
	return MavenVersion{items: resolve(root)}, true
}

// normalize drops null items from the end, through nested lists, as ListItem.normalize does.
func (l *mavenList) normalize() {
	for i := len(*l) - 1; i >= 0; i-- {
		item := (*l)[i]
		if p, ok := item.(*mavenList); ok {
			if len(*p) == 0 {
				*l = append((*l)[:i], (*l)[i+1:]...)
			}
			continue
		}
		if item.isNull() {
			*l = append((*l)[:i], (*l)[i+1:]...)
			continue
		}
		break
	}
}

// resolve turns the pointers parsing needed into plain lists.
func resolve(l *mavenList) mavenList {
	out := make(mavenList, 0, len(*l))
	for _, item := range *l {
		if p, ok := item.(*mavenList); ok {
			out = append(out, resolve(p))
		} else {
			out = append(out, item)
		}
	}
	return out
}

// IsPrerelease: a qualifier before the release (alpha, beta, milestone, rc, snapshot) anywhere in the version.
func (v MavenVersion) IsPrerelease() bool { return hasPre(v.items) }

func hasPre(l mavenList) bool {
	for _, item := range l {
		switch it := item.(type) {
		case mavenString:
			if c := it.comparable(); len(c) == 1 && c < mavenRelease {
				return true
			}
		case mavenList:
			if hasPre(it) {
				return true
			}
		}
	}
	return false
}

// CompareMaven orders a and b: -1, 0 or 1.
func CompareMaven(a, b MavenVersion) int { return mavenCompare(a.items, b.items) }

// mavenCompare is Item.compareTo; b nil stands for a missing item.
func mavenCompare(a, b mavenItem) int {
	switch x := a.(type) {
	case mavenInt:
		switch y := b.(type) {
		case nil:
			if x.isNull() {
				return 0
			}
			return 1
		case mavenInt:
			return cmpDigits(string(x), string(y))
		}
		return 1 // a number after a qualifier or a list
	case mavenString:
		switch y := b.(type) {
		case nil:
			return strings.Compare(x.comparable(), mavenRelease)
		case mavenString:
			return strings.Compare(x.comparable(), y.comparable())
		}
		return -1 // before a number or a list
	case mavenList:
		switch y := b.(type) {
		case nil:
			if len(x) == 0 {
				return 0
			}
			return mavenCompare(x[0], nil)
		case mavenInt:
			return -1
		case mavenString:
			return 1
		case mavenList:
			for i := 0; i < max(len(x), len(y)); i++ {
				var l, r mavenItem
				if i < len(x) {
					l = x[i]
				}
				if i < len(y) {
					r = y[i]
				}
				var c int
				if l == nil {
					if r != nil {
						c = -mavenCompare(r, nil)
					}
				} else {
					c = mavenCompare(l, r)
				}
				if c != 0 {
					return c
				}
			}
			return 0
		}
	}
	return 0
}
