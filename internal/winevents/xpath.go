package winevents

import (
	"slices"
	"strconv"
	"strings"
)

// maxTerms is how many terms joined by "or" one subscription's XPath query holds. The event log refuses a query with
// more (ERROR_EVT_INVALID_QUERY) from about 23 terms on, single ids or ranges alike; a channel with more terms gets
// several subscriptions.
const maxTerms = 20

const maxEventID = 65535

type idTerm struct{ lo, hi int }

func (t idTerm) String() string {
	if t.lo == t.hi {
		return "EventID=" + strconv.Itoa(t.lo)
	}
	return "(EventID>=" + strconv.Itoa(t.lo) + " and EventID<=" + strconv.Itoa(t.hi) + ")"
}

// idTerms sorts the ids, drops duplicates and ids outside 0..65535, and joins consecutive ids into one range term.
func idTerms(ids []int) []idTerm {
	s := make([]int, 0, len(ids))
	for _, id := range ids {
		if id >= 0 && id <= maxEventID {
			s = append(s, id)
		}
	}
	slices.Sort(s)
	s = slices.Compact(s)
	var terms []idTerm
	for i := 0; i < len(s); {
		j := i
		for j+1 < len(s) && s[j+1] == s[j]+1 {
			j++
		}
		terms = append(terms, idTerm{s[i], s[j]})
		i = j + 1
	}
	return terms
}

// xpathQueries gives the XPath queries that together select the ids, each with at most limit terms.
func xpathQueries(ids []int, limit int) []string {
	var queries []string
	for chunk := range slices.Chunk(idTerms(ids), max(limit, 1)) {
		parts := make([]string, len(chunk))
		for i, t := range chunk {
			parts[i] = t.String()
		}
		queries = append(queries, "*[System[("+strings.Join(parts, " or ")+")]]")
	}
	return queries
}
