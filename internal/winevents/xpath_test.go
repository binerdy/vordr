package winevents

import (
	"slices"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/detection"
)

func TestIDTermsJoinsConsecutiveIDs(t *testing.T) {
	got := idTerms([]int{13, 1, 2, 12, 6, 14, 2, 8, 9, -1, 70000})
	want := []idTerm{{1, 2}, {6, 6}, {8, 9}, {12, 14}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestIDTermsWithoutUsableIDs(t *testing.T) {
	if got := idTerms([]int{-5, 65536}); got != nil {
		t.Fatalf("got %v", got)
	}
}

func TestXPathQueriesOneQuery(t *testing.T) {
	got := xpathQueries([]int{4625, 4624, 1102, 4698, 4699, 4700}, maxTerms)
	want := []string{"*[System[(EventID=1102 or (EventID>=4624 and EventID<=4625) or (EventID>=4698 and EventID<=4700))]]"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestXPathQueriesSplitsAtTheLimit(t *testing.T) {
	var ids []int
	for i := range 45 {
		ids = append(ids, 1000+2*i)
	}
	got := xpathQueries(ids, maxTerms)
	if len(got) != 3 {
		t.Fatalf("queries: %d", len(got))
	}
	for i, terms := range []int{20, 20, 5} {
		if n := strings.Count(got[i], " or ") + 1; n != terms {
			t.Errorf("query %d has %d terms, want %d", i, n, terms)
		}
	}
	if !strings.Contains(got[0], "EventID=1000 ") || !strings.Contains(got[2], "EventID=1088)") {
		t.Fatalf("order lost: %q", got)
	}
}

func TestXPathQueriesWithoutIDs(t *testing.T) {
	if got := xpathQueries(nil, maxTerms); got != nil {
		t.Fatalf("got %q", got)
	}
}

func TestCatalogFitsOneQueryPerChannel(t *testing.T) {
	for _, q := range detection.Catalog {
		if n := len(xpathQueries(q.IDs, maxTerms)); n != 1 {
			t.Errorf("%s needs %d subscriptions", q.Channel, n)
		}
	}
}
