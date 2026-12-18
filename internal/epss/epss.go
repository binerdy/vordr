// Package epss reads the daily EPSS scores of FIRST (https://www.first.org/epss/data). The hub fetches the whole file
// and looks CVE ids up locally, so no finding of a host leaves the network (ADR-0241).
package epss

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// MaxFeedSize: the file has about 3 MB gzip-compressed (December 2026).
const MaxFeedSize = 64 << 20

// MaxCSVSize stops a small gzip that unpacks without end; the CSV has about 13 MB.
const MaxCSVSize = 256 << 20

const header = "cve,epss,percentile"

type Score struct {
	CVE        string
	EPSS       float64
	Percentile float64
}

type entry struct {
	key              uint64
	epss, percentile float64
}

type Scores struct {
	ModelVersion string
	ScoreDate    time.Time
	entries      []entry
	Skipped      int
}

func (s *Scores) Len() int { return len(s.entries) }

// numBits: 400 000 scores keyed by number take 24 bytes each instead of a string apiece.
const numBits = 44

func key(id string) (uint64, bool) {
	rest, ok := strings.CutPrefix(id, "CVE-")
	if !ok {
		return 0, false
	}
	year, num, _ := strings.Cut(rest, "-")
	if len(year) != 4 || len(num) < 4 || len(num) > 19 || !digits(year) || !digits(num) {
		return 0, false
	}
	// A leading zero beyond four digits would give CVE-2020-01234 the key of CVE-2020-1234.
	if len(num) > 4 && num[0] == '0' {
		return 0, false
	}
	y, _ := strconv.ParseUint(year, 10, 16)
	n, err := strconv.ParseUint(num, 10, 64)
	if err != nil || n >= 1<<numBits {
		return 0, false
	}
	return y<<numBits | n, true
}

func digits(s string) bool {
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Parse takes the file gzip-compressed as published, or decompressed (a mirror that serves it with
// Content-Encoding: gzip). A row that does not read is counted in Skipped; a CVE given twice keeps the higher score.
func Parse(raw []byte) (*Scores, error) {
	var r io.Reader = bytes.NewReader(raw)
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		r = io.LimitReader(zr, MaxCSVSize+1)
	}
	sc := bufio.NewScanner(r)
	s := &Scores{}
	size, line := 0, 0
	for sc.Scan() {
		text := strings.TrimSuffix(sc.Text(), "\r")
		size += len(sc.Bytes()) + 1
		line++
		switch line {
		case 1:
			if err := s.readComment(text); err != nil {
				return nil, err
			}
		case 2:
			if text != header {
				return nil, fmt.Errorf("header %.60q, want %q", text, header)
			}
		default:
			if e, ok := row(text); ok {
				s.entries = append(s.entries, e)
			} else {
				s.Skipped++
			}
		}
	}
	switch {
	case sc.Err() != nil:
		return nil, sc.Err()
	case size > MaxCSVSize:
		return nil, fmt.Errorf("decompressed larger than %d bytes", MaxCSVSize)
	case line < 2:
		return nil, errors.New("no comment line and header")
	}
	slices.SortFunc(s.entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(b.epss, a.epss))
	})
	s.entries = slices.CompactFunc(s.entries, func(a, b entry) bool { return a.key == b.key })
	return s, nil
}

// readComment: "#model_version:v2026.06.15,score_date:2026-12-17T12:00:21Z"; files before 2026 wrote +0000.
func (s *Scores) readComment(text string) error {
	rest, ok := strings.CutPrefix(text, "#")
	if !ok {
		return fmt.Errorf("no comment line with model_version and score_date: %.60q", text)
	}
	for field := range strings.SplitSeq(rest, ",") {
		k, v, _ := strings.Cut(field, ":")
		switch k {
		case "model_version":
			s.ModelVersion = v
		case "score_date":
			for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05-0700"} {
				if t, err := time.Parse(layout, v); err == nil {
					s.ScoreDate = t.UTC()
					break
				}
			}
		}
	}
	switch {
	case s.ModelVersion == "":
		return errors.New("no model_version")
	case s.ScoreDate.IsZero():
		return errors.New("no score_date")
	}
	return nil
}

func row(text string) (entry, bool) {
	id, rest, _ := strings.Cut(text, ",")
	e, p, ok := strings.Cut(rest, ",")
	if !ok {
		return entry{}, false
	}
	k, ok := key(id)
	if !ok {
		return entry{}, false
	}
	ev, err1 := strconv.ParseFloat(e, 64)
	pv, err2 := strconv.ParseFloat(p, 64)
	if err1 != nil || err2 != nil || !unit(ev) || !unit(pv) {
		return entry{}, false
	}
	return entry{key: k, epss: ev, percentile: pv}, true
}

func unit(f float64) bool { return f >= 0 && f <= 1 }

func (s *Scores) Lookup(id string) (Score, bool) {
	k, ok := key(id)
	if !ok {
		return Score{}, false
	}
	i, found := slices.BinarySearchFunc(s.entries, k, func(e entry, k uint64) int { return cmp.Compare(e.key, k) })
	if !found {
		return Score{}, false
	}
	return Score{CVE: id, EPSS: s.entries[i].epss, Percentile: s.entries[i].percentile}, true
}

// Highest: false when none of the CVEs is scored.
func (s *Scores) Highest(cves []string) (Score, bool) {
	var best Score
	found := false
	for _, id := range cves {
		if sc, ok := s.Lookup(id); ok && (!found || sc.EPSS > best.EPSS) {
			best, found = sc, true
		}
	}
	return best, found
}

func (s *Scores) String() string {
	out := fmt.Sprintf("scores %s of %s: %d CVEs", s.ModelVersion, s.ScoreDate.Format(time.DateOnly), len(s.entries))
	if s.Skipped > 0 {
		out += fmt.Sprintf(" (%d rows unreadable, left out)", s.Skipped)
	}
	return out
}
