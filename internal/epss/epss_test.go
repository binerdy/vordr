package epss

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
	"time"
)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const synthetic = "#model_version:v2026.06.15,score_date:2026-12-17T12:00:21Z\n" +
	"cve,epss,percentile\n" +
	"CVE-2017-16137,0.01234,0.81000\n" +
	"CVE-2024-35195,0.00042,0.12000\n" +
	"CVE-2026-1234567,0.97000,0.99900\n" +
	"CVE-2017-16137,0.02000,0.85000\n" +
	"GHSA-aaaa-bbbb-cccc,0.5,0.5\n" +
	"CVE-2026-01234,0.5,0.5\n" +
	"CVE-2026-9999,1.5,0.5\n" +
	"CVE-2026-9998,abc,0.5\n" +
	"CVE-2026-9997,0.1\n"

func TestParse(t *testing.T) {
	for name, raw := range map[string][]byte{"gzip": gz(t, synthetic), "plain": []byte(synthetic),
		"crlf": gz(t, strings.ReplaceAll(synthetic, "\n", "\r\n"))} {
		t.Run(name, func(t *testing.T) {
			s, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if s.ModelVersion != "v2026.06.15" || !s.ScoreDate.Equal(time.Date(2026, 12, 17, 12, 0, 21, 0, time.UTC)) {
				t.Errorf("comment: %q %v", s.ModelVersion, s.ScoreDate)
			}
			if s.Len() != 3 || s.Skipped != 5 {
				t.Errorf("len %d, skipped %d", s.Len(), s.Skipped)
			}
			if sc, ok := s.Lookup("CVE-2017-16137"); !ok || sc.EPSS != 0.02 || sc.Percentile != 0.85 {
				t.Errorf("a CVE given twice keeps the higher score: %+v %v", sc, ok)
			}
			if sc, ok := s.Lookup("CVE-2026-1234567"); !ok || sc.EPSS != 0.97 {
				t.Errorf("seven digits: %+v %v", sc, ok)
			}
			for _, id := range []string{"CVE-2026-1234", "CVE-2026-01234", "CVE-2026-9999", "GHSA-aaaa-bbbb-cccc", ""} {
				if _, ok := s.Lookup(id); ok {
					t.Errorf("%q found", id)
				}
			}
		})
	}
}

func TestParseOlderDateFormat(t *testing.T) {
	s, err := Parse(gz(t, "#model_version:v2025.03.14,score_date:2025-03-17T00:00:00+0000\ncve,epss,percentile\n"+
		"CVE-2021-44228,0.94,0.99\n"))
	if err != nil || !s.ScoreDate.Equal(time.Date(2025, 3, 17, 0, 0, 0, 0, time.UTC)) || s.Len() != 1 {
		t.Fatalf("%v %+v", err, s)
	}
}

func TestParseRefusesWhatIsNotTheScores(t *testing.T) {
	full := gz(t, synthetic)
	for name, raw := range map[string][]byte{
		"empty":           nil,
		"html":            []byte("<html>maintenance</html>\n"),
		"no comment":      gz(t, "cve,epss,percentile\nCVE-2021-44228,0.94,0.99\n"),
		"no version":      gz(t, "#score_date:2026-12-17T12:00:21Z\ncve,epss,percentile\n"),
		"no date":         gz(t, "#model_version:v2026.06.15\ncve,epss,percentile\n"),
		"unreadable date": gz(t, "#model_version:v2026.06.15,score_date:17.12.2026\ncve,epss,percentile\n"),
		"other header":    gz(t, "#model_version:v2026.06.15,score_date:2026-12-17T12:00:21Z\ncve,score\n"),
		"comment only":    gz(t, "#model_version:v2026.06.15,score_date:2026-12-17T12:00:21Z\n"),
		"cut off gzip":    full[:len(full)/2],
		"broken gzip":     {0x1f, 0x8b, 0, 0},
	} {
		if s, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted %v", name, s)
		}
	}
}

func TestHighest(t *testing.T) {
	s, err := Parse([]byte(synthetic))
	if err != nil {
		t.Fatal(err)
	}
	if sc, ok := s.Highest([]string{"CVE-2024-35195", "CVE-2017-16137", "CVE-2020-0001"}); !ok ||
		sc.CVE != "CVE-2017-16137" || sc.EPSS != 0.02 {
		t.Errorf("highest: %+v %v", sc, ok)
	}
	if _, ok := s.Highest([]string{"CVE-2020-0001"}); ok {
		t.Error("none scored")
	}
	if _, ok := s.Highest(nil); ok {
		t.Error("none given")
	}
}
