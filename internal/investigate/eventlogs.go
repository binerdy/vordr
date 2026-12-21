package investigate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/psewar/vordr/internal/protocol"
)

// chainsawFrom is the form chainsaw's --from takes; chainsaw reads it as UTC.
const chainsawFrom = "2006-01-02T15:04:05"

// eventLogs hunts the event logs of the last hours with the Sigma rules. Chainsaw creates the output file before it
// hunts and writes a line per hit, so an empty file after exit 0 means no detections.
func (r *Runner) eventLogs(ctx context.Context, dir string, hours int, res *Result) protocol.Code {
	e := r.Config.EventLogs
	since := r.now().UTC().Add(-time.Duration(hours) * time.Hour).Truncate(time.Second)
	res.Since = &since
	outPath := filepath.Join(dir, "chainsaw.jsonl")
	end := r.execute(ctx, dir, dir, nil, e.Chainsaw.Path,
		"hunt", e.Logs, "-s", e.Sigma, "--mapping", e.Mapping, "--from", since.Format(chainsawFrom),
		"--jsonl", "-o", outPath, "-q", "--skip-errors")
	if end != endedOK {
		return end.code()
	}
	dets, ok := readChainsaw(outPath)
	if !ok {
		return protocol.CodeFailedTool
	}
	res.Detections, res.Truncated = boundDetections(dets)
	return protocol.CodeOK
}

type chainsawLine struct {
	Name      *string  `json:"name"`
	Level     string   `json:"level"`
	Timestamp string   `json:"timestamp"`
	Authors   []string `json:"authors"`
	ID        string   `json:"id"`
}

// readChainsaw folds the hits into one Detection per rule. A missing file counts as empty.
func readChainsaw(path string) ([]Detection, bool) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	defer f.Close()
	byRule := map[string]*Detection{}
	var order []*Detection
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var l chainsawLine
		if json.Unmarshal(line, &l) != nil || l.Name == nil {
			return nil, false
		}
		key := *l.Name + "\x00" + l.ID
		d := byRule[key]
		if d == nil {
			d = &Detection{Rule: *l.Name, ID: l.ID, Level: l.Level, Authors: l.Authors}
			byRule[key] = d
			order = append(order, d)
		}
		d.Count++
		if ts, err := time.Parse(time.RFC3339Nano, l.Timestamp); err == nil {
			ts = ts.UTC()
			if d.First.IsZero() || ts.Before(d.First) {
				d.First = ts
			}
			if ts.After(d.Last) {
				d.Last = ts
			}
		}
	}
	if sc.Err() != nil {
		return nil, false
	}
	out := make([]Detection, len(order))
	for i, d := range order {
		out[i] = *d
	}
	return out, true
}

// levelRank orders Sigma levels, the most severe first; chainsaw writes "info" for informational.
func levelRank(level string) int {
	switch level {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info", "informational":
		return 4
	}
	return 5
}

func boundDetections(all []Detection) ([]Detection, bool) {
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if ra, rb := levelRank(a.Level), levelRank(b.Level); ra != rb {
			return ra < rb
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Rule < b.Rule
	})
	truncated := false
	if len(all) > MaxDetections {
		all, truncated = all[:MaxDetections], true
	}
	out := make([]Detection, len(all))
	for i, d := range all {
		if len(d.Authors) > MaxAuthors {
			d.Authors, truncated = d.Authors[:MaxAuthors], true
		}
		authors := make([]string, len(d.Authors))
		for k, a := range d.Authors {
			authors[k] = cutText(a)
		}
		if len(authors) == 0 {
			authors = nil
		}
		d.Rule, d.ID, d.Level, d.Authors = cutText(d.Rule), cutText(d.ID), cutText(d.Level), authors
		out[i] = d
	}
	return out, truncated
}
