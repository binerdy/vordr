package investigate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/psewar/vordr/internal/protocol"
)

// StateFile in StateDir remembers what the last successful webshell scan saw, so the next one scans only what changed.
const StateFile = "webshells-state.json"

type fileState struct {
	Size    int64 `json:"size"`
	ModTime int64 `json:"mtime"`
	Matched bool  `json:"matched"`
}

type scanState struct {
	// Basis: what the files were judged with (scanBasis); files judged with other rules are scanned again.
	Basis string               `json:"basis"`
	Files map[string]fileState `json:"files"`
}

type candidate struct {
	path  string
	state fileState
}

// webshells scans the files that are new or changed since the last successful scan, and again every file a rule
// matched then; with other rules or another yr than then, all of them: new rules find what the old ones missed. A file that matched is therefore always rescanned, and a run with nothing to scan has no match to
// report: it does not start yr and ends ok with Scanned 0. The state is saved only after yr succeeded.
func (r *Runner) webshells(ctx context.Context, dir string, res *Result) protocol.Code {
	w := r.Config.Webshells
	prev, basis := r.loadState(), scanBasis(w)
	if basis == "" || prev.Basis != basis {
		prev = scanState{}
	}
	found, skipped := r.walkFolders(w)
	if skipped > 0 {
		r.logf("investigate: webshells: %d entries could not be read or listed", skipped)
	}
	next := scanState{Basis: basis, Files: make(map[string]fileState, len(found))}
	var list []string
	for _, c := range found {
		old, seen := prev.Files[c.path]
		if seen && old.Size == c.state.Size && old.ModTime == c.state.ModTime && !old.Matched {
			next.Files[c.path] = c.state
			continue
		}
		list = append(list, c.path)
		next.Files[c.path] = c.state
	}
	if len(list) == 0 {
		if !r.saveState(next) {
			return protocol.CodeFailedTool
		}
		return protocol.CodeOK
	}
	listFile := filepath.Join(dir, "scan-list.txt")
	if err := os.WriteFile(listFile, []byte(strings.Join(list, "\n")+"\n"), 0o600); err != nil {
		r.logf("investigate: webshells: list: %v", err)
		return protocol.CodeFailedTool
	}
	outPath := filepath.Join(dir, "yr.ndjson")
	out, err := os.Create(outPath)
	if err != nil {
		r.logf("investigate: webshells: output: %v", err)
		return protocol.CodeFailedTool
	}
	end := r.runCopy(ctx, dir, out, w.YARA,
		"scan", "--scan-list", "--output-format", "ndjson", "--print-meta", "--disable-console-logs", w.Rules, listFile)
	out.Close()
	if end != endedOK {
		return end.code()
	}
	matches, ok := readYARA(outPath)
	if !ok {
		return protocol.CodeFailedTool
	}
	res.Scanned = len(list)
	for _, m := range matches {
		if st, ok := next.Files[m.Path]; ok {
			st.Matched = true
			next.Files[m.Path] = st
		}
	}
	res.Files, res.Truncated = boundMatches(matches)
	if !r.saveState(next) {
		return protocol.CodeFailedTool
	}
	return protocol.CodeOK
}

// walkFolders lists the files to consider. Links and junctions are not followed, so the walk stays inside the
// folders; skipped counts entries that could not be read and files whose name cannot go into the list.
func (r *Runner) walkFolders(w *Webshells) (found []candidate, skipped int) {
	exts := make(map[string]bool, len(w.Extensions))
	for _, e := range w.Extensions {
		exts[strings.ToLower(e)] = true
	}
	limit := int64(w.MaxFileMB) << 20
	seen := map[string]bool{}
	for _, root := range w.Folders {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				skipped++
				if d != nil && d.IsDir() && path != root {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() || !d.Type().IsRegular() || !exts[strings.ToLower(filepath.Ext(path))] || seen[path] {
				return nil
			}
			if strings.ContainsAny(path, "\r\n") {
				skipped++
				return nil
			}
			info, err := d.Info()
			if err != nil {
				skipped++
				return nil
			}
			if info.Size() > limit {
				return nil
			}
			seen[path] = true
			found = append(found, candidate{path, fileState{Size: info.Size(), ModTime: info.ModTime().UnixNano()}})
			return nil
		})
	}
	return found, skipped
}

// scanBasis identifies what a scan judges with: yr by its pin, and the names and contents of the rules. "" when the
// rules cannot be read; such a scan counts for no later one.
func scanBasis(w *Webshells) string {
	root, err := filepath.EvalSymlinks(w.Rules)
	if err != nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(w.YARA.SHA256))
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name, content := sha256.Sum256([]byte(rel)), sha256.Sum256(b)
		h.Write(name[:])
		h.Write(content[:])
		return nil
	})
	if err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (r *Runner) loadState() scanState {
	st := scanState{}
	b, err := os.ReadFile(filepath.Join(r.StateDir, StateFile))
	if err == nil && json.Unmarshal(b, &st) != nil {
		r.logf("investigate: webshells: state unreadable, scanning everything")
		st = scanState{}
	}
	return st
}

func (r *Runner) saveState(st scanState) bool {
	b, err := json.Marshal(st)
	if err != nil {
		return false
	}
	path := filepath.Join(r.StateDir, StateFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		r.logf("investigate: webshells: state: %v", err)
		return false
	}
	if err := os.Rename(tmp, path); err != nil {
		r.logf("investigate: webshells: state: %v", err)
		return false
	}
	return true
}

type yaraLine struct {
	Path  *string `json:"path"`
	Rules []struct {
		Identifier string          `json:"identifier"`
		Meta       json.RawMessage `json:"meta"`
	} `json:"rules"`
}

// readYARA reads yr's ndjson: one line per matching file. Lines that are not JSON objects are left out; an object
// that does not parse means the output is not what the agent expects.
func readYARA(path string) ([]FileMatch, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var out []FileMatch
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var l yaraLine
		if json.Unmarshal(line, &l) != nil || l.Path == nil {
			return nil, false
		}
		m := FileMatch{Path: *l.Path}
		for _, rule := range l.Rules {
			m.Rules = append(m.Rules, RuleRef{Name: rule.Identifier, Author: metaAuthor(rule.Meta)})
		}
		out = append(out, m)
	}
	return out, sc.Err() == nil
}

// metaAuthor finds a string "author" in yr's meta, which it writes as a list of [key, value] pairs; an object is
// accepted as well.
func metaAuthor(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var pairs [][]json.RawMessage
	if json.Unmarshal(raw, &pairs) == nil {
		for _, p := range pairs {
			var key, val string
			if len(p) == 2 && json.Unmarshal(p[0], &key) == nil && key == "author" && json.Unmarshal(p[1], &val) == nil {
				return val
			}
		}
		return ""
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) == nil {
		var val string
		if json.Unmarshal(obj["author"], &val) == nil {
			return val
		}
	}
	return ""
}

func boundMatches(all []FileMatch) ([]FileMatch, bool) {
	sort.Slice(all, func(i, j int) bool { return all[i].Path < all[j].Path })
	truncated := false
	if len(all) > MaxFileMatches {
		all, truncated = all[:MaxFileMatches], true
	}
	out := make([]FileMatch, 0, len(all))
	for _, m := range all {
		if len(m.Rules) > MaxRulesPerFile {
			m.Rules, truncated = m.Rules[:MaxRulesPerFile], true
		}
		rules := make([]RuleRef, len(m.Rules))
		for i, rr := range m.Rules {
			rules[i] = RuleRef{Name: cutText(rr.Name), Author: cutText(rr.Author)}
		}
		out = append(out, FileMatch{Path: cutPath(m.Path), Rules: rules})
	}
	return out, truncated
}
