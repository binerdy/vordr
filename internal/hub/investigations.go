package hub

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/investigate"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// investigateTimeout: how long the hub waits for an investigate job - the longest max_minutes agent.yaml takes, and
// the time to write the result.
const investigateTimeout = time.Duration(investigate.MaxMaxMinutes+30) * time.Minute

const sha256HexLen = 64

// HostInvestigations keeps the last finished investigate job of each kind per host (ADR-0252), one file per host in
// <state_dir>/investigations. A running one comes from the host's current run.
type HostInvestigations struct {
	dir string

	mu    sync.Mutex
	hosts map[string][]wire.InvestigationView
}

// NewHostInvestigations loads what an earlier hub kept in stateDir; a result out of bounds is left out.
func NewHostInvestigations(stateDir string, logger *log.Logger) (*HostInvestigations, error) {
	s := &HostInvestigations{dir: filepath.Join(stateDir, "investigations"), hosts: map[string][]wire.InvestigationView{}}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(s.dir, "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		node := strings.TrimSuffix(filepath.Base(f), ".json")
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var list []wire.InvestigationView
		if err := json.Unmarshal(raw, &list); err != nil || !nodePattern.MatchString(node) {
			logger.Printf("investigations: %s unreadable, left out: %v", f, err)
			continue
		}
		list = slices.DeleteFunc(list, func(v wire.InvestigationView) bool {
			return !slices.Contains(investigate.Kinds, v.Kind) || v.Result != nil && investigationBound(v.Result) != ""
		})
		s.hosts[node] = list
	}
	return s, nil
}

// Set keeps v as the last of its kind on node.
func (s *HostInvestigations) Set(node string, v wire.InvestigationView) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := slices.DeleteFunc(slices.Clone(s.hosts[node]), func(x wire.InvestigationView) bool { return x.Kind == v.Kind })
	list = append(list, v)
	slices.SortFunc(list, func(a, b wire.InvestigationView) int {
		return slices.Index(investigate.Kinds, a.Kind) - slices.Index(investigate.Kinds, b.Kind)
	})
	s.hosts[node] = list
	return saveList(s.file(node), list)
}

// View is node's investigations, with running the host's current investigate run if there is one.
func (s *HostInvestigations) View(node string, running *Run) []wire.InvestigationView {
	s.mu.Lock()
	list := slices.Clone(s.hosts[node])
	s.mu.Unlock()
	if running != nil {
		if sc, ok := investigate.ParseScope(running.Scope); ok {
			list = slices.DeleteFunc(list, func(x wire.InvestigationView) bool { return x.Kind == sc.Kind })
			list = append(list, wire.InvestigationView{Kind: sc.Kind, Scope: running.Scope, JobID: running.JobID,
				By: running.By, Started: running.Started, Running: true})
			slices.SortFunc(list, func(a, b wire.InvestigationView) int {
				return slices.Index(investigate.Kinds, a.Kind) - slices.Index(investigate.Kinds, b.Kind)
			})
		}
	}
	return list
}

// Forget drops what the hub keeps of a host.
func (s *HostInvestigations) Forget(node string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.hosts, node)
	_ = os.Remove(s.file(node)) // absent already is just as good
}

func (s *HostInvestigations) file(node string) string { return filepath.Join(s.dir, node+".json") }

// keepInvestigation stores the end of an investigate run. The result's kind must be the run's: an agent cannot file a
// result under another kind than the one the hub asked for.
func (s *Server) keepInvestigation(node string, run Run, st wire.JobStatus) {
	if s.Investigations == nil || run.Verb != protocol.VerbInvestigate {
		return
	}
	sc, ok := investigate.ParseScope(run.Scope)
	if !ok {
		return
	}
	v := wire.InvestigationView{Kind: sc.Kind, Scope: run.Scope, JobID: run.JobID, By: run.By, Started: run.Started,
		Code: st.Code}
	if st.Investigation != nil && st.Investigation.Kind == sc.Kind {
		v.Result = st.Investigation
	}
	if err := s.Investigations.Set(node, v); err != nil {
		s.Log.Printf("investigations: %v", err)
	}
	fields := map[string]any{"job_id": run.JobID, "scope": run.Scope, "code": st.Code}
	if r := v.Result; r != nil {
		fields["files"], fields["detections"], fields["truncated"] = len(r.Files), len(r.Detections), r.Truncated
		if r.Archive != nil {
			fields["archive_size"] = r.Archive.Size
		}
	}
	s.Events.Log(node, "investigation", fields)
}

// investigationBound: why an investigation result is out of its bounds, "" when it is not. Out of bounds it is dropped
// whole; the job's code still settles its run.
func investigationBound(r *investigate.Result) string {
	pathText := func(p string) string { return textBound(p, investigate.MaxPathLen) }
	text := func(t string) string { return textBound(t, investigate.MaxTextLen) }
	if !slices.Contains(investigate.Kinds, r.Kind) {
		return dropValue
	}
	for _, why := range []string{
		pathText(r.Output),
		optional(r.Tool, func(s string) string { return nameBound(s, sha256HexLen, isLowerHex) }),
		rangeBound(r.Scanned, maxCount),
		entriesBound(len(r.Files), investigate.MaxFileMatches),
		entriesBound(len(r.Detections), investigate.MaxDetections),
	} {
		if why != "" {
			return why
		}
	}
	for _, f := range r.Files {
		if why := pathText(f.Path); why != "" {
			return why
		}
		if why := entriesBound(len(f.Rules), investigate.MaxRulesPerFile); why != "" {
			return why
		}
		for _, x := range f.Rules {
			if why := firstWhy(text(x.Name), text(x.Author)); why != "" {
				return why
			}
		}
	}
	for _, d := range r.Detections {
		if why := firstWhy(text(d.Rule), text(d.ID), text(d.Level), rangeBound(d.Count, maxCount),
			entriesBound(len(d.Authors), investigate.MaxAuthors)); why != "" {
			return why
		}
		for _, a := range d.Authors {
			if why := text(a); why != "" {
				return why
			}
		}
	}
	if a := r.Archive; a != nil {
		if why := firstWhy(pathText(a.Path), optional(a.SHA256, func(s string) string {
			return nameBound(s, sha256HexLen, isLowerHex)
		})); why != "" {
			return why
		}
		if a.Size < 0 {
			return dropValue
		}
	}
	return ""
}

func firstWhy(whys ...string) string {
	for _, w := range whys {
		if w != "" {
			return w
		}
	}
	return ""
}

func isLowerHex(s string) bool {
	return strings.Trim(s, "0123456789abcdef") == ""
}
