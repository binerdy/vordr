package hub

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
)

// maxReadingsNumber bounds a size in bytes and a number of files: an exbibyte, far above any volume.
const maxReadingsNumber = 1 << 60

// HostReadings keeps the last readings of each host (ADR-0237), one file per host in <state_dir>/readings, so that a
// restart of the hub does not leave Home Assistant without values until the next check. The hub judges nothing: the
// states are the agent's.
type HostReadings struct {
	dir string

	mu    sync.Mutex
	hosts map[string]*readings.Readings // replaced, never changed in place
}

// NewHostReadings loads what an earlier hub kept in stateDir, bounded as it would be when it came now: what is out of
// bounds is left out, with one line in the service log.
func NewHostReadings(stateDir string, logger *log.Logger) (*HostReadings, error) {
	s := &HostReadings{dir: filepath.Join(stateDir, "readings"), hosts: map[string]*readings.Readings{}}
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
		var r readings.Readings
		if err := json.Unmarshal(raw, &r); err != nil || !nodePattern.MatchString(node) {
			logger.Printf("readings: %s unreadable, left out: %v", f, err)
			continue
		}
		if o := boundReadings(&r); !o.taken() {
			logger.Printf("readings: those stored of %s are out of bounds, left out: %v", node, o.notTaken())
			continue
		}
		s.hosts[node] = &r
	}
	return s, nil
}

// Set keeps a host's newest readings; the caller has bounded them (boundReadings).
func (s *HostReadings) Set(node string, r readings.Readings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts[node] = &r
	return saveList(s.file(node), r)
}

// Forget drops what the hub keeps of a host (the host was forgotten at the hub).
func (s *HostReadings) Forget(node string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.hosts, node)
	_ = os.Remove(s.file(node)) // absent already is just as good
}

// View is a host's last readings, nil before the first. The caller does not change them.
func (s *HostReadings) View(node string) *readings.Readings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts[node]
}

func (s *HostReadings) file(node string) string { return filepath.Join(s.dir, node+".json") }

// boundReadings checks every field of the readings and refuses them whole at the first one out of its bound: with an
// entry left out, a folder over its limit would look as if it were no longer watched. A state or reason this hub does
// not know is kept, as in a report; Home Assistant shows it as not known.
func boundReadings(r *readings.Readings) *outOfBounds {
	o := newOutOfBounds()
	if o.refuse("volumes", entriesBound(len(r.Volumes), protocol.MaxReadingsVolumes)) ||
		o.refuse("folders", entriesBound(len(r.Folders), protocol.MaxReadingsFolders)) {
		return o
	}
	seen := map[string]bool{}
	for _, v := range r.Volumes {
		if o.refuse("volumes[].id", newIDBound(v.ID, seen)) ||
			o.refuse("volumes[].path", textBound(v.Path, protocol.MaxReadingsPathLen)) ||
			o.refuse("volumes[].state", keyBound(string(v.State))) ||
			o.refuse("volumes[].reason", optional(string(v.Reason), keyBound)) ||
			o.refuse("volumes[].size", readingBound(v.Size)) ||
			o.refuse("volumes[].free", readingBound(v.Free)) ||
			o.refuse("volumes[].low", readingBound(v.Low)) {
			return o
		}
	}
	seen = map[string]bool{}
	for _, f := range r.Folders {
		if o.refuse("folders[].id", newIDBound(f.ID, seen)) ||
			o.refuse("folders[].name", textBound(f.Name, protocol.MaxReadingsNameLen)) ||
			o.refuse("folders[].path", textBound(f.Path, protocol.MaxReadingsPathLen)) ||
			o.refuse("folders[].files", textBound(f.Files, protocol.MaxReadingsNameLen)) ||
			o.refuse("folders[].max", readingBound(f.Max)) ||
			o.refuse("folders[].older_than_days", rangeBound(f.OlderThanDays, protocol.MaxReadingsDays)) ||
			o.refuse("folders[].state", keyBound(string(f.State))) ||
			o.refuse("folders[].reason", optional(string(f.Reason), keyBound)) ||
			o.refuse("folders[].size", readingBound(f.Size)) ||
			o.refuse("folders[].count", readingBound(f.Count)) ||
			o.refuse("folders[].old_size", readingBound(f.OldSize)) ||
			o.refuse("folders[].old_count", readingBound(f.OldCount)) {
			return o
		}
	}
	return o
}

// newIDBound: an id as agent.yaml takes it, once per list - Home Assistant makes an entity of each.
func newIDBound(id string, seen map[string]bool) string {
	if why := nameBound(id, maxLocationIDLen, protocol.ValidAppID); why != "" {
		return why
	}
	if seen[id] {
		return dropValue
	}
	seen[id] = true
	return ""
}

func readingBound(n int64) string {
	if n < 0 || n > maxReadingsNumber {
		return dropValue
	}
	return ""
}

// readingsFields is what the event log keeps of the readings: how many, and which are not ok. No path.
func readingsFields(r readings.Readings) map[string]any {
	f := map[string]any{"volumes": len(r.Volumes), "folders": len(r.Folders)}
	notOK := map[string]string{}
	for _, v := range r.Volumes {
		if v.State != readings.StateOK {
			notOK["volume:"+v.ID] = string(v.State)
		}
	}
	for _, d := range r.Folders {
		if d.State != readings.StateOK {
			notOK["folder:"+d.ID] = string(d.State)
		}
	}
	if len(notOK) > 0 {
		f["not_ok"] = notOK
	}
	return f
}
