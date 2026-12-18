package hub

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// Automatic deletion of old files (ADR-0250). Where agent.yaml says auto_remove: true for a watched folder, the hub
// starts the run of the button remove_old_files:<id> (ADR-0248) itself: inside the window the agent announces, at most
// once a day per folder, while the last reading finds old files there. As for automatic installs (ADR-0036) the hub
// plans and the agent checks: the run is the button's, with the button's checks on the host.

// AutoRemove holds what the automatic deletion of old files tried.
type AutoRemove struct {
	mu      sync.Mutex
	tried   map[string]time.Time // last attempt per host and folder, "<node>/<folder>"
	refused map[string]string    // per host: why it cannot take part, logged once per change
}

func NewAutoRemove() *AutoRemove {
	return &AutoRemove{tried: map[string]time.Time{}, refused: map[string]string{}}
}

// autoRemoveDue says whose old files the hub deletes on e now: a folder with reason autoReady; autoNotReady when the
// host takes part but not now (outside its window, away, busy, nothing old, tried today); autoNotAuto when no folder
// of an approved host with the verb remove asks for it; otherwise why the hub cannot read the host's window.
func (s *Server) autoRemoveDue(e Entry, now time.Time) (folder, reason string) {
	if e.State != wire.StateApproved || s.Readings == nil || !slices.Contains(e.Verbs, protocol.VerbRemove) {
		return "", autoNotAuto
	}
	r := s.Readings.View(e.Node)
	if r == nil {
		return "", autoNotAuto
	}
	var old []string
	asks := false
	for _, f := range r.Folders {
		if f.Removable && f.Auto {
			asks = true
			if f.OldCount > 0 {
				old = append(old, f.ID)
			}
		}
	}
	if !asks {
		return "", autoNotAuto
	}
	if open, why := inWindow(e.Policy, now); why != autoReady {
		return "", why
	} else if !open {
		return "", autoNotReady
	}
	if online, _ := s.Online(e.Node); !online || s.running(e.Node) {
		return "", autoNotReady
	}
	a := s.AutoRemove
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range old {
		if last, ok := a.tried[e.Node+"/"+id]; !ok || now.Sub(last) >= autoRetryAfter {
			return id, autoReady
		}
	}
	return "", autoNotReady
}

// RunAutoRemove looks for due folders every autoInterval until ctx ends.
func (s *Server) RunAutoRemove(ctx context.Context) {
	for {
		s.autoRemoveOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(autoInterval):
		}
	}
}

// autoRemoveOnce starts at most one deletion per host: the agent runs one at a time, and the next folder follows on the
// next round.
func (s *Server) autoRemoveOnce(ctx context.Context) {
	a := s.AutoRemove
	now := s.Now()
	for _, e := range s.Reg.List() {
		folder, reason := s.autoRemoveDue(e, now)
		if reason != autoReady && reason != autoNotReady {
			a.mu.Lock()
			changed := a.refused[e.Node] != reason
			a.refused[e.Node] = reason
			a.mu.Unlock()
			if changed && reason != autoNotAuto {
				s.Events.Log(e.Node, "auto_remove_unavailable", map[string]any{"reason": reason})
			}
			continue
		}
		a.mu.Lock()
		delete(a.refused, e.Node)
		if reason == autoReady {
			a.tried[e.Node+"/"+folder] = now // one attempt a day, whatever comes of it
		}
		a.mu.Unlock()
		if reason != autoReady {
			continue
		}
		job, code := s.StartJob(e.Node, protocol.VerbRemove, string(protocol.ScopeOldFiles)+":"+folder, ByAuto)
		s.Events.Log(e.Node, "auto_remove_started", map[string]any{"folder": folder, "code": code})
		if code != AdminOK {
			continue
		}
		s.spawn(func() {
			wctx, cancel := context.WithTimeout(ctx, installTimeout)
			defer cancel()
			s.WaitJob(wctx, job)
		})
	}
}
