package agent

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/live"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// controlTimeout bounds one control job; the hub waits longer (controlTimeout there).
const controlTimeout = 7 * time.Minute

// Live ties a host's live view (ADR-0256) and its control jobs (ADR-0257) to the client's sessions. nil: agent.yaml
// leaves live off.
type Live struct {
	reader  *live.Reader
	control *live.Controller

	mu      sync.Mutex
	watcher *live.Watcher // of the current session
}

func NewLive(cfg policy.Config, host live.Host) *Live {
	if !cfg.Live.Enabled || host == nil {
		return nil
	}
	r := &live.Reader{Config: cfg.Live, Host: host}
	return &Live{reader: r, control: &live.Controller{Reader: r}}
}

func (l *Live) controls() bool { return l != nil && l.reader.Config.Control }

// session makes send the way out of what a watch reads; the returned function ends that.
func (l *Live) session(send func(any) error) func() {
	if l == nil {
		return func() {}
	}
	w := live.NewWatcher(l.reader, func(s live.Snapshot) error { return send(liveMessage(s)) })
	l.mu.Lock()
	l.watcher = w
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		if l.watcher == w {
			l.watcher = nil
		}
		l.mu.Unlock()
	}
}

func (l *Live) current() *live.Watcher {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.watcher
}

func (l *Live) watch(ctx context.Context, detail bool) {
	if w := l.current(); w != nil {
		w.Watch(ctx, detail)
	}
}

// liveMessage fits a snapshot into wire.MaxLive: units that do not fit are left out, and Cut says so.
func liveMessage(s live.Snapshot) wire.Live {
	msg := wire.Live{T: wire.TLive, Snapshot: s}
	for len(msg.Units) > 0 {
		raw, err := json.Marshal(msg)
		if err == nil && len(raw) <= wire.MaxLive {
			break
		}
		msg.Units, msg.Cut = msg.Units[:len(msg.Units)/2], true
	}
	return msg
}

// controlJob does not end with the session that brought it: a service stopped for a restart must start again.
func (c *Client) controlJob(j protocol.Job, send func(any) error) {
	st := wire.JobStatus{T: wire.TJobStatus, JobID: j.ID, Code: protocol.CodeRejectedNotAllowed}
	if scope, ok := live.ParseScope(j.Scope); ok && c.Live.controls() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.root()), controlTimeout)
		st.Code, st.Detail = c.Live.control.Run(ctx, scope)
		cancel()
	}
	c.Log.Printf("job %s %s %s: %s %s", j.ID, j.Verb, j.Scope, st.Code, st.Detail)
	c.answer(send, st)
	if w := c.Live.current(); w != nil {
		w.Changed()
	}
}
