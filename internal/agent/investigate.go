package agent

import (
	"context"
	"sync"

	"github.com/psewar/vordr/internal/investigate"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// investigationRunner is what Investigations needs of investigate.Runner; tests put a fake in its place.
type investigationRunner interface {
	Run(ctx context.Context, jobID string, s investigate.Scope) (investigate.Result, protocol.Code)
}

// Investigations carries out investigate jobs (ADR-0252), one at a time: two tools reading the same disks at once
// would cost the host more than both one after the other. nil when agent.yaml has no investigate section; then the
// verb is not announced.
type Investigations struct {
	runner  investigationRunner
	allowed func(investigate.Kind) bool

	mu   sync.Mutex
	busy bool
}

// NewInvestigations is nil without an investigate section in cfg.
func NewInvestigations(cfg *investigate.Config, r *investigate.Runner) *Investigations {
	if cfg == nil || r == nil {
		return nil
	}
	return &Investigations{runner: r, allowed: cfg.Allows}
}

func (v *Investigations) take() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.busy {
		return false
	}
	v.busy = true
	return true
}

func (v *Investigations) release() {
	v.mu.Lock()
	v.busy = false
	v.mu.Unlock()
}

// investigateJob runs j's tool and answers with what it found. The run belongs to the agent, not to the session that
// brought it: a tool stopped half way leaves nothing to look at, so a dropped tunnel does not stop it, and the result
// goes out over whatever session is current.
func (c *Client) investigateJob(j protocol.Job, send func(any) error) {
	scope, ok := investigate.ParseScope(j.Scope)
	switch {
	case c.Investigations == nil:
		c.answer(send, wire.JobStatus{T: wire.TJobStatus, JobID: j.ID, Code: protocol.CodeRejectedNotAllowed})
		return
	case !ok:
		c.answer(send, wire.JobStatus{T: wire.TJobStatus, JobID: j.ID, Code: protocol.CodeRejectedInvalidJob,
			Reason: protocol.InvalidBadParameters})
		return
	case !c.Investigations.allowed(scope.Kind):
		c.answer(send, wire.JobStatus{T: wire.TJobStatus, JobID: j.ID, Code: protocol.CodeRejectedNotAllowed})
		return
	case !c.Investigations.take():
		c.answer(send, wire.JobStatus{T: wire.TJobStatus, JobID: j.ID, Code: protocol.CodeRejectedBusy})
		return
	}
	defer c.Investigations.release()
	res, code := c.Investigations.runner.Run(c.root(), j.ID, scope)
	c.Log.Printf("job %s investigate %s: %s", j.ID, scope, code)
	st := wire.JobStatus{T: wire.TJobStatus, JobID: j.ID, Code: code}
	if res.Kind != "" {
		st.Investigation = &res
	}
	c.answer(send, st)
}
