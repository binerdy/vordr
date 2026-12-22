package live

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/psewar/vordr/internal/protocol"
)

// ErrTool: the system's own tool refused the action.
var ErrTool = errors.New("the tool failed")

// NeededError: other services that run need the one to stop.
type NeededError struct{ By []string }

func (e *NeededError) Error() string {
	return "needed by running services: " + strings.Join(e.By, ", ")
}

// Controller carries out control jobs (ADR-0257), one at a time.
type Controller struct {
	Reader *Reader
	mu     sync.Mutex
}

// Run looks the unit up anew and carries the action out on it. The detail names the unit and what went wrong.
func (c *Controller) Run(ctx context.Context, s Scope) (protocol.Code, string) {
	if !c.Reader.Config.Enabled || !c.Reader.Config.Control {
		return protocol.CodeRejectedNotAllowed, ""
	}
	if !c.mu.TryLock() {
		return protocol.CodeRejectedBusy, "another unit is being started or stopped"
	}
	defer c.mu.Unlock()
	if !slices.Contains(c.Reader.Kinds(), s.Kind) {
		return protocol.CodeRejectedChanged, "no such unit here"
	}
	units, err := c.Reader.read(ctx, s.Kind)
	if err != nil {
		return protocol.CodeFailedTool, "cannot read the units: " + err.Error()
	}
	i := slices.IndexFunc(units, func(u Unit) bool { return u.Key == s.Key })
	if i < 0 {
		return protocol.CodeRejectedChanged, "no such unit here"
	}
	u := units[i]
	name := string(u.Kind) + " " + u.Name
	switch {
	case !u.Control:
		return protocol.CodeRejectedNotAllowed, name + " is only shown"
	case (s.Action == ActionStart || s.Action == ActionRestart) && u.Start == StartDisabled:
		return protocol.CodeRejectedNotAllowed, name + " is disabled"
	}
	err = c.Reader.Host.Do(ctx, s.Action, u.Kind, u.Name)
	var needed *NeededError
	switch {
	case err == nil:
		return protocol.CodeOK, name
	case errors.As(err, &needed):
		return protocol.CodeRejectedInUse, name + ": " + err.Error()
	case errors.Is(err, ErrTool):
		return protocol.CodeFailedTool, name + ": " + err.Error()
	}
	return protocol.CodeFailedVerification, name + ": " + err.Error()
}
