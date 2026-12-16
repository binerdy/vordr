package agent

import (
	"math"
	"time"

	"github.com/psewar/vordr/internal/policy"
)

// allowance is how many runs that change packages the host takes: install.burst of them in a row, and every
// install.min_interval_h one comes back, up to install.burst (ADR-0230). With a burst of 1 that is the plain minimum
// interval between two runs.
//
// What is in use is counted, not what is left: a journal from before the burst reads as one run in use, and a changed
// install.burst holds from the agent's next start, without a run to earn it first.
type allowance struct {
	burst float64
	every time.Duration
}

func allowanceOf(in policy.Install) allowance {
	return allowance{burst: float64(max(1, in.Burst)), every: time.Duration(in.MinIntervalH) * time.Hour}
}

// after bounds what the journal says was in use right after a run started: at least that run, at most the burst.
func (a allowance) after(used float64) float64 { return min(max(1, used), a.burst) }

// take is what is in use right after a run that starts at now; last and used are those of the run before it, last is
// zero without one. A run the allowance does not hold back (pip/npm, images) takes the last one again.
func (a allowance) take(last time.Time, used float64, now time.Time) float64 {
	if last.IsZero() || a.every <= 0 {
		return 1
	}
	back := float64(max(0, now.Sub(last))) / float64(a.every)
	return a.after(max(0, a.after(used)-back) + 1)
}

// next is from when the host takes a run again after one that started at last with used in use: at once (last) while
// one is left, never later than the interval after last.
func (a allowance) next(last time.Time, used float64) time.Time {
	wait := a.after(used) - (a.burst - 1) // in runs that have to come back
	return last.Add(time.Duration(math.Round(max(0, wait) * float64(a.every))))
}
