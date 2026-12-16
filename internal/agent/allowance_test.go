package agent

import (
	"encoding/json"
	"math/rand"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/source"
)

var allowanceStart = time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)

// eager starts a run whenever the allowance takes one, and returns the minutes of the first n starts.
func eager(a allowance, n int) []int {
	var out []int
	var last time.Time
	var used float64
	for now := allowanceStart; len(out) < n; {
		if !last.IsZero() && now.Before(a.next(last, used)) {
			now = a.next(last, used)
			continue
		}
		last, used = now, a.take(last, used, now)
		out = append(out, int(now.Sub(allowanceStart).Minutes()))
	}
	return out
}

// install.burst runs in a row, then one per interval; a burst of 1 - the default, and what a configuration built
// without one reads as - is the plain interval.
func TestAllowance(t *testing.T) {
	for _, c := range []struct {
		in   policy.Install
		want []int
	}{
		{policy.Install{MinIntervalH: 1, Burst: 5}, []int{0, 0, 0, 0, 0, 60, 120, 180}},
		{policy.Install{MinIntervalH: 6, Burst: 2}, []int{0, 0, 360, 720}},
		{policy.Install{MinIntervalH: 6, Burst: 1}, []int{0, 360, 720}},
		{policy.Install{MinIntervalH: 6}, []int{0, 360, 720}},
	} {
		if got := eager(allowanceOf(c.in), len(c.want)); !slices.Equal(got, c.want) {
			t.Errorf("%+v: runs at %v, want %v", c.in, got, c.want)
		}
	}
}

// What comes back while nothing runs: one per interval, also in parts, and never more than the burst.
func TestAllowanceComesBack(t *testing.T) {
	a := allowanceOf(policy.Install{MinIntervalH: 1, Burst: 3})
	at := func(minutes int) time.Time { return allowanceStart.Add(time.Duration(minutes) * time.Minute) }
	for _, c := range []struct {
		name string
		used float64 // right after the run at 0
		next int     // minutes
		now  int
		then float64 // in use after a run at now
	}{
		{"one in use", 1, 0, 0, 2},
		{"two in use", 2, 0, 30, 2.5},
		{"all in use", 3, 60, 60, 3},
		{"half of one back since", 2.5, 30, 30, 3},
		{"all back", 3, 60, 180, 1},
		{"all back long ago", 3, 60, 100000, 1},
		{"a run that is not held back", 3, 60, 10, 3}, // pip/npm, images: the interval starts again
		{"the clock went back", 1, 0, -600, 2},
		{"a journal from before the burst", 0, 0, 0, 2},
		{"a burst that was larger", 9, 60, 60, 3},
	} {
		if got := a.next(at(0), c.used); !got.Equal(at(c.next)) {
			t.Errorf("%s: next at %s, want minute %d", c.name, got, c.next)
		}
		if got := a.take(at(0), c.used, at(c.now)); got != c.then {
			t.Errorf("%s: %v in use after the next run, want %v", c.name, got, c.then)
		}
	}
}

// Whatever runs when: no stretch of time sees more runs than the burst and what the interval brings back meanwhile, and
// nobody waits longer than the interval.
func TestAllowanceHoldsInEveryStretch(t *testing.T) {
	rnd := rand.New(rand.NewSource(230))
	for round := range 200 {
		in := policy.Install{MinIntervalH: 1 + rnd.Intn(6), Burst: 1 + rnd.Intn(protocol.MaxInstallBurst)}
		a := allowanceOf(in)
		var starts []time.Time
		var last time.Time
		var used float64
		for now := allowanceStart; len(starts) < 60; now = now.Add(time.Duration(rnd.Intn(40)*rnd.Intn(40)) * time.Second) {
			if !last.IsZero() {
				next := a.next(last, used)
				if next.Sub(last) > a.every || next.Before(last) {
					t.Fatalf("round %d, %+v: next %s after the last run", round, in, next.Sub(last))
				}
				if now.Before(next) {
					continue
				}
			}
			last, used = now, a.take(last, used, now)
			starts = append(starts, now)
		}
		for i := range starts {
			for j := i; j < len(starts); j++ {
				most := in.Burst + int((starts[j].Sub(starts[i])+time.Microsecond)/a.every)
				if n := j - i + 1; n > most {
					t.Fatalf("round %d, %+v: %d runs in %s, at most %d", round, in, n, starts[j].Sub(starts[i]), most)
				}
			}
		}
	}
}

// The agent takes install.burst runs in a row, refuses the next, says with each result from when it takes one again,
// and still knows it after a restart.
func TestBurstOfTheAgent(t *testing.T) {
	inst := &fakeInstaller{result: source.InstallResult{Code: protocol.CodeOK}, change: true}
	in := policy.Install{AllowedScopes: []string{"all"}, DefaultScope: "all", MinIntervalH: 1, Burst: 3, TimeoutMin: 60}
	c := installClient(t, inst, in)
	now := allowanceStart
	c.Now = func() time.Time { return now }
	var out outbox
	run := func(id string) protocol.Code {
		c.setSender(out.send)
		c.install(installJob(id, "all"), out.send)
		return out.final().Code
	}
	for i, next := range []time.Time{now, now.Add(10 * time.Minute), now.Add(time.Hour)} {
		if code := run("j" + string(rune('1'+i))); code != protocol.CodeOK {
			t.Fatalf("run %d: %s", i+1, code)
		}
		if st := out.final(); st.NextInstall == nil || !st.NextInstall.Equal(next) {
			t.Fatalf("run %d: next install %v, want %s", i+1, st.NextInstall, next)
		}
		if i < 2 {
			now = now.Add(10 * time.Minute)
		}
	}
	if code := run("j4"); code != protocol.CodeRejectedRateLimited || inst.calls != 3 {
		t.Fatalf("a fourth run: %s, installer calls %d", code, inst.calls)
	}

	// Restarted: the journal holds what is in use.
	cfg, checker := c.Cfg, c.Checker
	c = NewClient(cfg, nil, "test", c.Facts, checker, c.Log)
	c.Installer, c.Now = inst, func() time.Time { return now }
	c.settleJournal()
	if code := run("j5"); code != protocol.CodeRejectedRateLimited {
		t.Fatalf("after a restart: %s", code)
	}
	now = allowanceStart.Add(time.Hour)
	if code := run("j6"); code != protocol.CodeOK {
		t.Fatalf("an hour after the first run: %s", code)
	}
	if code := run("j7"); code != protocol.CodeRejectedRateLimited {
		t.Fatalf("right after that one: %s", code)
	}
}

// A journal written before install.burst: its run is one in use, so a burst set with the update holds at once.
func TestBurstWithAnOlderJournal(t *testing.T) {
	for burst, want := range map[int]bool{1: true, 2: false} {
		c := installClient(t, nil, policy.Install{MinIntervalH: 6, Burst: burst, TimeoutMin: 60})
		started := time.Now().UTC().Add(-time.Minute)
		raw, _ := json.Marshal(map[string]any{"job_id": "j1", "verb": "install", "scope": "all", "started": started,
			"code": "ok", "finished": started, "acknowledged": true})
		if err := os.WriteFile(c.journalPath(), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		c.settleJournal()
		if got := c.tooSoon(); got != want {
			t.Errorf("burst %d, a minute after the run: held back %v, want %v", burst, got, want)
		}
	}
}
