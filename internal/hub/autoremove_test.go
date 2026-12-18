package hub

import (
	"context"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/wire"
)

// everyNight: an install window from 02:00 to 04:00 on every day.
var everyNight = wire.WindowInfo{Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, Start: "02:00",
	End: "04:00"}

// autoRemoveFixture: the connected host web with the verb remove and a window around the fixture's "now" (UTC), whose
// reading has a folder web-logs with old files that asks the hub to delete them (auto_remove, ADR-0250).
func autoRemoveFixture(t *testing.T) *viewFixture {
	t.Helper()
	f, _ := readingsFixture(t)
	f.now = time.Date(2026, 12, 2, 2, 30, 0, 0, time.UTC) // a Wednesday
	f.srv.AutoRemove = NewAutoRemove()
	w := everyNight
	f.host(t, "web", removeVerbs, wire.PolicySummary{OutsideWindow: true, MinIntervalH: 6, TZ: "UTC", Window: &w}, true)
	f.srv.sessions["web"] = &session{node: "web", waiters: map[string]chan wire.JobStatus{}}
	f.reading(t, "web", func(*readings.Readings) {})
	return f
}

// reading stores node's reading after change; its folder web-logs may go by button and by the hub.
func (f *viewFixture) reading(t *testing.T, node string, change func(r *readings.Readings)) {
	t.Helper()
	r := hostReadings(f.now)
	r.Folders[0].Removable, r.Folders[0].Auto = true, true
	change(&r)
	if err := f.srv.Readings.Set(node, r); err != nil {
		t.Fatal(err)
	}
}

// removeDue: autoRemoveDue for web, after change to a copy of its entry.
func (f *viewFixture) removeDue(t *testing.T, change ...func(e *Entry)) (string, string) {
	t.Helper()
	e, _ := f.srv.Reg.Get("web")
	for _, c := range change {
		c(&e)
	}
	return f.srv.autoRemoveDue(e, f.now)
}

// In the window, with old files, once a day per folder: the hub deletes them itself. Outside the window, without old
// files, while the host is away, or right after an attempt it does not.
func TestTheHubRemovesOldFilesOnceADayInTheWindow(t *testing.T) {
	f := autoRemoveFixture(t)
	if folder, r := f.removeDue(t); r != autoReady || folder != "web-logs" {
		t.Fatalf("in the window: %q %q", folder, r)
	}
	f.srv.AutoRemove.tried["web/web-logs"] = f.now // as autoRemoveOnce keeps it
	if _, r := f.removeDue(t); r != autoNotReady {
		t.Errorf("right after an attempt: %q", r)
	}
	f.now = f.now.Add(24 * time.Hour) // the next night
	f.reading(t, "web", func(*readings.Readings) {})
	if folder, r := f.removeDue(t); r != autoReady || folder != "web-logs" {
		t.Errorf("the next night: %q %q", folder, r)
	}
	f.now = f.now.Add(12 * time.Hour) // the afternoon
	if _, r := f.removeDue(t); r != autoNotReady {
		t.Errorf("outside the window: %q", r)
	}
	f.now = f.now.Add(12 * time.Hour)
	f.reading(t, "web", func(r *readings.Readings) { r.Folders[0].OldCount, r.Folders[0].OldSize = 0, 0 })
	if _, r := f.removeDue(t); r != autoNotReady {
		t.Errorf("nothing old: %q", r)
	}
	f.reading(t, "web", func(*readings.Readings) {})
	delete(f.srv.sessions, "web")
	if _, r := f.removeDue(t); r != autoNotReady {
		t.Errorf("not connected: %q", r)
	}
}

// Only a folder whose reading asks for it, of an approved host that announces remove, takes part. A host whose window
// the hub cannot read gets the reason, logged once.
func TestTheHubRemovesOnlyWhereTheHostAsks(t *testing.T) {
	f := autoRemoveFixture(t)
	f.reading(t, "web", func(r *readings.Readings) { r.Folders[0].Auto = false })
	if _, r := f.removeDue(t); r != autoNotAuto {
		t.Errorf("by button only: %q", r)
	}
	f.reading(t, "web", func(r *readings.Readings) { r.Folders[0].Removable = false })
	if _, r := f.removeDue(t); r != autoNotAuto {
		t.Errorf("not removable: %q", r)
	}
	f.reading(t, "web", func(*readings.Readings) {})
	if _, r := f.removeDue(t, func(e *Entry) { e.Verbs = []protocol.Verb{protocol.VerbCheck} }); r != autoNotAuto {
		t.Errorf("without the verb: %q", r)
	}
	if _, r := f.removeDue(t, func(e *Entry) { e.State = wire.StatePendingApproval }); r != autoNotAuto {
		t.Errorf("not approved: %q", r)
	}
	wed := &wire.WindowInfo{Days: []string{"wed"}, Start: "02:00", End: "04:00"}
	for want, pol := range map[string]wire.PolicySummary{
		autoNoWindow: {TZ: "UTC"},
		autoNoZone:   {Window: wed},
		autoBadZone:  {TZ: "Mars/Olympus", Window: wed},
		autoBadWin:   {TZ: "UTC", Window: &wire.WindowInfo{Days: []string{"wed"}, Start: "2 Uhr", End: "04:00"}},
	} {
		if _, r := f.removeDue(t, func(e *Entry) { e.Policy = pol }); r != want {
			t.Errorf("%s: got %q", want, r)
		}
	}
	f.host(t, "nowin", removeVerbs, wire.PolicySummary{TZ: "UTC"}, true)
	f.reading(t, "nowin", func(*readings.Readings) {})
	delete(f.srv.sessions, "web") // takes part, but starts nothing here: the start is TestTheHubRemovesOldFilesItself's
	f.srv.autoRemoveOnce(context.Background())
	f.srv.autoRemoveOnce(context.Background())
	if ev := eventOf(t, f, "auto_remove_unavailable", "nowin"); ev["reason"] != autoNoWindow {
		t.Errorf("event: %v", ev)
	}
	if got := eventsOf(t, f, "auto_remove_unavailable", "web"); len(got) != 0 {
		t.Errorf("logged for a host that takes part: %v", got)
	}
}
