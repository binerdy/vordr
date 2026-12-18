package hub

import (
	"slices"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// The old files of a watched folder are offered to a command where the host's last reading found some and says they may
// go (ADR-0248): nothing without the verb, for a folder the reading does not allow, or when nothing is old.
func TestTheHubOffersToRemoveOldFiles(t *testing.T) {
	f, _ := readingsFixture(t)
	f.host(t, "web", removeVerbs, wire.PolicySummary{OutsideWindow: true}, true)
	r := hostReadings(f.now)
	r.Folders[0].Removable = true
	dumps := r.Folders[0]
	dumps.ID, dumps.Removable = "dumps", false
	empty := r.Folders[0]
	empty.ID, empty.OldCount, empty.OldSize = "empty", 0, 0
	r.Folders = append(r.Folders, dumps, empty)
	if err := f.srv.Readings.Set("web", r); err != nil {
		t.Fatal(err)
	}
	if c := f.view(t, "web", f.now).Capabilities; !slices.Equal(c.RemoveOldFiles, []string{"web-logs"}) {
		t.Errorf("capabilities: %+v", c)
	}
	for cmd, want := range map[string]AdminCode{
		"remove_old_files:web-logs": AdminOK,
		"remove_old_files:dumps":    AdminNotAllowed, // agent.yaml does not let them go, or the agent may not
		"remove_old_files:empty":    AdminNotAllowed, // nothing old
		"remove_old_files:other":    AdminNotAllowed,
		"remove_old_files:../logs":  AdminBadRequest,
		"remove_old_files:":         AdminBadRequest,
	} {
		verb, scope, code := f.srv.Resolve("web", cmd)
		if code != want || code == AdminOK && (verb != protocol.VerbRemove || scope != "old_files:web-logs") {
			t.Errorf("%s: %s %s %s, want %s", cmd, verb, scope, code, want)
		}
	}
	// An agent that does not announce remove.
	f.host(t, "older", []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall}, wire.PolicySummary{}, true)
	if err := f.srv.Readings.Set("older", r); err != nil {
		t.Fatal(err)
	}
	if c := f.view(t, "older", f.now).Capabilities; c.RemoveOldFiles != nil {
		t.Errorf("offered without the verb: %+v", c)
	}
	if _, _, code := f.srv.Resolve("older", "remove_old_files:web-logs"); code != AdminVerbUnsupported {
		t.Errorf("without the verb: %s", code)
	}
}

// Deleting old files keeps the window, but changes no package: the minimum interval since the last install does not
// hold it back, nor does a backup that is too old - a guest with a full disk is not backed up first.
func TestOldFilesNeitherWaitNorBackUp(t *testing.T) {
	f, _ := readingsFixture(t)
	f.now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC) // a Wednesday
	f.host(t, "golf", removeVerbs, wire.PolicySummary{MinIntervalH: 6, OutsideWindow: true, TZ: "UTC",
		Window: &wire.WindowInfo{Days: []string{"sun"}, Start: "03:00", End: "04:00"}}, true)
	r := hostReadings(f.now)
	r.Folders[0].Removable = true
	if err := f.srv.Readings.Set("golf", r); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Reg.SetLastInstall("golf", f.now.Add(-10*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	pbs := newFakePBS(t, map[string]int64{"vm/301": f.now.Add(-30 * time.Hour).Unix()})
	b, err := NewBackups(backupConfig(t, pbs), func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Backups = b
	if f.srv.intervalRefuses("golf", protocol.Job{Verb: protocol.VerbRemove, Scope: "old_files:web-logs"}) ||
		!f.srv.intervalRefuses("golf", protocol.Job{Verb: protocol.VerbRemove, Scope: "dotnet:aspnetcore-8.0.31-x64"}) {
		t.Error("the interval: old files wait, or packages do not")
	}
	sess := f.haClient(t, "cockpit", RoleOperate)
	send := func(reason string) string {
		return f.srv.haCommand(sess, wire.Command{T: wire.TCommand, RequestID: "1", Node: "golf",
			Command: "remove_old_files:web-logs", Reason: reason}).Code
	}
	// The button gives the window's reason itself (ADR-0109); past the interval and the old backup only the host's
	// absence stops it here.
	if code := send(""); code != string(AdminNotConnected) {
		t.Errorf("the button: %s", code)
	}
	if code := send("the disk is full"); code != string(AdminNotConnected) {
		t.Errorf("with a reason: %s", code)
	}
}
