package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hub"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/wire"
)

// oldFilesClient: agent.yaml watches the web server's logs, which may lose their old files, and dumps, which may not.
// removal is what the host's folder gives up; asked collects what the agent asked to delete.
func oldFilesClient(t *testing.T, removal *readings.Removal) (*Client, *outbox, *[]readings.FolderSpec) {
	t.Helper()
	c, out := removeClient(t, nil, policy.Install{})
	days := 30
	c.Cfg.Storage = policy.Storage{Folders: []policy.StorageFolder{
		{ID: "web-logs", Path: `C:\inetpub\logs\LogFiles`, Files: "u_ex*.log", MaxMB: 1024, OlderThanDays: &days,
			RemoveOld: true},
		{ID: "dumps", Path: `D:\Dumps`, MaxMB: 1, OlderThanDays: &days},
	}}
	var asked []readings.FolderSpec
	c.OldFiles = &OldFilesRemover{Remove: func(_ context.Context, spec readings.FolderSpec, _ time.Time) readings.Removal {
		asked = append(asked, spec)
		return *removal
	}}
	return c, out, &asked
}

func oldFilesJob(id string) protocol.Job {
	return protocol.Job{ID: "j1", Verb: protocol.VerbRemove, Scope: "old_files:" + id}
}

// The folder of agent.yaml is emptied of its old files; the result counts them, the log on the host names them, and
// neither waits for the minimum interval of installs nor holds back the next one (ADR-0248).
func TestRemoveOldFiles(t *testing.T) {
	removal := readings.Removal{Removed: 2, RemovedSize: 3 << 30, Names: []string{`W3SVC1\u_ex1.log`, `W3SVC1\u_ex2.log`}}
	c, out, asked := oldFilesClient(t, &removal)
	c.OlderRemover, c.Remover = nil, nil
	if !slices.Contains(c.Verbs(), protocol.VerbRemove) {
		t.Fatalf("verbs: %v", c.Verbs())
	}
	c.change(oldFilesJob("web-logs"), out.send, c.removeRun)
	st := out.final()
	if st.Code != protocol.CodeOK || st.Detail != "2 files deleted (3.0 GiB)" || st.InstallStarted != nil {
		t.Fatalf("result: %+v", st)
	}
	if len(*asked) != 1 || (*asked)[0] != (readings.FolderSpec{ID: "web-logs", Name: "web-logs",
		Path: `C:\inetpub\logs\LogFiles`, Files: "u_ex*.log", MaxMB: 1024, OlderThanDays: 30, RemoveOld: true}) {
		t.Fatalf("asked: %+v", *asked)
	}
	raw, err := os.ReadFile(filepath.Join(c.Cfg.StateDir, "runs", "j1.log"))
	if err != nil || !strings.Contains(string(raw), `W3SVC1\u_ex2.log`) || !strings.Contains(string(raw), "older than: 30 days") {
		t.Errorf("log: %q %v", raw, err)
	}
	if c.tooSoon() {
		t.Error("it counts for the minimum interval of installs")
	}
	c.change(oldFilesJob("web-logs"), out.send, c.removeRun)
	if st := out.final(); st.Code != protocol.CodeOK || len(*asked) != 2 {
		t.Errorf("right after it: %+v", st)
	}

	// A reason opens the window, as for every job a person asks for.
	c.Cfg.Install.Window = &policy.Window{Days: []string{"sun"}, Start: "03:00", End: "04:00"}
	c.Now = func() time.Time { return time.Date(2026, 12, 2, 12, 0, 0, 0, time.Local) } // a Wednesday
	j := oldFilesJob("web-logs")
	j.OutsideWindow = "the disk is full"
	c.change(j, out.send, c.removeRun)
	if st := out.final(); st.Code != protocol.CodeOK || len(*asked) != 3 {
		t.Errorf("with a reason outside the window: %+v", st)
	}
}

// What the folder gave up decides the code; the detail has numbers, never a name.
func TestRemoveOldFilesResults(t *testing.T) {
	for name, c := range map[string]struct {
		removal readings.Removal
		want    protocol.Code
		detail  string
	}{
		"nothing old":      {readings.Removal{}, protocol.CodeRejectedChanged, "no file older than 30 days (any more)"},
		"gone":             {readings.Removal{Reason: readings.ReasonMissing}, protocol.CodeRejectedChanged, "web-logs cannot be read: missing"},
		"through a link":   {readings.Removal{Reason: readings.ReasonLink}, protocol.CodeRejectedChanged, "web-logs cannot be read: link"},
		"some stayed":      {readings.Removal{Removed: 1, RemovedSize: 1 << 20, Kept: 1, KeptSize: 2 << 10}, protocol.CodeFailedVerification, "1 files deleted (1.0 MiB); 1 stayed (2.0 KiB)"},
		"none could go":    {readings.Removal{Kept: 4, KeptSize: 512}, protocol.CodeFailedVerification, "0 files deleted (0 B); 4 stayed (512 B)"},
		"read in part":     {readings.Removal{Removed: 1, Reason: readings.ReasonUnreadable}, protocol.CodeFailedVerification, "could not be read: unreadable"},
		"the time ran out": {readings.Removal{Removed: 7, RemovedSize: 7 << 30, Reason: readings.ReasonTimeout}, protocol.CodeTimeout, "install.timeout_min reached: 7 files deleted (7.0 GiB)"},
	} {
		removal := c.removal
		removal.Names = []string{`W3SVC1\u_ex1.log`}
		cl, out, _ := oldFilesClient(t, &removal)
		cl.change(oldFilesJob("web-logs"), out.send, cl.removeRun)
		st := out.final()
		if st.Code != c.want || !strings.HasPrefix(st.Detail, c.detail) && !strings.HasSuffix(st.Detail, c.detail) ||
			strings.Contains(st.Detail, "u_ex1") {
			t.Errorf("%s: %+v, want %s %q", name, st, c.want, c.detail)
		}
	}
}

// Only a folder whose entry allows it, only by an agent that may, only in the window or with a reason, one run at a
// time; a refusal deletes nothing.
func TestRemoveOldFilesRefused(t *testing.T) {
	for name, c := range map[string]struct {
		id     string
		change func(c *Client)
		want   protocol.Code
	}{
		"a folder agent.yaml does not name": {"other", func(*Client) {}, protocol.CodeRejectedNotAllowed},
		"a folder without remove_old":       {"dumps", func(*Client) {}, protocol.CodeRejectedNotAllowed},
		"an agent that may not":             {"web-logs", func(c *Client) { c.OldFiles = nil }, protocol.CodeRejectedUnsupported},
		"outside the window": {"web-logs", func(c *Client) {
			c.Cfg.Install.Window = &policy.Window{Days: []string{"sun"}, Start: "03:00", End: "04:00"}
		}, protocol.CodeRejectedOutsideWindow},
		"another run": {"web-logs", func(c *Client) { c.checkMu.Lock() }, protocol.CodeRejectedBusy},
	} {
		removal := readings.Removal{Removed: 1}
		cl, out, asked := oldFilesClient(t, &removal)
		cl.Now = func() time.Time { return time.Date(2026, 12, 2, 12, 0, 0, 0, time.Local) } // a Wednesday
		c.change(cl)
		cl.change(oldFilesJob(c.id), out.send, cl.removeRun)
		if st := out.final(); st.Code != c.want || len(*asked) != 0 {
			t.Errorf("%s: %+v, asked %+v", name, st, *asked)
		}
	}
}

// The hub learns that a folder's old files may go, by button or by the hub itself, only where this agent may delete them.
func TestReadingsSayWhatMayGo(t *testing.T) {
	for _, may := range []bool{true, false} {
		h := startHub(t, 5)
		store, err := hub.NewHostReadings(t.TempDir(), quiet)
		if err != nil {
			t.Fatal(err)
		}
		h.srv.Readings = store
		c := h.client(t, "echo", &fakeChecker{})
		c.Readings = func(context.Context) readings.Readings {
			return readings.Readings{CheckedAt: time.Now(), Volumes: []readings.Volume{}, Folders: []readings.Folder{{
				ID: "web-logs", Name: "web-logs", Path: "/srv/logs", Max: 1, OlderThanDays: 30, State: readings.StateOverLimit,
				Size: 2, Count: 1, OldSize: 2, OldCount: 1, Removable: true, Auto: true}}}
		}
		if may {
			c.OldFiles = &OldFilesRemover{Remove: func(context.Context, readings.FolderSpec, time.Time) readings.Removal {
				return readings.Removal{}
			}}
		}
		ctx, cancel := context.WithCancel(context.Background())
		go c.Run(ctx)
		waitFor(t, "pending", func() bool { return state(h.reg, "echo") == wire.StatePendingApproval })
		h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "echo", Fingerprint: c.ID.Fingerprint()})
		waitFor(t, "the readings at the hub", func() bool { return store.View("echo") != nil })
		if got := store.View("echo").Folders[0]; got.Removable != may || got.Auto != may {
			t.Errorf("an agent that may %v: removable %v, auto %v", may, got.Removable, got.Auto)
		}
		cancel()
	}
}

// Where agent.yaml asks for it, the hub starts the button's run itself in the window, by auto, and the agent deletes
// the folder's old files as for the button (ADR-0250).
func TestTheHubRemovesOldFilesItself(t *testing.T) {
	oldZone := zoneName
	zoneName = func() string { return "Local" }
	defer func() { zoneName = oldZone }()
	h := startHub(t, 5)
	store, err := hub.NewHostReadings(t.TempDir(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Readings = store
	h.srv.AutoRemove = hub.NewAutoRemove()
	c := h.client(t, "echo", &fakeChecker{})
	c.Cfg.Install.Window = &allDay
	days := 14
	c.Cfg.Storage = policy.Storage{Folders: []policy.StorageFolder{{ID: "app-logs", Path: `D:\Logs`, Files: "*.log",
		MaxMB: 4096, OlderThanDays: &days, RemoveOld: true, AutoRemove: true}}}
	c.Readings = func(context.Context) readings.Readings {
		return readings.Readings{CheckedAt: time.Now(), Volumes: []readings.Volume{}, Folders: []readings.Folder{{
			ID: "app-logs", Name: "app-logs", Path: `D:\Logs`, Files: "*.log", Max: 4096 << 20, OlderThanDays: 14,
			State: readings.StateOK, Size: 2, Count: 2, OldSize: 1, OldCount: 1, Removable: true, Auto: true}}}
	}
	asked := make(chan string, 4)
	c.OldFiles = &OldFilesRemover{Remove: func(_ context.Context, spec readings.FolderSpec, _ time.Time) readings.Removal {
		asked <- spec.ID
		return readings.Removal{Removed: 1, RemovedSize: 1}
	}}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		c.Run(ctx)
		c.WaitRuns()
	}()
	defer func() {
		cancel()
		<-ended
	}()
	waitFor(t, "pending", func() bool { return state(h.reg, "echo") == wire.StatePendingApproval })
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "echo", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "the readings at the hub", func() bool { return store.View("echo") != nil })
	go h.srv.RunAutoRemove(ctx)
	waitFor(t, "the run's result", func() bool {
		e, _ := h.reg.Get("echo")
		return e.LastRun != nil && e.LastRun.Code != ""
	})
	e, _ := h.reg.Get("echo")
	if r := e.LastRun; r.Verb != protocol.VerbRemove || r.Scope != "old_files:app-logs" || r.By != hub.ByAuto ||
		r.Code != protocol.CodeOK {
		t.Errorf("run: %+v", r)
	}
	if id := <-asked; id != "app-logs" {
		t.Errorf("deleted in %q", id)
	}
}
