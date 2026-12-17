package agent

import (
	"context"
	"io"
	"log"
	"slices"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hub"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// From the agent's inventory to the hub's offer, the signed job, the removal and the inventory after it: the package
// is gone and no longer offered.
func TestRemoveThroughTheHub(t *testing.T) {
	h := startHub(t, 5)
	sec, err := hub.NewSecurityFindings(t.TempDir(), time.Now, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Security = sec
	fake := newFakeDotnet()
	c := h.client(t, "echo", &fakeChecker{})
	c.Cfg.Remove.UnusedDotnet = true
	c.Cfg.Install.MinIntervalH, c.Cfg.Install.TimeoutMin = 6, 60
	c.Remover = fake.remover()
	c.SecurityInventory = func(ctx context.Context) secinv.Inventory {
		c.checkMu.Lock() // the fake host is the remover's as well
		defer c.checkMu.Unlock()
		in := fake.inventory(ctx)
		in.Scopes = SecurityScopes(c.Cfg)
		return in
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		c.Run(ctx)
		c.WaitRuns()
	}()
	defer func() { // before the test's folders go: the agent still writes its journal when the hub has the result
		cancel()
		<-ended
	}()
	waitFor(t, "pending", func() bool { return state(h.reg, "echo") == wire.StatePendingApproval })
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "echo", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "the offer", func() bool { return slices.Equal(sec.Removable("echo"), []string{leftoverID}) })

	verb, scope, code := h.srv.Resolve("echo", "remove_dotnet:"+leftoverID)
	if code != hub.AdminOK {
		t.Fatalf("command: %s", code)
	}
	job, code := h.srv.StartJob("echo", verb, scope, hub.ByAdmin)
	if code != hub.AdminOK {
		t.Fatalf("job: %s", code)
	}
	h.srv.WaitJob(ctx, job)
	e, _ := h.reg.Get("echo")
	if r := e.LastRun; r == nil || r.Verb != protocol.VerbRemove || r.Code != protocol.CodeOK || r.Summary == nil ||
		!slices.Equal(r.Summary.Packages, []string{leftoverName}) {
		t.Fatalf("run: %+v", e.LastRun)
	}
	waitFor(t, "no offer any more", func() bool { return len(sec.Removable("echo")) == 0 })
	if _, _, code := h.srv.Resolve("echo", "remove_dotnet:"+leftoverID); code != hub.AdminNotAllowed {
		t.Errorf("offered again: %s", code)
	}
	if _, code := h.srv.StartJob("echo", verb, scope, hub.ByAdmin); code != hub.AdminRateLimited {
		t.Errorf("right after a removal: %s", code)
	}
}

// The same for an older copy of a program (ADR-0236): offered from the inventory, uninstalled by a signed job, and gone
// from the offer after it.
func TestRemoveAnOlderCopyThroughTheHub(t *testing.T) {
	h := startHub(t, 5)
	sec, err := hub.NewSecurityFindings(t.TempDir(), time.Now, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Security = sec
	fake := newFakeCopies()
	uninstall := fake.uninstall
	fake.uninstall = func(f *fakeCopies) runner.Result {
		f.copies = nil
		return uninstall(f)
	}
	c := h.client(t, "echo", &fakeChecker{})
	c.Cfg.Remove.OlderCopies = true
	c.Cfg.Install.MinIntervalH, c.Cfg.Install.TimeoutMin = 6, 60
	c.OlderRemover = fake.remover()
	c.SecurityInventory = func(ctx context.Context) secinv.Inventory {
		c.checkMu.Lock() // the fake host is the remover's as well
		defer c.checkMu.Unlock()
		return secinv.Inventory{Format: secinv.Format, Scopes: SecurityScopes(c.Cfg), OlderCopies: fake.copies}
	}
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
	offered := func() []string { _, removable := sec.Older("echo"); return removable }
	waitFor(t, "the offer", func() bool { return slices.Equal(offered(), []string{olderKey}) })

	verb, scope, code := h.srv.Resolve("echo", "remove_older:"+olderKey)
	if code != hub.AdminOK {
		t.Fatalf("command: %s", code)
	}
	job, code := h.srv.StartJob("echo", verb, scope, hub.ByAdmin)
	if code != hub.AdminOK {
		t.Fatalf("job: %s", code)
	}
	h.srv.WaitJob(ctx, job)
	e, _ := h.reg.Get("echo")
	if r := e.LastRun; r == nil || r.Verb != protocol.VerbRemove || r.Code != protocol.CodeOK || r.Summary == nil ||
		!slices.Equal(r.Summary.Packages, []string{olderName}) {
		t.Fatalf("run: %+v", e.LastRun)
	}
	waitFor(t, "no offer any more", func() bool { return len(offered()) == 0 })
	if _, _, code := h.srv.Resolve("echo", "remove_older:"+olderKey); code != hub.AdminNotAllowed {
		t.Errorf("offered again: %s", code)
	}
}
