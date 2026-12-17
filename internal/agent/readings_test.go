package agent

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hub"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/source/apt"
	"github.com/psewar/vordr/internal/source/winget"
	"github.com/psewar/vordr/internal/wire"
)

// fakeReadings stands in for the measuring; with hold, each reading waits until it is closed.
type fakeReadings struct {
	mu   sync.Mutex
	n    int
	hold chan struct{}
}

func (f *fakeReadings) read(ctx context.Context) readings.Readings {
	f.mu.Lock()
	f.n++
	n := f.n
	f.mu.Unlock()
	if f.hold != nil {
		select {
		case <-f.hold:
		case <-ctx.Done():
		}
	}
	return readings.Readings{CheckedAt: time.Now(), Folders: []readings.Folder{}, Volumes: []readings.Volume{
		{ID: "system", Path: "/", State: readings.StateOK, Size: 1000, Free: 900 - int64(n), Low: 100}}}
}

func (f *fakeReadings) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

// A hub that takes readings gets them after the check of an approved host, not before.
func TestReadingsToAHubThatTakesThem(t *testing.T) {
	h := startHub(t, 5)
	store, err := hub.NewHostReadings(t.TempDir(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Readings = store
	fake := &fakeReadings{}
	c := h.client(t, "echo", &fakeChecker{})
	c.Readings = fake.read
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	waitFor(t, "pending", func() bool { return state(h.reg, "echo") == wire.StatePendingApproval })
	if fake.calls() != 0 {
		t.Fatal("measured before approval")
	}
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "echo", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "the readings at the hub", func() bool { return store.View("echo") != nil })
	if v := store.View("echo"); len(v.Volumes) != 1 || v.Volumes[0].Free != 899 || fake.calls() != 1 {
		t.Fatalf("%+v after %d readings", v, fake.calls())
	}
}

// An older hub does not announce the feature: nothing is measured, and the connection stays.
func TestNoReadingsToAnOlderHub(t *testing.T) {
	h := startHub(t, 5)
	fake := &fakeReadings{}
	c := h.client(t, "golf", &fakeChecker{})
	c.Readings = fake.read
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	waitFor(t, "pending", func() bool { return state(h.reg, "golf") == wire.StatePendingApproval })
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "golf", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "first report", func() bool { e, _ := h.reg.Get("golf"); return e.LastReport != nil })
	time.Sleep(100 * time.Millisecond)
	if fake.calls() != 0 {
		t.Fatalf("measured %d times for a hub without the feature", fake.calls())
	}
	if online, _ := h.srv.Online("golf"); !online {
		t.Fatal("connection dropped")
	}
}

// A check while a reading runs does not wait for it and starts no second one; the next check after it measures again.
func TestReadingsOneAtATime(t *testing.T) {
	h := startHub(t, 5)
	store, err := hub.NewHostReadings(t.TempDir(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Readings = store
	fake := &fakeReadings{hold: make(chan struct{})}
	checker := &fakeChecker{}
	c := h.client(t, "india", checker)
	c.Readings = fake.read
	c.SetCheckMinInterval(0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	waitFor(t, "pending", func() bool { return state(h.reg, "india") == wire.StatePendingApproval })
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "india", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "the first reading", func() bool { return fake.calls() == 1 })
	check := func() {
		t.Helper()
		jctx, jcancel := context.WithTimeout(ctx, 5*time.Second)
		defer jcancel()
		if _, code := h.srv.SendJob(jctx, "india", "check", ""); code != hub.AdminOK {
			t.Fatalf("check: %s", code)
		}
	}
	check()
	if fake.calls() != 1 || checker.calls() != 2 {
		t.Fatalf("readings %d, checks %d", fake.calls(), checker.calls())
	}
	close(fake.hold)
	waitFor(t, "the first result", func() bool { return store.View("india") != nil })
	waitFor(t, "the end of the first reading", func() bool {
		c.stateMu.Lock()
		defer c.stateMu.Unlock()
		return !c.readingsRunning
	})
	check()
	waitFor(t, "the second result", func() bool { return store.View("india").Volumes[0].Free == 898 })
}

// A volume is never called fine with less than the check before an install asks for on it.
func TestReadingsOptions(t *testing.T) {
	low := 7
	opt := ReadingsOptions(policy.Config{Storage: policy.Storage{Volumes: []policy.StorageVolume{{ID: "data", Path: "/srv", LowMB: &low}}}})
	id, want := readings.VolumeBoot, int64(apt.BootMinFree)
	if runtime.GOOS == "windows" {
		id, want = readings.VolumeSystem, int64(winget.MinFree)
	}
	if opt.MinLow[id] != want || len(opt.MinLow) != 1 {
		t.Errorf("thresholds: %v", opt.MinLow)
	}
	if len(opt.Volumes) != 1 || opt.Volumes[0].LowMB != 7 || opt.Volumes[0].Path != "/srv" {
		t.Errorf("volumes: %+v", opt.Volumes)
	}
}
