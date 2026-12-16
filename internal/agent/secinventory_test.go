package agent

import (
	"context"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hub"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// fakeSecurity stands in for the security inventory of a Windows host; with hold, each read waits until it is closed.
type fakeSecurity struct {
	mu   sync.Mutex
	n    int
	hold chan struct{}
}

func (f *fakeSecurity) read(ctx context.Context) secinv.Inventory {
	f.mu.Lock()
	f.n++
	f.mu.Unlock()
	if f.hold != nil {
		select {
		case <-f.hold:
		case <-ctx.Done():
		}
	}
	return secinv.Inventory{Format: secinv.Format, Host: secinv.Host{Node: "echo"},
		Dotnet: secinv.Dotnet{Runtimes: []secinv.Runtime{{Name: "Microsoft.NETCore.App", Version: "10.0.2",
			Architecture: "x64", Path: `C:\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.2`,
			Assessment: secinv.AssessInUse, Support: secinv.SupportSupported}}},
		Winget:  secinv.WingetState{State: secinv.WingetOK},
		Folders: secinv.Folders{Windows: `C:\Windows`, Dotnet: []secinv.DotnetRoot{{Path: `C:\Program Files\dotnet`, Architecture: "x64"}}}}
}

func (f *fakeSecurity) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

// A hub that keeps security inventories gets one after the check; it checks a client's list against it.
func TestSystemInventoryToAHubThatTakesIt(t *testing.T) {
	h := startHub(t, 5)
	sec, err := hub.NewSecurityFindings(t.TempDir(), time.Now, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Security = sec
	// The list is there first: the view comes with the inventory.
	if err := sec.SetList("echo", []secinv.Finding{{Software: ".net", Vendor: "microsoft", Version: "10.0.1",
		Paths: []string{`c:\program files\dotnet\shared\microsoft.netcore.app\10.0.1\.version`}}}); err != nil {
		t.Fatal(err)
	}
	fake := &fakeSecurity{}
	c := h.client(t, "echo", &fakeChecker{})
	c.SecurityInventory = fake.read
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	waitFor(t, "pending", func() bool { return state(h.reg, "echo") == wire.StatePendingApproval })
	if fake.calls() != 0 {
		t.Fatal("security inventory before approval")
	}
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "echo", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "the check at the hub", func() bool { return sec.View("echo") != nil })
	if v := sec.View("echo"); v.Counts.Fixed != 1 || len(v.Runtimes) != 1 {
		t.Fatalf("view: %+v", v)
	}
	if fake.calls() != 1 {
		t.Fatalf("read %d times", fake.calls())
	}
}

// An older hub does not announce the feature: the inventory is never read, the connection stays.
func TestNoSystemInventoryToAnOlderHub(t *testing.T) {
	h := startHub(t, 5)
	fake := &fakeSecurity{}
	checker := &fakeChecker{}
	c := h.client(t, "golf", checker)
	c.SecurityInventory = fake.read
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	waitFor(t, "pending", func() bool { return state(h.reg, "golf") == wire.StatePendingApproval })
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "golf", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "first report", func() bool { e, _ := h.reg.Get("golf"); return e.LastReport != nil })
	time.Sleep(100 * time.Millisecond)
	if fake.calls() != 0 {
		t.Fatalf("read %d times for a hub without the feature", fake.calls())
	}
	if online, _ := h.srv.Online("golf"); !online {
		t.Fatal("connection dropped")
	}
}

// The search runs in the background, one at a time: a check while one runs starts none and does not wait for it.
func TestSystemInventoryOneAtATime(t *testing.T) {
	h := startHub(t, 5)
	sec, err := hub.NewSecurityFindings(t.TempDir(), time.Now, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Security = sec
	fake := &fakeSecurity{hold: make(chan struct{})}
	checker := &fakeChecker{}
	c := h.client(t, "india", checker)
	c.SecurityInventory = fake.read
	c.SetCheckMinInterval(0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	waitFor(t, "pending", func() bool { return state(h.reg, "india") == wire.StatePendingApproval })
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "india", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "the first search", func() bool { return fake.calls() == 1 })
	jctx, jcancel := context.WithTimeout(ctx, 5*time.Second)
	defer jcancel()
	if _, code := h.srv.SendJob(jctx, "india", "check", ""); code != hub.AdminOK {
		t.Fatalf("second check: %s", code)
	}
	if fake.calls() != 1 || checker.calls() != 2 {
		t.Fatalf("searches %d, checks %d", fake.calls(), checker.calls())
	}
	close(fake.hold)
	// The read returning is not yet the end of the search: it still sends the inventory, and a check before it ends
	// starts none. The next check comes after the end.
	waitFor(t, "the first search to end", func() bool {
		c.stateMu.Lock()
		defer c.stateMu.Unlock()
		return !c.secinvRunning
	})
	if _, code := h.srv.SendJob(jctx, "india", "check", ""); code != hub.AdminOK {
		t.Fatalf("third check: %s", code)
	}
	waitFor(t, "a search after the first ended", func() bool { return fake.calls() == 2 })
}

// The message stays within what the hub takes: without the applications when it would be larger, none when it still
// is.
func TestSystemInventoryMessageWithinBounds(t *testing.T) {
	logged := &strings.Builder{}
	logger := log.New(logged, "", 0)
	in := (&fakeSecurity{}).read(context.Background())
	if msg, ok := systemInventoryMessage(in, logger); !ok || msg.T != wire.TSystemInventory || len(msg.Dotnet.Runtimes) != 1 {
		t.Fatalf("small: %v %+v", ok, msg)
	}
	for i := range 4000 {
		in.Dotnet.Applications = append(in.Dotnet.Applications, secinv.Application{Name: fmt.Sprintf("app%d", i),
			Directory: `D:\Apps\` + strings.Repeat("a", 300)})
	}
	if msg, ok := systemInventoryMessage(in, logger); !ok || len(msg.Dotnet.Applications) != 0 || !fits(msg) ||
		!strings.Contains(logged.String(), "without its 4000 applications") {
		t.Fatalf("applications: %v %d %q", ok, len(msg.Dotnet.Applications), logged.String())
	}
	// What an application is needed for stays when its users fill the message: only the lists that name them get short.
	users := make([]string, 4000)
	for i := range users {
		users[i] = `D:\Work\` + strings.Repeat("u", 300) + fmt.Sprint(i)
	}
	in.Dotnet.Runtimes[0].UnhostedApplications, in.Dotnet.Runtimes[0].Assessment = users, secinv.AssessOnlyUnhosted
	in.Dotnet.Packages = []secinv.DotnetPackage{{ID: "runtime-8.0.11-x64", UnhostedApplications: users,
		Blocked: []string{secinv.BlockUnhosted}}}
	in.OpenSSL = []secinv.Library{{Path: `D:\a\libssl-3-x64.dll`, IdenticalTo: users}}
	logged.Reset()
	msg, ok := systemInventoryMessage(in, logger)
	if !ok || !fits(msg) || len(msg.Dotnet.Runtimes[0].UnhostedApplications) != shortList ||
		len(msg.Dotnet.Packages[0].UnhostedApplications) != shortList || len(msg.OpenSSL[0].IdenticalTo) != shortList ||
		msg.Dotnet.Runtimes[0].Assessment != secinv.AssessOnlyUnhosted ||
		!slices.Equal(msg.Dotnet.Packages[0].Blocked, []string{secinv.BlockUnhosted}) ||
		!strings.Contains(logged.String(), "at most 20 of them") {
		t.Fatalf("many users: %v %q", ok, logged.String())
	}
	if len(in.Dotnet.Runtimes[0].UnhostedApplications) != len(users) || len(in.OpenSSL[0].IdenticalTo) != len(users) {
		t.Fatal("the caller's inventory was cut")
	}
	for i := range 4000 {
		in.Products = append(in.Products, secinv.InstalledProduct{Name: strings.Repeat("p", 300) + fmt.Sprint(i)})
	}
	if _, ok := systemInventoryMessage(in, logger); ok || !strings.Contains(logged.String(), "not sent") {
		t.Fatalf("products: %v %q", ok, logged.String())
	}
}
