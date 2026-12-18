package agent

import (
	"context"
	"encoding/json"
	"log"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// SecurityInventoryTimeout bounds one search of the security inventory, as for `vordr-agent inventory`; a search that
// ran out of time says so (scan_incomplete).
const SecurityInventoryTimeout = 15 * time.Minute

// SecurityInventory returns what reads the security inventory of this Windows host (design/security-findings.md 3.1,
// ADR-0215) where agent.yaml security_inventory says to search, and nil on any other system. The client sends it after
// each check to a hub that announced wire.FeatureSystemInventory; the hub checks findings lists against it and reads
// nothing on the host (ADR-0216).
func SecurityInventory(cfg policy.Config, version string) func(ctx context.Context) secinv.Inventory {
	sys, ok := secinv.Local()
	if !ok {
		return nil
	}
	opt := securityOptions(cfg, version)
	return func(ctx context.Context) secinv.Inventory { return collectSecurity(ctx, sys, opt) }
}

func securityOptions(cfg policy.Config, version string) secinv.Options {
	return secinv.Options{Node: cfg.Node, AgentVersion: version, Roots: cfg.SecurityInventory.Roots,
		AllDrives: cfg.SecurityInventory.AllDrives, Scopes: SecurityScopes(cfg)}
}

func collectSecurity(ctx context.Context, sys secinv.System, opt secinv.Options) secinv.Inventory {
	ctx, cancel := context.WithTimeout(ctx, SecurityInventoryTimeout)
	defer cancel()
	return secinv.Collect(ctx, sys, opt)
}

// SecurityScopes: what agent.yaml lets a job do, so that a remedy says whether Vördr can fix a finding by a button - the
// allowed scopes, the apps that name a winget package, the packages no install takes (ADR-0229), and whether an unused
// .NET package, an older copy beside the newest version and a runner's older version may be removed.
func SecurityScopes(cfg policy.Config) secinv.Scopes {
	s := secinv.Scopes{Allowed: append([]string{}, cfg.Install.AllowedScopes...), Apps: map[string]string{},
		Held: slices.Sorted(maps.Keys(cfg.Install.HeldWinget())), RemoveDotnet: cfg.Remove.UnusedDotnet,
		RemoveOlder: cfg.Remove.OlderCopies, RemoveRunner: cfg.Remove.OlderRunnerVersions}
	for _, a := range cfg.Apps {
		if a.Source == "winget-package" && protocol.ValidAppID(a.ID) {
			s.Apps[strings.ToLower(a.Package)] = a.ID
		}
	}
	return s
}

// shortList: how many entries the lists that only name things keep in a message that would be too large.
const shortList = 20

// systemInventoryMessage is the message for an inventory, within wire.MaxSystemInventory. When it would be larger it goes
// without the applications (the hub matches without them), then with short lists of the applications nothing starts and
// of identical libraries: those only name them, what a runtime or package is assessed as stays. When it still is, there
// is none (false) - the log says so, the hub keeps the last one.
func systemInventoryMessage(in secinv.Inventory, logger *log.Logger) (wire.SystemInventory, bool) {
	msg := wire.SystemInventory{T: wire.TSystemInventory, Inventory: in}
	if fits(msg) {
		return msg, true
	}
	n := len(msg.Dotnet.Applications)
	msg.Dotnet.Applications = []secinv.Application{}
	if fits(msg) {
		logger.Printf("system inventory: sent without its %d applications - larger than the hub takes", n)
		return msg, true
	}
	shortenLists(&msg.Inventory)
	if fits(msg) {
		logger.Printf("system inventory: sent without its %d applications and with at most %d of them per runtime and "+
			"package - larger than the hub takes", n, shortList)
		return msg, true
	}
	logger.Printf("system inventory: not sent - larger than the hub takes (%d bytes) even without the applications",
		wire.MaxSystemInventory)
	return msg, false
}

// shortenLists cuts the lists in copies: the inventory belongs to the caller.
func shortenLists(in *secinv.Inventory) {
	short := func(list []string) []string { return list[:min(len(list), shortList)] }
	in.Dotnet.Runtimes = slices.Clone(in.Dotnet.Runtimes)
	for i := range in.Dotnet.Runtimes {
		in.Dotnet.Runtimes[i].UnhostedApplications = short(in.Dotnet.Runtimes[i].UnhostedApplications)
	}
	in.Dotnet.Packages = slices.Clone(in.Dotnet.Packages)
	for i := range in.Dotnet.Packages {
		in.Dotnet.Packages[i].UnhostedApplications = short(in.Dotnet.Packages[i].UnhostedApplications)
	}
	in.OpenSSL = slices.Clone(in.OpenSSL)
	for i := range in.OpenSSL {
		in.OpenSSL[i].IdenticalTo = short(in.OpenSSL[i].IdenticalTo)
	}
}

func fits(msg wire.SystemInventory) bool {
	raw, err := json.Marshal(msg)
	return err == nil && len(raw) <= wire.MaxSystemInventory
}

// startSecurityInventory reads the security inventory in the background and sends it over the approved session of
// that moment, if its hub takes it. In the background because the search takes up to SecurityInventoryTimeout, and
// neither the check nor an install waits for it; one at a time, so a check while one runs starts none. A session that
// ends cancels nothing: the next one gets the result.
func (c *Client) startSecurityInventory() {
	c.startOne(&c.secinvRunning, func(ctx context.Context) {
		msg, ok := systemInventoryMessage(c.SecurityInventory(ctx), c.Log)
		if !ok || ctx.Err() != nil || !c.hubAccepts(wire.FeatureSystemInventory) {
			return
		}
		if err := c.sendNow(msg); err != nil {
			c.Log.Printf("system inventory not sent: %v", err)
		}
	})
}

// startOne runs do in the background unless the last one it started with the same running still does; running is under
// stateMu.
func (c *Client) startOne(running *bool, do func(ctx context.Context)) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if *running {
		return
	}
	*running = true
	ctx := c.rootCtx
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		defer func() {
			c.stateMu.Lock()
			*running = false
			c.stateMu.Unlock()
		}()
		do(ctx)
	}()
}
