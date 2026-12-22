package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/identity"
	"github.com/psewar/vordr/internal/live"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

func liveAtTheBounds() live.Snapshot {
	cpu, name := 100, strings.Repeat("n", live.MaxNameLen)
	names := make([]string, live.MaxUses)
	for i := range names {
		names[i] = name
	}
	unit := live.Unit{Key: live.Key(live.KindSite, "a"), Kind: live.KindSite, Name: name, Display: name,
		State: live.StateRunning, Start: live.StartAuto, Control: true, Uses: names, UsedBy: names}
	return live.Snapshot{CPU: &cpu, Memory: &live.Memory{Total: maxReadingsNumber, Used: maxReadingsNumber},
		Volumes: slices.Repeat([]live.Volume{{Path: name, Size: maxReadingsNumber, Free: maxReadingsNumber}}, live.MaxVolumes),
		Units:   slices.Repeat([]live.Unit{unit}, live.MaxUnits), Kinds: live.Kinds, Unread: live.Kinds, Cut: true}
}

// liveAgent is an approved, connected agent that can be watched and, with verbs, controlled.
func liveAgent(t *testing.T, f *viewFixture, ts *httptest.Server, node string, policy wire.PolicySummary,
	verbs ...protocol.Verb) *wire.Conn {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	conn := dialTunnel(t, ts)
	var ch wire.Challenge
	if !receiveAs(t, conn, wire.TChallenge, &ch) || !slices.Contains(ch.Features, wire.FeatureLive) {
		t.Fatalf("challenge %+v", ch)
	}
	if err := conn.Send(wire.Hello{T: wire.THello, Node: node, PublicKey: pub, AgentVersion: "0.48.0", Verbs: verbs,
		Policy: policy, Signature: ed25519.Sign(priv, wire.HelloSigned(ch.Nonce, node, pub))}); err != nil {
		t.Fatal(err)
	}
	var st wire.Status
	receiveAs(t, conn, wire.TStatus, &st)
	if code := f.srv.Reg.Decide(node, wire.StateApproved, identity.Fingerprint(pub), f.now); code != AdminOK {
		t.Fatal(code)
	}
	return conn
}

func receiveAs(t *testing.T, conn *wire.Conn, typ string, into any) bool {
	t.Helper()
	for {
		got, raw, err := conn.Receive(5 * time.Second)
		if err != nil {
			t.Fatalf("no %s: %v", typ, err)
		}
		if got == typ {
			return json.Unmarshal(raw, into) == nil
		}
	}
}

func (c *haConn) send(v any) {
	c.t.Helper()
	if err := c.ws.WriteJSON(v); err != nil {
		c.t.Fatal(err)
	}
}

func liveServer(t *testing.T) (*viewFixture, *httptest.Server) {
	t.Helper()
	f := newViewFixture(t)
	ts := httptest.NewServer(f.srv.Handler())
	t.Cleanup(func() { ts.Close(); f.srv.Close(context.Background()) })
	return f, ts
}

func TestLiveGoesOnlyToWhoWatches(t *testing.T) {
	f, ts := liveServer(t)
	agent := liveAgent(t, f, ts, "web", wire.PolicySummary{Live: true})
	looks, _ := dialHA(t, ts.URL, "looks", adminClient(t, f, "looks", RoleObserve))
	other, _ := dialHA(t, ts.URL, "other", adminClient(t, f, "other", RoleAdmin))
	cpu := 42
	snapshot := wire.Live{T: wire.TLive, Snapshot: live.Snapshot{CPU: &cpu, Volumes: []live.Volume{}, Units: []live.Unit{}}}

	sendHandled(t, agent, snapshot) // nobody watches: left out, no violation
	looks.send(wire.WatchHost{T: wire.TWatch, RequestID: "r1", Node: "web", Detail: true})
	var res wire.WatchResult
	if looks.next(wire.TWatchResult, &res); res.Code != string(AdminOK) || res.RequestID != "r1" {
		t.Fatalf("watch: %+v", res)
	}
	var asked wire.Watch
	if receiveAs(t, agent, wire.TWatch, &asked); !asked.Detail {
		t.Error("the detail got lost")
	}
	sendHandled(t, agent, snapshot)
	var got wire.LiveView
	if looks.next(wire.TLive, &got); got.Node != "web" || got.Live.CPU == nil || *got.Live.CPU != 42 {
		t.Fatalf("live: %+v", got)
	}
	bad := 101
	sendHandled(t, agent, wire.Live{T: wire.TLive, Snapshot: live.Snapshot{CPU: &bad}})
	if e := eventsOf(t, f, "live_refused", "web"); len(e) != 1 {
		t.Errorf("out of bounds: %v", e)
	}
	f.now = f.now.Add(live.WatchTime)
	sendHandled(t, agent, snapshot)
	for _, c := range []*haConn{looks, other} {
		c.send(wire.Heartbeat{T: wire.THeartbeat})
		for {
			_, raw, err := c.ws.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}
			var typ wire.Type
			_ = json.Unmarshal(raw, &typ)
			if typ.T == wire.TLive {
				t.Fatal("sent to a client that does not watch")
			}
			if typ.T == wire.THeartbeat {
				break
			}
		}
	}
	if e := eventsOf(t, f, "watch", "web"); len(e) != 1 || e[0]["client"] != "looks" {
		t.Errorf("events: %v", e)
	}
}

func TestWatchRefusals(t *testing.T) {
	f, ts := liveServer(t)
	liveAgent(t, f, ts, "off", wire.PolicySummary{})
	f.host(t, "away", nil, wire.PolicySummary{Live: true}, true)
	c, _ := dialHA(t, ts.URL, "looks", adminClient(t, f, "looks", RoleObserve))
	for node, want := range map[string]AdminCode{"off": AdminNotAllowed, "away": AdminNotConnected, "nobody": AdminUnknownNode} {
		c.send(wire.WatchHost{T: wire.TWatch, RequestID: "r", Node: node})
		var res wire.WatchResult
		if c.next(wire.TWatchResult, &res); res.Code != string(want) {
			t.Errorf("%s: %+v, want %s", node, res, want)
		}
	}
}

func TestAClientWatchesSoManyHosts(t *testing.T) {
	f, ts := liveServer(t)
	liveAgent(t, f, ts, "web", wire.PolicySummary{Live: true})
	dialHA(t, ts.URL, "looks", adminClient(t, f, "looks", RoleObserve))
	f.srv.mu.Lock()
	sess := f.srv.haSessions["looks"]
	f.srv.mu.Unlock()
	for i := range maxWatches {
		sess.watches[strconv.Itoa(i)] = f.now.Add(live.WatchTime)
	}
	if code := f.srv.watch(sess, "web", false); code != AdminTooManyWatches {
		t.Fatal(code)
	}
	f.now = f.now.Add(live.WatchTime)
	if code := f.srv.watch(sess, "web", false); code != AdminOK || len(sess.watches) != 1 {
		t.Fatalf("%s, %d watches", code, len(sess.watches))
	}
}

func TestControlThroughTheHub(t *testing.T) {
	f, ts := liveServer(t)
	agent := liveAgent(t, f, ts, "web", wire.PolicySummary{Live: true}, protocol.VerbCheck, protocol.VerbControl)
	before := Run{JobID: "install1", Verb: protocol.VerbInstall, Scope: "all", Code: protocol.CodeFailedHealth, Started: f.now}
	f.srv.storeRun("web", before)
	c, _ := dialHA(t, ts.URL, "operator", adminClient(t, f, "operator", RoleOperate))
	ask := wire.Control{T: wire.TControl, RequestID: "r1", Node: "web", Action: live.ActionDisable, Kind: live.KindAppPool,
		Key: live.Key(live.KindAppPool, "Shop")}
	c.send(ask)
	var jm wire.JobMsg
	receiveAs(t, agent, wire.TJob, &jm)
	job, reason := protocol.VerifyJob(jm.Job, f.srv.Key.Classical(), "web", f.now, protocol.NewReplayGuard())
	if scope, ok := live.ParseScope(job.Scope); reason != protocol.InvalidNone || job.Verb != protocol.VerbControl || !ok ||
		scope != (live.Scope{Action: ask.Action, Kind: ask.Kind, Key: ask.Key}) {
		t.Fatalf("job %+v %s", job, reason)
	}
	sendHandled(t, agent, wire.JobStatus{T: wire.TJobStatus, JobID: job.ID, Code: protocol.CodeOK, Detail: "app_pool Shop"})
	var res wire.ControlResult
	if c.next(wire.TControlResult, &res); res != (wire.ControlResult{T: wire.TControlResult, RequestID: "r1", Code: "ok",
		Detail: "app_pool Shop"}) {
		t.Fatalf("result %+v", res)
	}
	if e, _ := f.srv.Reg.Get("web"); e.LastRun.JobID != "install1" || e.LastRun.Code != protocol.CodeFailedHealth {
		t.Errorf("the last run is %+v", e.LastRun)
	}
	if e := eventsOf(t, f, "control_result", "web"); len(e) != 1 || e[0]["client"] != "operator" || e[0]["detail"] != "app_pool Shop" {
		t.Errorf("events: %v", e)
	}

	c.send(ask)
	receiveAs(t, agent, wire.TJob, &jm)
	agent.Close()
	if c.next(wire.TControlResult, &res); res.Code != string(AdminNotConnected) {
		t.Errorf("the host went away: %+v", res)
	}
}

func TestControlRefusals(t *testing.T) {
	f, ts := liveServer(t)
	liveAgent(t, f, ts, "web", wire.PolicySummary{Live: true}, protocol.VerbControl)
	liveAgent(t, f, ts, "shown", wire.PolicySummary{Live: true}, protocol.VerbCheck)
	ask := wire.Control{T: wire.TControl, RequestID: "r", Action: live.ActionStop, Kind: live.KindService,
		Key: live.Key(live.KindService, "a")}
	looks, _ := dialHA(t, ts.URL, "looks", adminClient(t, f, "looks", RoleObserve))
	operates, _ := dialHA(t, ts.URL, "operates", adminClient(t, f, "operates", RoleOperate))
	for _, x := range []struct {
		c    *haConn
		node string
		want AdminCode
	}{{looks, "web", AdminRoleForbids}, {operates, "shown", AdminVerbUnsupported}, {operates, "nobody", AdminUnknownNode}} {
		ask.Node = x.node
		x.c.send(ask)
		var res wire.ControlResult
		if x.c.next(wire.TControlResult, &res); res.Code != string(x.want) {
			t.Errorf("%s: %+v, want %s", x.node, res, x.want)
		}
	}
	ask.Key = `Spooler" & calc`
	operates.send(ask)
	if operates.next(wire.TControlResult, &wire.ControlResult{}) {
		t.Error("answered a scope that is none")
	}
}

// Home Assistant and other clients offer only what the host allows.
func TestLiveCapabilities(t *testing.T) {
	f := newViewFixture(t)
	for node, c := range map[string]struct {
		verbs         []protocol.Verb
		policy        wire.PolicySummary
		live, control bool
	}{
		"old":     {[]protocol.Verb{protocol.VerbCheck}, wire.PolicySummary{}, false, false},
		"shown":   {[]protocol.Verb{protocol.VerbCheck}, wire.PolicySummary{Live: true}, true, false},
		"control": {[]protocol.Verb{protocol.VerbControl}, wire.PolicySummary{Live: true}, true, true},
		"odd":     {[]protocol.Verb{protocol.VerbControl}, wire.PolicySummary{}, false, false},
	} {
		f.host(t, node, c.verbs, c.policy, true)
		if v := f.view(t, node, f.now).Capabilities; v.Live != c.live || v.Control != c.control {
			t.Errorf("%s: live %v control %v", node, v.Live, v.Control)
		}
	}
	if waitTimeout(protocol.VerbControl) != controlTimeout {
		t.Error("the wait for a control job")
	}
}
