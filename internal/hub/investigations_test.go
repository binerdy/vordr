package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/investigate"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

func investigationsFixture(t *testing.T) (*viewFixture, string) {
	t.Helper()
	f := newViewFixture(t)
	dir := t.TempDir()
	s, err := NewHostInvestigations(dir, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Investigations = s
	return f, dir
}

func webshellResult(at time.Time) *investigate.Result {
	return &investigate.Result{Kind: investigate.KindWebshells, Started: at, Finished: at.Add(time.Minute),
		Output: `D:\vordr\investigate\investigate-job1`, Tool: strings.Repeat("ab", 32), Scanned: 1200,
		Files: []investigate.FileMatch{{Path: `C:\inetpub\wwwroot\upload\x.aspx`,
			Rules: []investigate.RuleRef{{Name: "WEBSHELL_ASPX_Generic", Author: "someone"}}}}}
}

// The command names a kind; the hub only asks for one the host's agent.yaml allows (ADR-0252).
func TestResolveInvestigate(t *testing.T) {
	f, _ := investigationsFixture(t)
	verbs := []protocol.Verb{protocol.VerbCheck, protocol.VerbInvestigate}
	f.host(t, "web", verbs, wire.PolicySummary{Investigate: []investigate.Kind{investigate.KindWebshells,
		investigate.KindEventLogs}}, true)
	f.host(t, "old", []protocol.Verb{protocol.VerbCheck}, wire.PolicySummary{}, true)
	for cmd, want := range map[string]struct {
		node  string
		scope string
		code  AdminCode
	}{
		"investigate:webshells":     {"web", "webshells", AdminOK},
		"investigate:eventlogs:24":  {"web", "eventlogs:24", AdminOK},
		"investigate:eventlogs:720": {"web", "eventlogs:720", AdminOK},
		"investigate:eventlogs:721": {"web", "", AdminBadRequest},
		"investigate:eventlogs:024": {"web", "", AdminBadRequest},
		"investigate:eventlogs":     {"web", "", AdminBadRequest},
		"investigate:traces":        {"web", "", AdminNotAllowed},
		"investigate:memory":        {"web", "", AdminBadRequest},
		"investigate:webshells ":    {"web", "", AdminBadRequest},
	} {
		verb, scope, code := f.srv.Resolve(want.node, cmd)
		if code != want.code || scope != want.scope || code == AdminOK && verb != protocol.VerbInvestigate {
			t.Errorf("%s: %s %q %s", cmd, verb, scope, code)
		}
	}
	if _, _, code := f.srv.Resolve("old", "investigate:webshells"); code != AdminVerbUnsupported {
		t.Errorf("without the verb: %s", code)
	}
	f.srv.Investigations = nil
	if _, _, code := f.srv.Resolve("web", "investigate:webshells"); code != AdminVerbUnsupported {
		t.Errorf("without the hub's investigate section: %s", code)
	}
}

// Every protocol scope the hub accepts is one the agent parses, and the other way round.
func TestInvestigateScopesAgree(t *testing.T) {
	for _, s := range []string{"webshells", "traces", "eventlogs:1", "eventlogs:99", "eventlogs:100", "eventlogs:720",
		"eventlogs:0", "eventlogs:721", "eventlogs:01", "eventlogs:", "eventlogs", "Webshells", "traces:1", ""} {
		_, ok := investigate.ParseScope(s)
		if ok != protocol.ValidInvestigateScope(s) {
			t.Errorf("%q: agent %v, protocol %v", s, ok, !ok)
		}
	}
}

func TestOperateMayInvestigate(t *testing.T) {
	if !RoleAllows(RoleOperate, protocol.VerbInvestigate) || !RoleAllows("", protocol.VerbInvestigate) ||
		!RoleAllows(RoleAdmin, protocol.VerbInvestigate) || RoleAllows(RoleObserve, protocol.VerbInvestigate) {
		t.Fatal("roles")
	}
	if waitTimeout(protocol.VerbInvestigate) < time.Duration(investigate.MaxMaxMinutes)*time.Minute {
		t.Fatal("the hub stops waiting before the agent's longest run ends")
	}
}

func TestInvestigationBounds(t *testing.T) {
	at := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		change func(r *investigate.Result)
		why    string
	}{
		"as sent":        {func(*investigate.Result) {}, ""},
		"other kind":     {func(r *investigate.Result) { r.Kind = "memory" }, dropValue},
		"long path":      {func(r *investigate.Result) { r.Files[0].Path = textOf(investigate.MaxPathLen + 1) }, dropTooLong},
		"escape in rule": {func(r *investigate.Result) { r.Files[0].Rules[0].Name = "a\x1b[2J" }, dropCharacters},
		"bad tool hash":  {func(r *investigate.Result) { r.Tool = "XYZ" }, dropCharacters},
		"too many files": {func(r *investigate.Result) {
			r.Files = make([]investigate.FileMatch, investigate.MaxFileMatches+1)
		}, dropTooMany},
		"too many rules": {func(r *investigate.Result) {
			r.Files[0].Rules = make([]investigate.RuleRef, investigate.MaxRulesPerFile+1)
		}, dropTooMany},
		"negative count": {func(r *investigate.Result) {
			r.Detections = []investigate.Detection{{Rule: "x", Level: "high", Count: -1}}
		}, dropValue},
		"negative size": {func(r *investigate.Result) { r.Archive = &investigate.Archive{Path: "a.zip", Size: -1} }, dropValue},
	} {
		r := webshellResult(at)
		c.change(r)
		if got := investigationBound(r); got != c.why {
			t.Errorf("%s: %q", name, got)
		}
	}
	st := wire.JobStatus{JobID: "job1", Code: protocol.CodeOK, Investigation: webshellResult(at)}
	st.Investigation.Files[0].Path = "a\nb"
	o := boundJobStatus(&st)
	if !o.taken() || st.Investigation != nil || o.dropped["investigation"] != dropCharacters {
		t.Fatalf("job status: %v %+v", o.notTaken(), st.Investigation)
	}
}

// The end of an investigate run is kept per kind and survives a restart; while one runs, the view says so. A result of
// another kind than the run's is not kept. Forgetting the host drops them.
func TestInvestigationsAreKept(t *testing.T) {
	f, dir := investigationsFixture(t)
	verbs := []protocol.Verb{protocol.VerbCheck, protocol.VerbInvestigate}
	f.host(t, "web", verbs, wire.PolicySummary{Investigate: []investigate.Kind{investigate.KindWebshells,
		investigate.KindEventLogs}}, true)
	run := Run{JobID: "job1", Verb: protocol.VerbInvestigate, Scope: "webshells", By: "ha:cockpit", Started: f.now}
	f.srv.storeRun("web", run)
	v := f.view(t, "web", f.now)
	if len(v.Investigations) != 1 || !v.Investigations[0].Running || v.Investigations[0].Kind != investigate.KindWebshells ||
		!slices.Equal(v.Capabilities.Investigate, []investigate.Kind{investigate.KindWebshells, investigate.KindEventLogs}) {
		t.Fatalf("running: %+v %+v", v.Investigations, v.Capabilities.Investigate)
	}
	f.srv.keepInvestigation("web", run, wire.JobStatus{JobID: "job1", Code: protocol.CodeOK, Investigation: webshellResult(f.now)})
	finished := f.now
	run.Code, run.Finished = protocol.CodeOK, &finished
	f.srv.storeRun("web", run)

	logs := Run{JobID: "job2", Verb: protocol.VerbInvestigate, Scope: "eventlogs:24", Started: f.now}
	f.srv.keepInvestigation("web", logs, wire.JobStatus{JobID: "job2", Code: protocol.CodeFailedTool,
		Investigation: webshellResult(f.now)})
	v = f.view(t, "web", f.now)
	if len(v.Investigations) != 2 || v.Investigations[0].Running || v.Investigations[0].Result == nil ||
		len(v.Investigations[0].Result.Files) != 1 || v.Investigations[1].Code != protocol.CodeFailedTool ||
		v.Investigations[1].Result != nil {
		t.Fatalf("kept: %+v", v.Investigations)
	}
	if e := eventsOf(t, f, "investigation", "web"); len(e) != 2 || fmt.Sprint(e[0]["files"]) != "1" ||
		strings.Contains(fmt.Sprint(e), "wwwroot") {
		t.Fatalf("events %v", e)
	}

	again, err := NewHostInvestigations(dir, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(f.srv.Investigations.View("web", nil))
	after, _ := json.Marshal(again.View("web", nil))
	if string(before) != string(after) || string(before) == "null" {
		t.Fatalf("after a restart:\n%s\n%s", before, after)
	}
	if r := f.srv.Admin(AdminRequest{Cmd: "forget", Node: "web"}); r.Code != AdminOK {
		t.Fatal(r.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "investigations", "web.json")); !os.IsNotExist(err) {
		t.Fatalf("kept after forget: %v", err)
	}
}

// The challenge announces investigate only with the hub's section; the hello's list of kinds is bounded.
func TestInvestigateFeature(t *testing.T) {
	for _, with := range []bool{false, true} {
		f := newViewFixture(t)
		if with {
			f, _ = investigationsFixture(t)
		}
		ts := httptest.NewServer(f.srv.Handler())
		conn := dialTunnel(t, ts)
		var ch wire.Challenge
		if _, raw, err := conn.Receive(5 * time.Second); err != nil || json.Unmarshal(raw, &ch) != nil {
			t.Fatalf("challenge: %v", err)
		}
		if slices.Contains(ch.Features, wire.FeatureInvestigate) != with {
			t.Errorf("with %v: %v", with, ch.Features)
		}
		conn.Close()
		ts.Close()
		f.srv.Close(context.Background())
	}
	h := wire.Hello{Policy: wire.PolicySummary{Investigate: []investigate.Kind{"webshells", "memory"}}}
	if d := boundHello(&h); d["policy.investigate"] != dropValue || h.Policy.Investigate != nil {
		t.Fatalf("unknown kind: %v %v", d, h.Policy.Investigate)
	}
	h = wire.Hello{Policy: wire.PolicySummary{Investigate: investigate.Kinds}}
	if d := boundHello(&h); len(d) != 0 || len(h.Policy.Investigate) != 3 {
		t.Fatalf("all kinds: %v", d)
	}
}
