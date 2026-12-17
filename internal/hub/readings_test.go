package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/wire"
)

// hostReadings: a full data disk and a folder over its limit, which nothing but the readings shows.
func hostReadings(at time.Time) readings.Readings {
	oldest := at.AddDate(0, -2, 0)
	return readings.Readings{CheckedAt: at,
		Volumes: []readings.Volume{{ID: "system", Path: "/", State: readings.StateOK, Size: 100 << 30, Free: 60 << 30, Low: 5 << 30},
			{ID: "data", Path: "/srv", State: readings.StateLow, Size: 4 << 40, Free: 1 << 30, Low: 5 << 30}},
		Folders: []readings.Folder{{ID: "web-logs", Name: "Web server logs", Path: "/srv/logs", Files: "*.log", Max: 1 << 30,
			OlderThanDays: 7, State: readings.StateOverLimit, Size: 3 << 30, Count: 412, OldSize: 5 << 29, OldCount: 400,
			Oldest: &oldest}}}
}

// readingsAtTheBounds: as many entries as agent.yaml can lead to, with every text and number at its bound. Its texts
// together are longer than agent.yaml may have them (TestTheLargestMessageFits).
func readingsAtTheBounds() readings.Readings {
	at := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	r := readings.Readings{CheckedAt: at}
	id := func(i int) string { return fmt.Sprintf("%02d%s", i, strings.Repeat("x", 30)) }
	for i := range protocol.MaxReadingsVolumes {
		r.Volumes = append(r.Volumes, readings.Volume{ID: id(i), Path: textOf(1024), State: "a_newer_state", Reason: "a_newer_reason",
			Size: maxReadingsNumber, Free: maxReadingsNumber, Low: maxReadingsNumber})
	}
	for i := range protocol.MaxReadingsFolders {
		r.Folders = append(r.Folders, readings.Folder{ID: id(i), Name: textOf(255), Path: textOf(1024), Files: textOf(255),
			Max: maxReadingsNumber, OlderThanDays: 3650, State: "a_newer_state", Reason: "a_newer_reason", Size: maxReadingsNumber,
			Count: maxReadingsNumber, OldSize: maxReadingsNumber, OldCount: maxReadingsNumber, Oldest: &at})
	}
	return r
}

// The largest message an agent.yaml can lead to fits: 26 drives and every entry used, all texts together at
// protocol.MaxStorageText, and each of their characters one that JSON writes as six.
func TestTheLargestMessageFits(t *testing.T) {
	r := readingsAtTheBounds()
	r.Volumes = r.Volumes[:26+protocol.MaxStorageEntries]
	text := strings.Repeat("&", protocol.MaxStorageText/(2*protocol.MaxStorageEntries))
	for i := range r.Volumes {
		r.Volumes[i].State, r.Volumes[i].Reason, r.Volumes[i].Path = readings.StateUnknown, readings.ReasonNotMounted, `D:\`
		if i >= 26 {
			r.Volumes[i].Path = text
		}
	}
	for i := range r.Folders {
		f := &r.Folders[i]
		f.State, f.Reason, f.Path = readings.StateOverLimitRecent, readings.ReasonUnreadable, text
		f.Name, f.Files = f.ID, "" // a name left out is the id, which no text of agent.yaml pays for
	}
	raw, err := json.Marshal(wire.Readings{T: wire.TReadings, Readings: r})
	if err != nil || len(raw) > wire.MaxReadings {
		t.Fatalf("%d bytes, the hub takes %d: %v", len(raw), wire.MaxReadings, err)
	}
	if o := boundReadings(&r); !o.whole() {
		t.Fatalf("not taken: %v", o.notTaken())
	}
}

func TestReadingsAreRefusedWhole(t *testing.T) {
	for name, c := range map[string]struct {
		change     func(r *readings.Readings)
		field, why string
	}{
		"as sent":             {func(*readings.Readings) {}, "", ""},
		"no entry":            {func(r *readings.Readings) { r.Volumes, r.Folders = nil, nil }, "", ""},
		"a volume twice":      {func(r *readings.Readings) { r.Volumes[1].ID = "system" }, "volumes[].id", dropValue},
		"a folder twice":      {func(r *readings.Readings) { r.Folders = append(r.Folders, r.Folders[0]) }, "folders[].id", dropValue},
		"an id that is none":  {func(r *readings.Readings) { r.Folders[0].ID = "Web Logs" }, "folders[].id", dropCharacters},
		"no id":               {func(r *readings.Readings) { r.Volumes[0].ID = "" }, "volumes[].id", dropCharacters},
		"an escape in a path": {func(r *readings.Readings) { r.Folders[0].Path = "/srv\x1b[2J" }, "folders[].path", dropCharacters},
		"a line in a name":    {func(r *readings.Readings) { r.Folders[0].Name = "a\nb" }, "folders[].name", dropCharacters},
		"a negative size":     {func(r *readings.Readings) { r.Volumes[0].Free = -1 }, "volumes[].free", dropValue},
		"a negative count":    {func(r *readings.Readings) { r.Folders[0].Count = -1 }, "folders[].count", dropValue},
		"no state":            {func(r *readings.Readings) { r.Volumes[0].State = "" }, "volumes[].state", dropCharacters},
	} {
		r := hostReadings(time.Now())
		c.change(&r)
		o := boundReadings(&r)
		if c.field == "" && !o.whole() || c.field != "" && (o.taken() || o.refused[c.field] != c.why) {
			t.Errorf("%s: %v", name, o.notTaken())
		}
	}
}

func readingsFixture(t *testing.T) (*viewFixture, string) {
	t.Helper()
	f := newViewFixture(t)
	dir := t.TempDir()
	r, err := NewHostReadings(dir, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Readings = r
	return f, dir
}

// Over the tunnel: an approved host's readings reach its view and survive a restart of the hub. What is too large or out
// of a bound is refused whole and logged, the last ones stay and so does the connection. A section the hub does not
// know is ignored. Forgetting the host drops them.
func TestReadingsThroughTheHub(t *testing.T) {
	f, dir := readingsFixture(t)
	if !slices.Contains(f.srv.features(), wire.FeatureReadings) {
		t.Fatalf("features %v", f.srv.features())
	}
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())
	conn, fp := agentSession(t, f, ts, "web", false)
	sent := wire.Readings{T: wire.TReadings, Readings: hostReadings(f.now)}
	sendHandled(t, conn, sent)
	if f.srv.Readings.View("web") != nil {
		t.Fatal("kept for a host nobody approved")
	}
	if code := f.srv.Reg.Decide("web", wire.StateApproved, fp, f.now); code != AdminOK {
		t.Fatal(code)
	}
	if v := f.view(t, "web", f.now); v.Readings != nil {
		t.Fatalf("a view before the first: %+v", v.Readings)
	}
	sendHandled(t, conn, sent)
	v := f.view(t, "web", f.now)
	if v.Readings == nil || len(v.Readings.Volumes) != 2 || v.Readings.Folders[0].OldCount != 400 || v.Problem != nil {
		t.Fatalf("view: %+v, problem %+v", v.Readings, v.Problem)
	}
	event := eventOf(t, f, "readings", "web")
	if fmt.Sprint(event["not_ok"]) != "map[folder:web-logs:over_limit volume:data:low]" || strings.Contains(fmt.Sprint(event), "/srv") {
		t.Fatalf("event: %v", event)
	}

	big := hostReadings(f.now)
	big.Folders[0].Path = strings.Repeat("x", wire.MaxReadings)
	bad := hostReadings(f.now)
	bad.Volumes[0].Size = -1
	sendHandled(t, conn, wire.Readings{T: wire.TReadings, Readings: big}, wire.Readings{T: wire.TReadings, Readings: bad})
	if got := eventOf(t, f, "readings_refused", "web"); fmt.Sprint(got["fields"]) != "map[readings:too_long]" {
		t.Fatalf("refused: %v", got)
	}
	if got := f.srv.Readings.View("web"); got.Volumes[0].Size != 100<<30 || got.Folders[0].Path != "/srv/logs" {
		t.Fatalf("after the refusals: %+v", got)
	}

	// A newer agent measures more.
	var newer map[string]any
	raw, _ := json.Marshal(sent)
	_ = json.Unmarshal(raw, &newer)
	newer["disks"] = []map[string]any{{"id": "nvme0", "wear": 12}}
	newer["volumes"].([]any)[0].(map[string]any)["inodes"] = 4
	newer["volumes"] = newer["volumes"].([]any)[:1]
	sendHandled(t, conn, newer)
	if got := f.srv.Readings.View("web"); len(got.Volumes) != 1 || len(got.Folders) != 1 {
		t.Fatalf("with a section nobody knows: %+v", got)
	}
	if online, _ := f.srv.Online("web"); !online {
		t.Fatal("the connection ended")
	}

	again, err := NewHostReadings(dir, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(f.srv.Readings.View("web"))
	after, _ := json.Marshal(again.View("web"))
	if string(before) != string(after) || string(before) == "null" {
		t.Fatalf("after a restart:\n%s\n%s", before, after)
	}
	if r := f.srv.Admin(AdminRequest{Cmd: "forget", Node: "web"}); r.Code != AdminOK {
		t.Fatal(r.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "readings", "web.json")); !os.IsNotExist(err) || f.srv.Readings.View("web") != nil {
		t.Fatalf("kept after forget: %v", err)
	}
}

// What a file holds is bounded like a message: what is out of bounds or no readings is left out, the rest is loaded.
func TestStoredReadingsAreBounded(t *testing.T) {
	dir := t.TempDir()
	bad := hostReadings(time.Now())
	bad.Folders[0].Size = -1
	good, _ := json.Marshal(hostReadings(time.Now()))
	outOf, _ := json.Marshal(bad)
	if err := os.MkdirAll(filepath.Join(dir, "readings"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"good": good, "bad": outOf, "broken": []byte("{"), "Not A Node": good} {
		if err := os.WriteFile(filepath.Join(dir, "readings", name+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var logged strings.Builder
	s, err := NewHostReadings(dir, log.New(&logged, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if s.View("good") == nil || s.View("bad") != nil || s.View("broken") != nil || len(s.hosts) != 1 {
		t.Fatalf("loaded: %v", s.hosts)
	}
	if n := strings.Count(logged.String(), "left out"); n != 3 {
		t.Fatalf("%d lines: %s", n, logged.String())
	}
}

// A hub without the store never announced the feature: an agent that sends readings anyway breaks the protocol.
func TestReadingsWithoutTheFeature(t *testing.T) {
	f := newViewFixture(t)
	if slices.Contains(f.srv.features(), wire.FeatureReadings) {
		t.Fatal("announced without a store")
	}
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())
	conn, _ := agentSession(t, f, ts, "web", true)
	if err := conn.Send(wire.Readings{T: wire.TReadings, Readings: hostReadings(f.now)}); err != nil {
		t.Fatal(err)
	}
	for {
		if _, _, err := conn.Receive(5 * time.Second); err != nil {
			break // the hub ended the connection
		}
	}
	if got := eventOf(t, f, "protocol_violation", "web"); got["type"] != wire.TReadings {
		t.Fatalf("event: %v", got)
	}
}

// A canary with a full disk and a folder over its limit holds nothing back: neither the automatic installs of the later
// rings nor a new agent release (ADR-0237).
func TestReadingsHoldNoRingBack(t *testing.T) {
	store := func(f *viewFixture) {
		r, err := NewHostReadings(t.TempDir(), log.New(io.Discard, "", 0))
		if err != nil {
			t.Fatal(err)
		}
		f.srv.Readings = r
		if err := r.Set("canary", hostReadings(f.now)); err != nil {
			t.Fatal(err)
		}
		if v := f.view(t, "canary", f.now); v.Readings == nil || v.Readings.Volumes[1].State != readings.StateLow {
			t.Fatalf("the canary shows no readings: %+v", v.Readings)
		}
	}
	auto := newAutoFixture(t)
	store(auto)
	auto.now = auto.now.Add(24 * time.Hour)
	for _, n := range []string{"canary", "other"} {
		_ = auto.srv.Reg.SetReport(n, aptReport(auto.now, 5, 2, nil))
	}
	if _, r := auto.due(t, "other"); r != autoReady {
		t.Errorf("installs of the later ring: %q", r)
	}

	rel := newReleaseFixture(t)
	store(rel.viewFixture)
	publish(t, rel.dir, rel.priv, "0.7.0")
	current, _ := rel.srv.Releases.Current()
	e, _ := rel.srv.Reg.Get("canary")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	rel.srv.Reg.mu.Lock()
	rel.srv.Reg.nodes["canary"].PublicKey, rel.srv.Reg.nodes["canary"].Fingerprint = pub, "fp-canary"
	rel.srv.Reg.mu.Unlock()
	if _, _, err := rel.srv.Reg.Admit(wire.Hello{Node: "canary", PublicKey: pub, AgentVersion: "0.7.0", Verbs: e.Verbs,
		Policy: e.Policy}, "fp-canary", rel.now, 5); err != nil {
		t.Fatal(err)
	}
	rel.now = rel.now.Add(25 * time.Hour)
	_ = rel.srv.Reg.SetReport("canary", aptReport(rel.now, 0, 0, nil))
	other, _ := rel.srv.Reg.Get("other")
	if !rel.srv.rolloutDue(other, current, rel.now) {
		t.Error("the release waits for the canary's disk")
	}
}
