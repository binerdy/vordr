package hub

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// Synthetic scores for the CVE ids the OSV test data names (debug 4.3.0: CVE-2017-16137; requests 2.31.0:
// CVE-2024-35195; debug 4.4.2: CVE-2025-59144) plus made-up ones.

type epssRow struct {
	cve               string
	score, percentile float64
}

func epssFile(t *testing.T, date string, rows ...epssRow) []byte {
	t.Helper()
	var csv strings.Builder
	fmt.Fprintf(&csv, "#model_version:v2026.06.15,score_date:%sT12:00:21Z\ncve,epss,percentile\n", date)
	for _, r := range rows {
		fmt.Fprintf(&csv, "%s,%.5f,%.5f\n", r.cve, r.score, r.percentile)
	}
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(csv.String()))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func epssFiller(n int) []epssRow {
	out := make([]epssRow, n)
	for i := range out {
		out[i] = epssRow{fmt.Sprintf("CVE-2020-%05d", 10000+i), 0.001, 0.2}
	}
	return out
}

func baseScores(t *testing.T, date string) []byte {
	return epssFile(t, date, append(epssFiller(17),
		epssRow{"CVE-2017-16137", 0.43210, 0.97000},
		epssRow{"CVE-2024-35195", 0.00042, 0.12000},
		epssRow{"CVE-2025-59144", 0.01500, 0.80000})...)
}

// epssServer answers the stable URL with a redirect to a dated file, as FIRST's server does; the dated file carries
// the ETag and Last-Modified. toHTTP redirects to plain, which serves a good file over http.
type epssServer struct {
	ts      *httptest.Server
	plain   *httptest.Server
	mu      sync.Mutex
	file    []byte
	version int
	status  int
	toHTTP  bool
	gets    int
	full    int
	last    http.Header
}

const epssPath = "/epss_scores-current.csv.gz"

func newEPSSServer(t *testing.T, file []byte) *epssServer {
	es := &epssServer{file: file}
	es.ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		es.mu.Lock()
		defer es.mu.Unlock()
		dated := fmt.Sprintf("/epss_scores-%d.csv.gz", es.version)
		if r.URL.Path == epssPath {
			target := strings.TrimPrefix(dated, "/")
			if es.toHTTP {
				target = es.plain.URL + dated
			}
			w.Header().Set("Location", target)
			w.WriteHeader(http.StatusFound)
			return
		}
		es.gets++
		es.last = r.Header.Clone()
		etag := fmt.Sprintf(`"epss-%d"`, es.version)
		modified := time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC).Add(time.Duration(es.version) * time.Hour).
			Format(http.TimeFormat)
		switch {
		case es.status != 0:
			w.WriteHeader(es.status)
		case r.URL.Path != dated:
			http.NotFound(w, r)
		case r.Header.Get("If-None-Match") == etag || r.Header.Get("If-Modified-Since") == modified:
			w.WriteHeader(http.StatusNotModified)
		default:
			es.full++
			w.Header().Set("ETag", etag)
			w.Header().Set("Last-Modified", modified)
			_, _ = w.Write(es.file)
		}
	}))
	t.Cleanup(es.ts.Close)
	good := baseScores(t, "2026-12-31")
	es.plain = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(good) }))
	t.Cleanup(es.plain.Close)
	return es
}

func (es *epssServer) set(f func(es *epssServer)) {
	es.mu.Lock()
	f(es)
	es.mu.Unlock()
}

func (es *epssServer) counts() (gets, full int) {
	es.mu.Lock()
	defer es.mu.Unlock()
	return es.gets, es.full
}

func (es *epssServer) validators() (etag, modified string) {
	es.mu.Lock()
	defer es.mu.Unlock()
	return es.last.Get("If-None-Match"), es.last.Get("If-Modified-Since")
}

func newTestEPSS(t *testing.T, dir string, es *epssServer, clk *clock) *EPSS {
	t.Helper()
	cfg := EPSSConfig{URL: es.ts.URL + epssPath}
	cfg.applyDefaults()
	if issues := cfg.check(); len(issues) > 0 {
		t.Fatal(issues)
	}
	e, err := NewEPSS(dir, cfg, clk.now, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	e.client.Transport = es.ts.Client().Transport
	return e
}

func scored(v *wire.PackagesView) []string {
	var out []string
	for _, f := range v.Findings {
		s := f.Name + " " + f.Version
		if f.EPSS != nil {
			s += fmt.Sprintf(" epss:%s %.5f %.5f", f.EPSSCVE, *f.EPSS, *f.EPSSPercentile)
		}
		out = append(out, s)
	}
	return out
}

func TestEPSSScoresFindings(t *testing.T) {
	clk := &clock{t: time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	p := kevPackages(t, dir, clk)
	es := newEPSSServer(t, baseScores(t, "2026-12-17"))
	e := newTestEPSS(t, dir, es, clk)
	p.SetEPSS(e)

	if v := p.View("host-a"); slices.ContainsFunc(v.Findings, func(f wire.FindingView) bool { return f.EPSS != nil }) {
		t.Fatalf("scored without scores: %q", scored(v))
	}
	if ev := p.EPSSView(); ev == nil || ev.State != OSVMissing || ev.Checked != nil {
		t.Errorf("before the first fetch: %+v", ev)
	}

	if !e.due() || !e.Refresh(context.Background()) {
		t.Fatal("first refresh brought no scores")
	}
	// The rating still orders: Requests (MODERATE) stays before debug 4.3.0 (LOW) with its far higher score.
	want := []string{
		"debug 4.4.2 epss:CVE-2025-59144 0.01500 0.80000",
		"chalk 5.6.1",
		"Requests 2.31.0 epss:CVE-2024-35195 0.00042 0.12000",
		"debug 4.3.0 epss:CVE-2017-16137 0.43210 0.97000",
	}
	if got := scored(p.View("host-a")); !slices.Equal(got, want) {
		t.Errorf("findings:\n got %q\nwant %q", got, want)
	}
	ev := p.EPSSView()
	if ev.State != OSVOk || ev.Code != "" || ev.ModelVersion != "v2026.06.15" || ev.Entries != 20 ||
		ev.Checked == nil || !ev.Checked.Equal(clk.now()) || ev.ScoreDate == nil ||
		!ev.ScoreDate.Equal(time.Date(2026, 12, 17, 12, 0, 21, 0, time.UTC)) {
		t.Errorf("epss view: %+v", ev)
	}

	// The next day's file changes the score on the next view, without a new inventory.
	es.set(func(es *epssServer) {
		es.file = epssFile(t, "2026-12-18", append(epssFiller(17), epssRow{"CVE-2017-16137", 0.5, 0.98},
			epssRow{"CVE-2024-35195", 0.00042, 0.12000}, epssRow{"CVE-2025-59144", 0.015, 0.8})...)
		es.version++
	})
	clk.add(25 * time.Hour)
	if !e.Refresh(context.Background()) {
		t.Fatal("a new file changed nothing")
	}
	if got := scored(p.View("host-a")); got[3] != "debug 4.3.0 epss:CVE-2017-16137 0.50000 0.98000" {
		t.Errorf("after the new file: %q", got)
	}
}

func TestEPSSSortsWithinARating(t *testing.T) {
	score := func(f float64) *float64 { return &f }
	findings := []wire.FindingView{
		{Location: "a", Name: "unscored", Severity: "HIGH"},
		{Location: "a", Name: "low", Severity: "HIGH", EPSS: score(0.01)},
		{Location: "a", Name: "moderate", Severity: "MODERATE", EPSS: score(0.9)},
		{Location: "a", Name: "high", Severity: "HIGH", EPSS: score(0.6)},
		{Location: "a", Name: "exploited", Severity: "LOW", KnownExploited: true},
		{Location: "a", Name: "zero", Severity: "HIGH", EPSS: score(0)},
	}
	slices.SortStableFunc(findings, mostUrgentFirst)
	var got []string
	for _, f := range findings {
		got = append(got, f.Name)
	}
	if want := []string{"exploited", "high", "low", "zero", "unscored", "moderate"}; !slices.Equal(got, want) {
		t.Errorf("order %q, want %q", got, want)
	}
}

// The validators reach the dated file behind the redirect, so an unchanged file costs one request there.
func TestEPSSConditionalRefresh(t *testing.T) {
	clk := &clock{t: time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)}
	es := newEPSSServer(t, baseScores(t, "2026-12-17"))
	e := newTestEPSS(t, t.TempDir(), es, clk)
	ctx := context.Background()
	if !e.Refresh(ctx) {
		t.Fatal("first refresh")
	}
	if etag, modified := es.validators(); etag != "" || modified != "" {
		t.Errorf("validators without scores: %q %q", etag, modified)
	}
	s := e.Scores()
	clk.add(23 * time.Hour)
	if e.due() {
		t.Error("due before refresh_hours")
	}
	clk.add(2 * time.Hour)
	if !e.due() || e.Refresh(ctx) {
		t.Error("an unchanged file counted as a change, or was not due")
	}
	if gets, full := es.counts(); gets != 2 || full != 1 {
		t.Errorf("gets %d, full answers %d", gets, full)
	}
	if etag, modified := es.validators(); etag != `"epss-0"` || modified != "Thu, 17 Dec 2026 13:00:00 GMT" {
		t.Errorf("validators: %q %q", etag, modified)
	}
	if e.Scores() != s || !e.View().Checked.Equal(clk.now()) || e.due() {
		t.Errorf("not modified must keep the scores and count as checked: %+v", e.View())
	}
}

func TestEPSSKeepsTheScoresWhenAFetchFails(t *testing.T) {
	clk := &clock{t: time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	p := kevPackages(t, dir, clk)
	es := newEPSSServer(t, baseScores(t, "2026-12-17"))
	e := newTestEPSS(t, dir, es, clk)
	p.SetEPSS(e)
	ctx := context.Background()
	e.Refresh(ctx)
	s := e.Scores()

	prev := ""
	for _, c := range []struct {
		name string
		set  func(es *epssServer)
		code string
	}{
		{"server error", func(es *epssServer) { es.status = http.StatusInternalServerError }, EPSSDownloadFailed},
		{"redirect to http", func(es *epssServer) { es.status, es.toHTTP = 0, true }, EPSSDownloadFailed},
		{"not the file", func(es *epssServer) { es.toHTTP, es.file = false, []byte("<html>maintenance</html>") }, EPSSBadFeed},
		{"cut off", func(es *epssServer) { f := baseScores(t, "2026-12-18"); es.file = f[:len(f)/2] }, EPSSBadFeed},
		{"another header", func(es *epssServer) {
			es.file = []byte("#model_version:v2026.06.15,score_date:2026-12-18T12:00:21Z\ncve,score\n")
		}, EPSSBadFeed},
		{"far fewer scores", func(es *epssServer) { es.file = epssFile(t, "2026-12-18", epssFiller(17)...) }, EPSSImplausible},
		{"an older day", func(es *epssServer) { es.file = baseScores(t, "2026-12-16") }, EPSSImplausible},
	} {
		es.set(func(es *epssServer) { c.set(es); es.version++ })
		clk.add(25 * time.Hour)
		if !e.due() {
			t.Fatalf("%s: not due", c.name)
		}
		if changed := e.Refresh(ctx); changed != (c.code != prev) {
			t.Errorf("%s: changed %v after code %q", c.name, changed, prev)
		}
		prev = c.code
		if ev := e.View(); e.Scores() != s || ev.Code != c.code || ev.Entries != 20 {
			t.Errorf("%s: %+v", c.name, ev)
		}
		if v := p.View("host-a"); v.Findings[3].EPSS == nil {
			t.Errorf("%s: scores lost: %q", c.name, scored(v))
		}
		if e.due() {
			t.Errorf("%s: retried within the hour", c.name)
		}
		clk.add(61 * time.Minute)
	}
	if ev := e.View(); ev.State != OSVStale {
		t.Errorf("stale: %+v", ev)
	}
	es.set(func(es *epssServer) {
		es.file = epssFile(t, "2026-12-24", append(epssFiller(15), epssRow{"CVE-2017-16137", 0.4, 0.96},
			epssRow{"CVE-2024-35195", 0.0004, 0.1}, epssRow{"CVE-2025-59144", 0.015, 0.8})...)
		es.version++
	})
	if !e.Refresh(ctx) {
		t.Fatal("a good file after the failures")
	}
	if ev := e.View(); ev.State != OSVOk || ev.Code != "" || ev.Entries != 18 {
		t.Errorf("90 %% of the scores after recovery: %+v", ev)
	}
}

func TestEPSSFirstScoresAndRestart(t *testing.T) {
	clk := &clock{t: time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	es := newEPSSServer(t, epssFile(t, "2026-12-17"))
	e := newTestEPSS(t, dir, es, clk)
	if !e.Refresh(context.Background()) || e.Scores() != nil || e.View().Code != EPSSImplausible ||
		e.View().State != OSVMissing {
		t.Errorf("empty first file: %+v", e.View())
	}
	es.set(func(es *epssServer) { es.status = http.StatusNotModified })
	clk.add(2 * time.Hour)
	if !e.Refresh(context.Background()) || e.Scores() != nil || e.View().Code != EPSSDownloadFailed {
		t.Errorf("304 without scores: %+v", e.View())
	}
	scoresFile := filepath.Join(dir, "epss", "scores.csv.gz")
	if _, err := os.Stat(scoresFile); !os.IsNotExist(err) {
		t.Error("refused scores were kept on disk")
	}

	es.set(func(es *epssServer) { es.status, es.file = 0, baseScores(t, "2026-12-17") })
	clk.add(2 * time.Hour)
	if !e.Refresh(context.Background()) || e.Scores() == nil {
		t.Fatalf("good file: %+v", e.View())
	}
	clk.add(time.Hour)
	e2 := newTestEPSS(t, dir, es, clk)
	if e2.Scores() == nil || e2.Scores().Len() != 20 || e2.due() || e2.View().State != OSVOk {
		t.Fatalf("after restart: %+v", e2.View())
	}

	if err := os.WriteFile(scoresFile, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	e3 := newTestEPSS(t, dir, es, clk)
	if e3.Scores() != nil || !e3.due() || !e3.Refresh(context.Background()) || e3.Scores() == nil {
		t.Fatalf("unreadable file: %+v", e3.View())
	}
	if etag, modified := es.validators(); etag != "" || modified != "" {
		t.Errorf("validators for scores the hub does not have: %q %q", etag, modified)
	}

	if err := os.Remove(scoresFile); err != nil {
		t.Fatal(err)
	}
	e4 := newTestEPSS(t, dir, es, clk)
	if e4.Scores() != nil || !e4.due() || !e4.Refresh(context.Background()) || e4.Scores() == nil {
		t.Fatalf("missing file: %+v", e4.View())
	}
	if etag, modified := es.validators(); etag != "" || modified != "" {
		t.Errorf("validators without a scores file: %q %q", etag, modified)
	}
}

func TestEPSSRun(t *testing.T) {
	clk := &clock{t: time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)}
	e := newTestEPSS(t, t.TempDir(), newEPSSServer(t, baseScores(t, "2026-12-17")), clk)
	ctx, cancel := context.WithCancel(context.Background())
	changed, done := make(chan struct{}, 1), make(chan struct{})
	go func() {
		e.Run(ctx, func() { changed <- struct{}{} })
		close(done)
	}()
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not fetch")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end with its context")
	}
}

// EPSS changes no problem (ADR-0241).
func TestEPSSOffAndTheHostView(t *testing.T) {
	f := newViewFixture(t)
	clk := &clock{t: f.now}
	f.srv.Packages = kevPackages(t, t.TempDir(), clk)
	f.host(t, "host-a", []protocol.Verb{protocol.VerbCheck}, wire.PolicySummary{}, true)
	_ = f.srv.Reg.SetReport("host-a", aptReport(f.now, 1, 0, nil))

	off := f.view(t, "host-a", f.now)
	raw, _ := json.Marshal(off)
	hub, _ := json.Marshal(f.srv.HubView(nil))
	if strings.Contains(string(raw), "epss") || strings.Contains(string(hub), "epss") {
		t.Errorf("EPSS off shows in the views: %s %s", raw, hub)
	}

	e := newTestEPSS(t, t.TempDir(), newEPSSServer(t, baseScores(t, "2026-12-17")), clk)
	f.srv.Packages.SetEPSS(e)
	e.Refresh(context.Background())
	on := f.view(t, "host-a", f.now)
	if hv := f.srv.HubView(nil); hv.EPSS == nil || hv.EPSS.State != OSVOk || hv.EPSS.Entries != 20 {
		t.Errorf("hub view: %+v", hv.EPSS)
	}
	if !slices.Equal(on.Problem.Reasons, off.Problem.Reasons) {
		t.Errorf("EPSS changed the problem: %v, was %v", on.Problem.Reasons, off.Problem.Reasons)
	}
	raw, _ = json.Marshal(on)
	for _, field := range []string{`"epss":0.4321`, `"epss_percentile":0.97`, `"epss_cve":"CVE-2017-16137"`} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("%s missing in the host view", field)
		}
	}
}

func TestEPSSConfigCheck(t *testing.T) {
	cfg, issues := ParseConfig([]byte("tls_cert: x\ntls_key: y\nosv: {}\nepss: {}\n"))
	if cfg.EPSS == nil || cfg.EPSS.URL != defaultEPSSURL || cfg.EPSS.RefreshHours != 24 || cfg.EPSS.StaleHours != 72 {
		t.Errorf("defaults: %+v", cfg.EPSS)
	}
	if n := prefixed(issues, "epss"); len(n) > 0 {
		t.Errorf("issues with the defaults: %v", n)
	}
	if cfg, issues := ParseConfig([]byte("tls_cert: x\ntls_key: y\nepss: {}\n")); cfg.EPSS == nil || len(prefixed(issues, "epss")) > 0 {
		t.Errorf("epss without osv refused, it scores the security findings (ADR-0242): %v", issues)
	}
	if cfg, _ := ParseConfig([]byte("tls_cert: x\ntls_key: y\nosv: {}\n")); cfg.EPSS != nil {
		t.Error("EPSS on without an epss section")
	}
	_, issues = ParseConfig([]byte("tls_cert: x\ntls_key: y\nepss: {url: 'http://mirror.example/epss.csv.gz', " +
		"refresh_hours: 200, stale_hours: 2}\n"))
	want := []string{"epss.url: must be an https:// URL", "epss.refresh_hours:",
		"epss.stale_hours:"}
	got := prefixed(issues, "epss")
	if len(got) != len(want) {
		t.Fatalf("want %d epss issues, got %v", len(want), got)
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w) {
			t.Errorf("issue %d: %q, want %q...", i, got[i], w)
		}
	}
	for _, bad := range []string{"epss: {url: 'https://'}", "epss: {refresh_hours: -1}", "epss: {stale_hours: 721}",
		"epss: {unknown: 1}", "epss: {refresh_hours: 48, stale_hours: 24}"} {
		_, issues := ParseConfig([]byte("tls_cert: x\ntls_key: y\nosv: {}\n" + bad + "\n"))
		if !slices.ContainsFunc(issues, func(i string) bool { return strings.Contains(strings.ToLower(i), "epss") }) {
			t.Errorf("%s accepted: %v", bad, issues)
		}
	}
}

func TestEPSSInTheExampleConfig(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "hub.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, issues := ParseConfig(raw)
	if cfg.EPSS == nil || cfg.EPSS.URL != defaultEPSSURL || cfg.EPSS.RefreshHours != 24 {
		t.Errorf("example: %+v", cfg.EPSS)
	}
	if n := prefixed(issues, "epss"); len(n) > 0 {
		t.Errorf("example: %v", n)
	}
}

func prefixed(issues []string, prefix string) []string {
	var out []string
	for _, i := range issues {
		if strings.HasPrefix(i, prefix) {
			out = append(out, i)
		}
	}
	return out
}
