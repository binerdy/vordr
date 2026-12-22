package investigate

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/protocol"
)

var testNow = time.Date(2026, 3, 10, 12, 30, 45, 0, time.UTC)

func newRunner(t *testing.T, c *Config, goos string) *Runner {
	t.Helper()
	if c.Output == "" {
		c.Output = filepath.Join(t.TempDir(), "out")
	}
	c.ApplyDefaults()
	r := &Runner{
		Config:    c,
		StateDir:  t.TempDir(),
		GOOS:      goos,
		Now:       func() time.Time { return testNow },
		freeSpace: func(string) (int64, bool) { return 1 << 40, true },
	}
	if runtime.GOOS == "windows" {
		// A virus scanner holds every new program back for seconds; a link is a file it has seen already.
		r.copyTool = os.Link
	}
	return r
}

func runFolders(t *testing.T, out string) []string {
	t.Helper()
	entries, _ := os.ReadDir(out)
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), RunPrefix) {
			names = append(names, e.Name())
		}
	}
	return names
}

func TestParseScope(t *testing.T) {
	accepted := map[string]Scope{
		"webshells":     {Kind: KindWebshells},
		"traces":        {Kind: KindTraces},
		"eventlogs:1":   {Kind: KindEventLogs, Hours: 1},
		"eventlogs:720": {Kind: KindEventLogs, Hours: 720},
	}
	for in, want := range accepted {
		got, ok := ParseScope(in)
		if !ok || got != want || got.String() != in {
			t.Errorf("ParseScope(%q) = %+v, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "eventlogs", "eventlogs:", "eventlogs:0", "eventlogs:721", "eventlogs:01",
		"eventlogs:abc", "eventlogs:-1", "eventlogs:1000", "memory", "webshells:1", "Traces"} {
		if got, ok := ParseScope(in); ok {
			t.Errorf("ParseScope(%q) accepted as %+v", in, got)
		}
	}
}

const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func validConfig(goos string) *Config {
	if goos == "windows" {
		return &Config{
			Output:    `C:\ProgramData\vordr\investigate`,
			Webshells: &Webshells{YARA: Tool{`C:\tools\yr.exe`, pin}, Rules: `C:\tools\rules`, Folders: []string{`C:\inetpub\wwwroot`}},
			EventLogs: &EventLogs{Chainsaw: Tool{`C:\tools\chainsaw.exe`, pin}, Sigma: `C:\tools\sigma`, Mapping: `C:\tools\mapping.yml`},
			Traces:    &Traces{Collector: Tool{`C:\tools\collector.exe`, pin}},
		}
	}
	return &Config{
		Output:    "/var/lib/vordr/investigate",
		Webshells: &Webshells{YARA: Tool{"/opt/yr/yr", pin}, Rules: "/opt/yr/rules", Folders: []string{"/var/www/example"}},
		Traces:    &Traces{Collector: Tool{"/opt/uac/uac", pin}},
	}
}

func TestValidateAccepts(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		c := validConfig(goos)
		if issues := c.Validate(goos); len(issues) != 0 {
			t.Errorf("%s: unexpected issues before defaults %v", goos, issues)
		}
		c.ApplyDefaults()
		if issues := c.Validate(goos); len(issues) != 0 {
			t.Errorf("%s: unexpected issues %v", goos, issues)
		}
	}
	var nilConfig *Config
	if nilConfig.Validate("linux") != nil {
		t.Error("an absent section has issues")
	}
}

func TestApplyDefaults(t *testing.T) {
	c := validConfig("windows")
	c.ApplyDefaults()
	if c.KeepDays != DefaultKeepDays || c.MaxMinutes != DefaultMaxMinutes || c.CPUPercent != DefaultCPUPercent ||
		c.MinFreeMB != DefaultMinFreeMB || c.Webshells.MaxFileMB != DefaultMaxFileMB ||
		!slices.Equal(c.Webshells.Extensions, DefaultExtensions) || c.EventLogs.Logs != DefaultLogs ||
		c.Traces.Profile != DefaultProfile {
		t.Errorf("defaults not applied: %+v", c)
	}
	c.Webshells.Extensions[0] = ".changed"
	if DefaultExtensions[0] == ".changed" {
		t.Error("ApplyDefaults shares DefaultExtensions")
	}
}

func TestValidateRefuses(t *testing.T) {
	cases := []struct {
		name, goos, field string
		change            func(c *Config)
	}{
		{"output missing", "linux", "investigate.output", func(c *Config) { c.Output = "" }},
		{"output relative", "linux", "investigate.output", func(c *Config) { c.Output = "investigate" }},
		{"output Windows form on Linux", "linux", "investigate.output", func(c *Config) { c.Output = `C:\x` }},
		{"output Linux form on Windows", "windows", "investigate.output", func(c *Config) { c.Output = "/x" }},
		{"keep_days", "linux", "investigate.keep_days", func(c *Config) { c.KeepDays = 366 }},
		{"keep_days negative", "linux", "investigate.keep_days", func(c *Config) { c.KeepDays = -1 }},
		{"max_minutes", "linux", "investigate.max_minutes", func(c *Config) { c.MaxMinutes = 721 }},
		{"cpu_percent", "linux", "investigate.cpu_percent", func(c *Config) { c.CPUPercent = 101 }},
		{"min_free_mb", "linux", "investigate.min_free_mb", func(c *Config) { c.MinFreeMB = 1<<20 + 1 }},
		{"min_free_mb negative", "linux", "investigate.min_free_mb", func(c *Config) { c.MinFreeMB = -1 }},
		{"yara path", "linux", "investigate.webshells.yara.path", func(c *Config) { c.Webshells.YARA.Path = "yr" }},
		{"yara sha", "linux", "investigate.webshells.yara.sha256", func(c *Config) { c.Webshells.YARA.SHA256 = strings.ToUpper(pin) }},
		{"yara sha short", "linux", "investigate.webshells.yara.sha256", func(c *Config) { c.Webshells.YARA.SHA256 = pin[:63] }},
		{"rules", "linux", "investigate.webshells.rules", func(c *Config) { c.Webshells.Rules = "rules" }},
		{"no folders", "linux", "investigate.webshells.folders", func(c *Config) { c.Webshells.Folders = nil }},
		{"too many folders", "linux", "investigate.webshells.folders", func(c *Config) {
			c.Webshells.Folders = slices.Repeat([]string{"/var/www/example"}, MaxFolders+1)
		}},
		{"folder relative", "linux", "investigate.webshells.folders[0]", func(c *Config) { c.Webshells.Folders = []string{"www"} }},
		{"extension without dot", "linux", "investigate.webshells.extensions[0]", func(c *Config) { c.Webshells.Extensions = []string{"php"} }},
		{"extension only dot", "linux", "investigate.webshells.extensions[0]", func(c *Config) { c.Webshells.Extensions = []string{"."} }},
		{"extension with separator", "linux", "investigate.webshells.extensions[0]", func(c *Config) { c.Webshells.Extensions = []string{"./php"} }},
		{"too many extensions", "linux", "investigate.webshells.extensions", func(c *Config) {
			c.Webshells.Extensions = slices.Repeat([]string{".php"}, MaxExtensions+1)
		}},
		{"max_file_mb", "linux", "investigate.webshells.max_file_mb", func(c *Config) { c.Webshells.MaxFileMB = 101 }},
		{"eventlogs on Linux", "linux", "investigate.eventlogs", func(c *Config) {
			c.EventLogs = &EventLogs{Chainsaw: Tool{"/opt/chainsaw", pin}, Sigma: "/opt/sigma", Mapping: "/opt/mapping.yml"}
		}},
		{"chainsaw path", "windows", "investigate.eventlogs.chainsaw.path", func(c *Config) { c.EventLogs.Chainsaw.Path = "chainsaw.exe" }},
		{"sigma", "windows", "investigate.eventlogs.sigma", func(c *Config) { c.EventLogs.Sigma = "" }},
		{"mapping", "windows", "investigate.eventlogs.mapping", func(c *Config) { c.EventLogs.Mapping = `mapping.yml` }},
		{"logs", "windows", "investigate.eventlogs.logs", func(c *Config) { c.EventLogs.Logs = `Logs` }},
		{"collector sha", "windows", "investigate.traces.collector.sha256", func(c *Config) { c.Traces.Collector.SHA256 = "" }},
		{"profile", "linux", "investigate.traces.profile", func(c *Config) { c.Traces.Profile = "IR-Triage" }},
		{"traces elsewhere", "darwin", "investigate.traces", func(c *Config) { c.Output = "/x"; c.Webshells = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			goos := tc.goos
			c := validConfig(goos)
			if goos == "darwin" {
				c = validConfig("linux")
			}
			tc.change(c)
			issues := c.Validate(goos)
			if !slices.ContainsFunc(issues, func(i Issue) bool { return i.Field == tc.field && i.Message != "" }) {
				t.Errorf("no issue for %s in %v", tc.field, issues)
			}
		})
	}
}

func TestRunRefusesInOrder(t *testing.T) {
	tool := fakeTool(t)
	wrong := Tool{Path: tool.Path, SHA256: pin}
	missing := Tool{Path: filepath.Join(t.TempDir(), "missing"), SHA256: tool.SHA256}
	folder := t.TempDir()
	cases := []struct {
		name  string
		goos  string
		cfg   func() *Config
		scope Scope
		job   string
		free  int64
		known bool
		want  protocol.Code
	}{
		{"kind not configured", "linux", func() *Config { return &Config{Traces: &Traces{Collector: wrong}} },
			Scope{Kind: KindWebshells}, "j1", 0, false, protocol.CodeRejectedNotAllowed},
		{"no section at all", "linux", func() *Config { return nil }, Scope{Kind: KindTraces}, "j1", 0, false,
			protocol.CodeRejectedNotAllowed},
		{"eventlogs on Linux", "linux", func() *Config { return &Config{EventLogs: &EventLogs{Chainsaw: wrong}} },
			Scope{Kind: KindEventLogs, Hours: 1}, "j1", 0, false, protocol.CodeRejectedUnsupported},
		{"traces on another system", "darwin", func() *Config { return &Config{Traces: &Traces{Collector: wrong}} },
			Scope{Kind: KindTraces}, "j1", 0, false, protocol.CodeRejectedUnsupported},
		{"bad job id", "linux", func() *Config { return &Config{Traces: &Traces{Collector: wrong}} },
			Scope{Kind: KindTraces}, "../j1", 0, false, protocol.CodeRejectedInvalidJob},
		{"low disk before hash", "linux", func() *Config { return &Config{Traces: &Traces{Collector: wrong}} },
			Scope{Kind: KindTraces}, "j1", 100 << 20, true, protocol.CodePrecheckDiskSpace},
		{"free space unknown", "linux", func() *Config { return &Config{Traces: &Traces{Collector: tool}} },
			Scope{Kind: KindTraces}, "j1", 0, false, protocol.CodePrecheckDiskSpace},
		{"hash mismatch", "linux", func() *Config { return &Config{Traces: &Traces{Collector: wrong}} },
			Scope{Kind: KindTraces}, "j1", 1 << 40, true, protocol.CodePrecheckHashMismatch},
		{"tool missing", "windows", func() *Config {
			return &Config{Webshells: &Webshells{YARA: missing, Folders: []string{folder}}}
		}, Scope{Kind: KindWebshells}, "j1", 1 << 40, true, protocol.CodePrecheckHashMismatch},
		{"tool is a folder", "windows", func() *Config {
			return &Config{EventLogs: &EventLogs{Chainsaw: Tool{folder, tool.SHA256}}}
		}, Scope{Kind: KindEventLogs, Hours: 24}, "j1", 1 << 40, true, protocol.CodePrecheckHashMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(fakeEnv, "collector")
			out := filepath.Join(t.TempDir(), "out")
			c := tc.cfg()
			r := &Runner{Config: c, GOOS: tc.goos, Now: func() time.Time { return testNow }}
			if c != nil {
				c.Output = out
				c.ApplyDefaults()
			}
			r.freeSpace = func(string) (int64, bool) { return tc.free, tc.known }
			res, code := r.Run(context.Background(), tc.job, tc.scope)
			if code != tc.want {
				t.Fatalf("code %s, want %s", code, tc.want)
			}
			if res.Output != "" || res.Archive != nil || len(runFolders(t, out)) != 0 {
				t.Errorf("a refused run acted: %+v, folders %v", res, runFolders(t, out))
			}
		})
	}
}

func TestRunUsesRealFreeSpace(t *testing.T) {
	t.Setenv(fakeEnv, "collector")
	r := newRunner(t, &Config{MinFreeMB: 1, Traces: &Traces{Collector: fakeTool(t)}}, "windows")
	r.freeSpace = nil
	if _, code := r.Run(context.Background(), "j1", Scope{Kind: KindTraces}); code != protocol.CodeOK {
		t.Fatalf("code %s", code)
	}
	r.Config.MinFreeMB = 1 << 40
	if _, code := r.Run(context.Background(), "j2", Scope{Kind: KindTraces}); code != protocol.CodePrecheckDiskSpace {
		t.Fatalf("code %s with more space asked than any disk has", code)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWebshellsIncremental(t *testing.T) {
	t.Setenv(fakeEnv, "yr")
	www := t.TempDir()
	evil := filepath.Join(www, "upload", "Shell.PHP")
	clean := filepath.Join(www, "index.php")
	writeFile(t, evil, "<?php EVIL ?>")
	writeFile(t, clean, "<?php echo 1; ?>")
	writeFile(t, filepath.Join(www, "notes.txt"), "EVIL")
	writeFile(t, filepath.Join(www, "big.php"), "EVIL"+strings.Repeat("x", 1<<20))
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "linked.php"), "EVIL")
	linked := os.Symlink(outside, filepath.Join(www, "link")) == nil
	writeFile(t, filepath.Join(www, "rules.yar"), "rule a {}")

	r := newRunner(t, &Config{Webshells: &Webshells{
		YARA: fakeTool(t), Rules: filepath.Join(www, "rules.yar"), Folders: []string{www}, MaxFileMB: 1,
	}}, runtime.GOOS)
	run := func(job string, wantScanned int) Result {
		t.Helper()
		res, code := r.Run(context.Background(), job, Scope{Kind: KindWebshells})
		if code != protocol.CodeOK {
			t.Fatalf("%s: code %s", job, code)
		}
		if res.Scanned != wantScanned {
			t.Fatalf("%s: scanned %d, want %d (linked folder followed: %v)", job, res.Scanned, wantScanned, linked)
		}
		if res.Output != filepath.Join(r.Config.Output, RunPrefix+job) || res.Tool != r.Config.Webshells.YARA.SHA256 ||
			!res.Started.Equal(testNow) || !res.Finished.Equal(testNow) {
			t.Fatalf("%s: result %+v", job, res)
		}
		return res
	}

	res := run("j1", 2)
	if len(res.Files) != 1 || res.Files[0].Path != evil || len(res.Files[0].Rules) != 1 ||
		res.Files[0].Rules[0] != (RuleRef{Name: "webshell_test_0", Author: "someone"}) || res.Truncated {
		t.Fatalf("files %+v", res.Files)
	}

	res = run("j2", 1)
	if len(res.Files) != 1 || res.Files[0].Path != evil {
		t.Fatalf("a file that matched is not scanned again: %+v", res.Files)
	}

	writeFile(t, evil, "<?php cleaned ?>")
	if res = run("j3", 1); len(res.Files) != 0 {
		t.Fatalf("cleaned file still listed: %+v", res.Files)
	}

	run("j4", 0)
	if _, err := os.Stat(filepath.Join(r.Config.Output, RunPrefix+"j4", "yr.ndjson")); err == nil {
		t.Fatal("yr ran with nothing to scan")
	}

	writeFile(t, clean, "<?php echo 2; ?>")
	later := testNow.Add(time.Hour)
	if err := os.Chtimes(clean, later, later); err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEnv, "fail")
	if _, code := r.Run(context.Background(), "j5", Scope{Kind: KindWebshells}); code != protocol.CodeFailedTool {
		t.Fatalf("failed yr: code %s", code)
	}
	t.Setenv(fakeEnv, "yr")
	run("j6", 1)
	list, err := os.ReadFile(filepath.Join(r.Config.Output, RunPrefix+"j6", "scan-list.txt"))
	if err != nil || strings.TrimSpace(string(list)) != clean {
		t.Fatalf("list %q, %v", list, err)
	}
}

func TestWebshellsBadOutput(t *testing.T) {
	www := t.TempDir()
	if _, ok := readYARA(filepath.Join(www, "missing")); ok {
		t.Error("a missing output reads as fine")
	}
	bad := filepath.Join(www, "bad.ndjson")
	writeFile(t, bad, "warning: something\n{\"path\": 3}\n")
	if _, ok := readYARA(bad); ok {
		t.Error("an object that does not parse reads as fine")
	}
	writeFile(t, bad, "warning: something\n{\"path\": \"/x.php\", \"rules\": [{\"identifier\": \"r\", \"meta\": {\"author\": \"someone\"}}]}\n")
	if m, ok := readYARA(bad); !ok || len(m) != 1 || m[0].Rules[0].Author != "someone" {
		t.Errorf("meta as an object: %+v %v", m, ok)
	}
}

func TestEventLogs(t *testing.T) {
	t.Setenv(fakeEnv, "chainsaw")
	dir := t.TempDir()
	input := filepath.Join(dir, "hits.jsonl")
	argsFile := filepath.Join(dir, "args.json")
	t.Setenv(fakeInput, input)
	t.Setenv(fakeArgs, argsFile)
	lines := []string{
		`{"group":"Sigma","name":"Rule A","level":"high","timestamp":"2026-03-10T10:00:00+00:00","authors":["someone"],"id":"a-1","source":"sigma"}`,
		`{"group":"Sigma","name":"Rule A","level":"high","timestamp":"2026-03-10T09:00:00+00:00","authors":["someone"],"id":"a-1","source":"sigma"}`,
		`{"group":"Sigma","name":"Rule B","level":"critical","timestamp":"2026-03-10T11:00:00+00:00","authors":["someone"],"id":"b-1"}`,
		`{"group":"Sigma","name":"Rule C","level":"info","timestamp":"2026-03-10T11:00:00+00:00","authors":[]}`,
		`{"group":"Sigma","name":"Rule C","level":"info","timestamp":"2026-03-10T11:00:01+00:00","authors":[]}`,
		`{"group":"Sigma","name":"Rule C","level":"info","timestamp":"2026-03-10T11:00:02+00:00","authors":[]}`,
		`{"group":"Sigma","name":"Rule D","level":"medium","timestamp":"2026-03-10T11:00:00+00:00","authors":["a1","a2","a3","a4","a5","a6","a7"]}`,
	}
	writeFile(t, input, strings.Join(lines, "\n")+"\n")
	logs := filepath.Join(dir, "Logs")
	r := newRunner(t, &Config{EventLogs: &EventLogs{
		Chainsaw: fakeTool(t), Sigma: filepath.Join(dir, "sigma"), Mapping: filepath.Join(dir, "mapping.yml"), Logs: logs,
	}}, "windows")
	res, code := r.Run(context.Background(), "e1", Scope{Kind: KindEventLogs, Hours: 24})
	if code != protocol.CodeOK {
		t.Fatalf("code %s", code)
	}
	runDir := filepath.Join(r.Config.Output, RunPrefix+"e1")
	args, _ := readFakeArgs(t, argsFile)
	want := []string{"hunt", logs, "-s", r.Config.EventLogs.Sigma, "--mapping", r.Config.EventLogs.Mapping,
		"--from", "2026-03-09T12:30:45", "--jsonl", "-o", filepath.Join(runDir, "chainsaw.jsonl"), "-q", "--skip-errors"}
	if !slices.Equal(args, want) {
		t.Errorf("args %q\nwant %q", args, want)
	}
	if res.Since == nil || !res.Since.Equal(testNow.Add(-24*time.Hour)) {
		t.Errorf("since %v", res.Since)
	}
	var rules []string
	for _, d := range res.Detections {
		rules = append(rules, d.Rule)
	}
	if !slices.Equal(rules, []string{"Rule B", "Rule A", "Rule D", "Rule C"}) {
		t.Fatalf("order %v", rules)
	}
	a := res.Detections[1]
	if a.Count != 2 || a.ID != "a-1" || !a.First.Equal(time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC)) ||
		!a.Last.Equal(time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)) || !slices.Equal(a.Authors, []string{"someone"}) {
		t.Errorf("rule A %+v", a)
	}
	if res.Detections[3].Count != 3 || res.Detections[3].Authors != nil {
		t.Errorf("rule C %+v", res.Detections[3])
	}
	if len(res.Detections[2].Authors) != MaxAuthors || !res.Truncated {
		t.Errorf("authors not bounded: %+v truncated %v", res.Detections[2], res.Truncated)
	}

	writeFile(t, input, "")
	if res, code = r.Run(context.Background(), "e2", Scope{Kind: KindEventLogs, Hours: 1}); code != protocol.CodeOK ||
		len(res.Detections) != 0 {
		t.Errorf("empty output: %s %+v", code, res)
	}
	t.Setenv(fakeEnv, "chainsaw-nooutput")
	if res, code = r.Run(context.Background(), "e3", Scope{Kind: KindEventLogs, Hours: 1}); code != protocol.CodeOK ||
		len(res.Detections) != 0 {
		t.Errorf("no output file: %s %+v", code, res)
	}
	t.Setenv(fakeEnv, "chainsaw")
	writeFile(t, input, "not json\n")
	if _, code = r.Run(context.Background(), "e4", Scope{Kind: KindEventLogs, Hours: 1}); code != protocol.CodeFailedTool {
		t.Errorf("unreadable output: %s", code)
	}
	t.Setenv(fakeEnv, "fail")
	if _, code = r.Run(context.Background(), "e5", Scope{Kind: KindEventLogs, Hours: 1}); code != protocol.CodeFailedTool {
		t.Errorf("failed chainsaw: %s", code)
	}
}

func TestDetectionsBounded(t *testing.T) {
	var lines []string
	for i := range MaxDetections + 5 {
		lines = append(lines, `{"name":"Rule `+strconv.Itoa(i)+`","level":"low","timestamp":"2026-03-10T10:00:00Z","authors":[]}`)
	}
	path := filepath.Join(t.TempDir(), "hits.jsonl")
	writeFile(t, path, strings.Join(lines, "\n"))
	dets, ok := readChainsaw(path)
	if !ok {
		t.Fatal("not read")
	}
	got, truncated := boundDetections(dets)
	if len(got) != MaxDetections || !truncated {
		t.Errorf("%d detections, truncated %v", len(got), truncated)
	}
}

func TestTraces(t *testing.T) {
	t.Setenv(fakeEnv, "collector")
	argsFile := filepath.Join(t.TempDir(), "args.json")
	t.Setenv(fakeArgs, argsFile)
	tool := fakeTool(t)

	r := newRunner(t, &Config{Traces: &Traces{Collector: tool}}, "windows")
	res, code := r.Run(context.Background(), "t1", Scope{Kind: KindTraces})
	if code != protocol.CodeOK {
		t.Fatalf("code %s", code)
	}
	runDir := filepath.Join(r.Config.Output, RunPrefix+"t1")
	args, wd := readFakeArgs(t, argsFile)
	if len(args) != 0 || !sameDir(wd, runDir) {
		t.Errorf("collector ran with %q in %s", args, wd)
	}
	zip := filepath.Join(runDir, "Collection-host.example-2026-01-01T00_00_00Z.zip")
	sum, _ := fileSHA256(zip)
	if res.Archive == nil || *res.Archive != (Archive{Path: zip, Size: 6, SHA256: sum}) {
		t.Errorf("archive %+v", res.Archive)
	}

	tool = uacFolder(t, tool)
	r = newRunner(t, &Config{Traces: &Traces{Collector: tool}}, "linux")
	res, code = r.Run(context.Background(), "t2", Scope{Kind: KindTraces})
	if code != protocol.CodeOK {
		t.Fatalf("code %s", code)
	}
	runDir = filepath.Join(r.Config.Output, RunPrefix+"t2")
	args, wd = readFakeArgs(t, argsFile)
	if !slices.Equal(args, []string{"-p", DefaultProfile, runDir}) || !sameDir(wd, filepath.Dir(tool.Path)) {
		t.Errorf("uac ran with %q in %s", args, wd)
	}
	if res.Archive == nil || res.Archive.Path != filepath.Join(runDir, "uac-host-linux-20260101000000.tar.gz") {
		t.Errorf("archive %+v", res.Archive)
	}

	t.Setenv(fakeEnv, "collector-none")
	if _, code = r.Run(context.Background(), "t3", Scope{Kind: KindTraces}); code != protocol.CodeFailedTool {
		t.Errorf("no archive: %s", code)
	}
}

func sameDir(a, b string) bool {
	ia, err1 := os.Stat(a)
	ib, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(ia, ib)
}

func TestTimeoutEndsTheTree(t *testing.T) {
	t.Setenv(fakeEnv, "sleep")
	pids := filepath.Join(t.TempDir(), "pids")
	t.Setenv(fakePIDs, pids)
	r := newRunner(t, &Config{Traces: &Traces{Collector: fakeTool(t)}}, "windows")
	r.maxRun = 3 * time.Second
	if runtime.GOOS == "windows" {
		r.maxRun = 15 * time.Second // a virus scanner can hold the start back
	}
	start := time.Now()
	if _, code := r.Run(context.Background(), "s1", Scope{Kind: KindTraces}); code != protocol.CodeTimeout {
		t.Fatalf("code %s", code)
	}
	if time.Since(start) > r.maxRun+30*time.Second {
		t.Fatal("the run outlived its limit")
	}
	b, err := os.ReadFile(pids)
	if err != nil {
		t.Fatal("the tool never started its child")
	}
	for _, f := range strings.Fields(string(b)) {
		pid, _ := strconv.Atoi(f)
		deadline := time.Now().Add(10 * time.Second)
		for !processGone(pid) && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
		}
		if !processGone(pid) {
			t.Errorf("process %d still runs", pid)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(time.Second); cancel() }()
	if _, code := r.Run(ctx, "s2", Scope{Kind: KindTraces}); code != protocol.CodeAborted {
		t.Fatalf("cancelled: code %s", code)
	}
}

func TestPrune(t *testing.T) {
	t.Setenv(fakeEnv, "collector")
	r := newRunner(t, &Config{KeepDays: 7, Traces: &Traces{Collector: fakeTool(t)}}, "windows")
	out := r.Config.Output
	old := testNow.Add(-8 * 24 * time.Hour)
	for _, name := range []string{RunPrefix + "old", RunPrefix + "recent", "other-old"} {
		writeFile(t, filepath.Join(out, name, "file"), "x")
	}
	for _, name := range []string{RunPrefix + "old", "other-old"} {
		if err := os.Chtimes(filepath.Join(out, name), old, old); err != nil {
			t.Fatal(err)
		}
	}
	recent := testNow.Add(-6 * 24 * time.Hour)
	_ = os.Chtimes(filepath.Join(out, RunPrefix+"recent"), recent, recent)
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "keep"), "x")
	_ = os.Symlink(outside, filepath.Join(out, RunPrefix+"link"))
	if _, code := r.Run(context.Background(), "p1", Scope{Kind: KindTraces}); code != protocol.CodeOK {
		t.Fatalf("code %s", code)
	}
	if _, err := os.Stat(filepath.Join(out, RunPrefix+"old")); err == nil {
		t.Error("old run kept")
	}
	for _, p := range []string{filepath.Join(out, RunPrefix+"recent"), filepath.Join(out, "other-old"),
		filepath.Join(out, RunPrefix+"p1"), filepath.Join(outside, "keep")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s removed", p)
		}
	}
}

func TestRunFolderExists(t *testing.T) {
	t.Setenv(fakeEnv, "collector")
	r := newRunner(t, &Config{Traces: &Traces{Collector: fakeTool(t)}}, "windows")
	if _, code := r.Run(context.Background(), "d1", Scope{Kind: KindTraces}); code != protocol.CodeOK {
		t.Fatalf("code %s", code)
	}
	if _, code := r.Run(context.Background(), "d1", Scope{Kind: KindTraces}); code != protocol.CodeRejectedInvalidJob {
		t.Fatalf("second run of one job: code %s", code)
	}
}

func TestBoundsAndCut(t *testing.T) {
	long := strings.Repeat("é", MaxPathLen)
	var all []FileMatch
	for i := range MaxFileMatches + 5 {
		m := FileMatch{Path: long + strconv.Itoa(1000+i)}
		for k := range MaxRulesPerFile + 5 {
			m.Rules = append(m.Rules, RuleRef{Name: strings.Repeat("ü", MaxTextLen) + strconv.Itoa(k)})
		}
		all = append(all, m)
	}
	got, truncated := boundMatches(all)
	if len(got) != MaxFileMatches || !truncated || len(got[0].Rules) != MaxRulesPerFile {
		t.Fatalf("%d files, %d rules, truncated %v", len(got), len(got[0].Rules), truncated)
	}
	if p := got[0].Path; len(p) > MaxPathLen || !utf8.ValidString(p) {
		t.Errorf("path not cut safely: %d bytes", len(p))
	}
	if n := got[0].Rules[0].Name; len(n) > MaxTextLen || !utf8.ValidString(n) {
		t.Errorf("name not cut safely: %d bytes", len(n))
	}
	if g, tr := boundMatches([]FileMatch{{Path: "/x", Rules: []RuleRef{{Name: "r"}}}}); tr || len(g) != 1 {
		t.Error("a small result is marked truncated")
	}
	if cut("abc", 5) != "abc" || cut("aé", 2) != "a" {
		t.Error("cut")
	}
}

func TestLowPriority(t *testing.T) {
	t.Setenv(fakeEnv, "collector")
	dir := t.TempDir()
	jobFile, niceFile := filepath.Join(dir, "job"), filepath.Join(dir, "nice")
	t.Setenv(fakeJobFile, jobFile)
	t.Setenv(fakeNice, niceFile)
	r := newRunner(t, &Config{CPUPercent: 5, Traces: &Traces{Collector: fakeTool(t)}}, "windows")
	if _, code := r.Run(context.Background(), "l1", Scope{Kind: KindTraces}); code != protocol.CodeOK {
		t.Fatalf("code %s", code)
	}
	job, _ := os.ReadFile(jobFile)
	nice, _ := os.ReadFile(niceFile)
	switch runtime.GOOS {
	case "windows":
		if string(job) != "500" {
			t.Errorf("CPU cap of the tool's job %q, want 500 (5 %%)", job)
		}
	case "linux":
		if _, err := exec.LookPath("nice"); err != nil {
			t.Skip("nice is not installed")
		}
		if string(nice) != "19" {
			t.Errorf("nice %q, want 19", nice)
		}
	default:
		t.Skip("no low-priority check for " + runtime.GOOS)
	}
}
