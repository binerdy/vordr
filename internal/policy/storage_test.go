package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/readings"
)

// on checks the rules of another system for one test.
func on(t *testing.T, system string) {
	t.Helper()
	was := goos
	goos = system
	t.Cleanup(func() { goos = was })
}

func TestStorageIsRead(t *testing.T) {
	on(t, "windows")
	cfg, issues := Parse([]byte(`
node: example-host
storage:
  volumes:
    - {id: data, path: 'D:\Data', low_mb: 20480}
    - {id: system, low_mb: 8192}
    - {id: drive-e, low_mb: 100}
  folders:
    - {id: web-logs, name: Web server logs, path: 'C:\inetpub\logs\LogFiles', files: 'u_ex*.log', max_mb: 1024, older_than_days: 7}
    - {id: dumps, path: 'D:\Dumps', max_mb: 1}
`))
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	vols, folders := cfg.Storage.Read()
	if len(vols) != 3 || vols[0] != (readings.VolumeSpec{ID: "data", Path: `D:\Data`, LowMB: 20480}) ||
		vols[1] != (readings.VolumeSpec{ID: "system", LowMB: 8192}) {
		t.Errorf("volumes: %+v", vols)
	}
	if len(folders) != 2 || folders[0] != (readings.FolderSpec{ID: "web-logs", Name: "Web server logs",
		Path: `C:\inetpub\logs\LogFiles`, Files: "u_ex*.log", MaxMB: 1024, OlderThanDays: 7}) ||
		folders[1] != (readings.FolderSpec{ID: "dumps", Path: `D:\Dumps`, MaxMB: 1}) {
		t.Errorf("folders: %+v", folders)
	}
}

// Every refusal names the field; a configuration without storage loads as before.
func TestStorageRefusals(t *testing.T) {
	on(t, "linux")
	if cfg, issues := Parse([]byte("node: example-host\n")); len(issues) > 0 || len(cfg.Storage.Volumes)+len(cfg.Storage.Folders) > 0 {
		t.Fatalf("without storage: %v %+v", issues, cfg.Storage)
	}
	list := func(n int, entry string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "    - {"+entry+"}\n", i, i)
		}
		return b.String()
	}
	const folder = "id: f%d, path: /srv/f%d, max_mb: 1"
	const volume = "id: v%d, path: /srv/v%d"
	for name, c := range map[string]struct{ yaml, field string }{
		"32 folders":             {"  folders:\n" + list(32, folder), ""},
		"33 folders":             {"  folders:\n" + list(33, folder), "storage.folders"},
		"32 volumes":             {"  volumes:\n" + list(32, volume), ""},
		"33 volumes":             {"  volumes:\n" + list(33, volume), "storage.volumes"},
		"folder id twice":        {"  folders: [{id: a, path: /srv/a, max_mb: 1}, {id: a, path: /srv/b, max_mb: 1}]", "storage.folders[1].id"},
		"volume id twice":        {"  volumes: [{id: a, path: /srv/a}, {id: a, path: /srv/b}]", "storage.volumes[1].id"},
		"a folder like a volume": {"  volumes: [{id: a, path: /srv/a}]\n  folders: [{id: a, path: /srv/a/b, max_mb: 1}]", ""},
		"no id":                  {"  folders: [{path: /srv/a, max_mb: 1}]", "storage.folders[0].id"},
		"not an id":              {"  volumes: [{id: My Disk, path: /srv/a}]", "storage.volumes[0].id"},
		"folder without a path":  {"  folders: [{id: a, max_mb: 1}]", "storage.folders[0].path"},
		"volume without a path":  {"  volumes: [{id: a, low_mb: 1}]", "storage.volumes[0].path"},
		"a relative path":        {"  folders: [{id: a, path: logs, max_mb: 1}]", "storage.folders[0].path"},
		"the root":               {"  folders: [{id: a, path: /, max_mb: 1}]", "storage.folders[0].path"},
		"/tmp":                   {"  folders: [{id: a, path: /tmp, max_mb: 1}]", "storage.folders[0].path"},
		"below /var/tmp":         {"  folders: [{id: a, path: /var/tmp/app, max_mb: 1}]", "storage.folders[0].path"},
		"own volume, a path":     {"  volumes: [{id: system, path: /srv, low_mb: 1}]", "storage.volumes[0].path"},
		"own volume, nothing":    {"  volumes: [{id: boot}]", "storage.volumes[0]"},
		"own volume":             {"  volumes: [{id: boot, low_mb: 50}]", ""},
		"low_mb 0":               {"  volumes: [{id: a, path: /srv/a, low_mb: 0}]", "storage.volumes[0].low_mb"},
		"low_mb too large":       {"  volumes: [{id: a, path: /srv/a, low_mb: 1073741825}]", "storage.volumes[0].low_mb"},
		"no max_mb":              {"  folders: [{id: a, path: /srv/a}]", "storage.folders[0].max_mb"},
		"negative max_mb":        {"  folders: [{id: a, path: /srv/a, max_mb: -1}]", "storage.folders[0].max_mb"},
		"age 0":                  {"  folders: [{id: a, path: /srv/a, max_mb: 1, older_than_days: 0}]", "storage.folders[0].older_than_days"},
		"age too large":          {"  folders: [{id: a, path: /srv/a, max_mb: 1, older_than_days: 3651}]", "storage.folders[0].older_than_days"},
		"a path as pattern":      {"  folders: [{id: a, path: /srv/a, max_mb: 1, files: 'x/*.log'}]", "storage.folders[0].files"},
		"a broken pattern":       {"  folders: [{id: a, path: /srv/a, max_mb: 1, files: '['}]", "storage.folders[0].files"},
		"a line break in name":   {"  folders: [{id: a, path: /srv/a, max_mb: 1, name: \"a\\nb\"}]", "storage.folders[0].name"},
		"a blank name":           {"  folders: [{id: a, path: /srv/a, max_mb: 1, name: ' '}]", "storage.folders[0].name"},
		"a long name":            {"  folders: [{id: a, path: /srv/a, max_mb: 1, name: " + strings.Repeat("n", 256) + "}]", "storage.folders[0].name"},
		"more text than fits": {"  folders:\n" + list(8, "id: f%d, max_mb: 1, path: /srv/"+strings.Repeat("p", 900)+"%d"),
			"storage"},
		"a key nobody knows": {"  folders: [{id: a, path: /srv/a, max_mb: 1, delete: true}]", "agent.yaml"},
	} {
		_, issues := Parse([]byte("node: example-host\nstorage:\n" + c.yaml + "\n"))
		switch {
		case c.field == "" && len(issues) > 0:
			t.Errorf("%s: %v", name, issues)
		case c.field != "" && (len(issues) != 1 || issues[0].Field != c.field):
			t.Errorf("%s: %v, want one issue of %s", name, issues, c.field)
		}
	}
}

// An instance for an appliance reports no space: its host has an agent of its own.
func TestStorageNotWithTarget(t *testing.T) {
	on(t, "linux")
	_, issues := Parse([]byte("node: nas\ntarget: {driver: synology-dsm}\nstorage:\n  folders: [{id: a, path: /srv/a, max_mb: 1}]\n"))
	for _, i := range issues {
		if i.Field == "storage" {
			return
		}
	}
	t.Fatalf("storage with target: %v", issues)
}

// What only the host tells: a folder that could never be measured is an issue, one that cannot be now a note.
func TestStorageIssues(t *testing.T) {
	on(t, "windows")
	cfg := Config{Storage: Storage{Volumes: []StorageVolume{{ID: "drive-c"}, {ID: "drive-d"}},
		Folders: []StorageFolder{{ID: "ok", Path: `D:\ok`}, {ID: "share", Path: `N:\logs`}, {ID: "linked", Path: `D:\linked`},
			{ID: "later", Path: `D:\later`}, {ID: "closed", Path: `D:\closed`}, {ID: "bad", Path: "logs"}}}}
	issues, notes := cfg.StorageIssues(func(p string) readings.Reason {
		r, ok := map[string]readings.Reason{`D:\ok`: "", `N:\logs`: readings.ReasonNotLocal, `D:\linked`: readings.ReasonLink,
			`D:\later`: readings.ReasonMissing, `D:\closed`: readings.ReasonUnreadable}[p]
		if !ok {
			t.Errorf("asked for %q, which Validate refuses", p)
		}
		return r
	}, "drive-c")
	var fields []string
	for _, i := range issues {
		fields = append(fields, i.Field)
	}
	if got := strings.Join(fields, " "); got != "storage.volumes[0].id storage.folders[1].path storage.folders[2].path" {
		t.Errorf("issues: %v", issues)
	}
	if len(notes) != 2 || !strings.HasPrefix(notes[0], "later: ") || !strings.HasPrefix(notes[1], "closed: ") {
		t.Errorf("notes: %q", notes)
	}
	if issues, _ := cfg.StorageIssues(func(string) readings.Reason { return "" }, ""); len(issues) > 0 {
		t.Errorf("without drive letters: %v", issues)
	}
}

// remove_old lets a job delete the old files of a folder (ADR-0248); it needs the age that says which, and Windows.
func TestRemoveOldNeedsAnAge(t *testing.T) {
	on(t, "windows")
	cfg, issues := Parse([]byte(`
storage:
  folders:
    - {id: web-logs, path: 'C:\inetpub\logs\LogFiles', files: 'u_ex*.log', max_mb: 1024, older_than_days: 30, remove_old: true}
    - {id: dumps, path: 'D:\Dumps', max_mb: 1, older_than_days: 3}
`))
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	if _, folders := cfg.Storage.Read(); !folders[0].RemoveOld || folders[1].RemoveOld {
		t.Errorf("folders: %+v", folders)
	}
	_, issues = Parse([]byte("storage:\n  folders:\n    - {id: dumps, path: 'D:\\Dumps', max_mb: 1, remove_old: true}\n"))
	if len(issues) != 1 || issues[0].Field != "storage.folders[0].remove_old" {
		t.Errorf("without an age: %v", issues)
	}
	if _, issues := Parse([]byte("install: {allowed_scopes: [security, 'old_files:web-logs']}\n")); len(issues) == 0 ||
		issues[0].Field != "install.allowed_scopes" {
		t.Errorf("as an install scope: %v", issues)
	}
}

// The hub deletes a folder's old files itself only where the button may, and only inside the install window: without one
// it would never start (ADR-0250).
func TestAutoRemoveNeedsRemoveOld(t *testing.T) {
	on(t, "windows")
	cfg, issues := Parse([]byte(`
install: {window: {days: [mon, tue, wed, thu, fri, sat, sun], start: "02:00", end: "05:00"}}
storage:
  folders:
    - {id: app-logs, path: 'D:\Logs', files: '*.log', max_mb: 4096, older_than_days: 14, remove_old: true, auto_remove: true}
    - {id: web-logs, path: 'C:\inetpub\logs\LogFiles', max_mb: 1024, older_than_days: 30, remove_old: true}
`))
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	if _, folders := cfg.Storage.Read(); !folders[0].AutoRemove || folders[1].AutoRemove {
		t.Errorf("folders: %+v", folders)
	}
	window := "install: {window: {days: [sun], start: \"02:00\", end: \"05:00\"}}\n"
	_, issues = Parse([]byte(window + "storage:\n  folders:\n    - {id: app-logs, path: 'D:\\Logs', max_mb: 1, " +
		"older_than_days: 14, auto_remove: true}\n"))
	if len(issues) != 1 || issues[0].Field != "storage.folders[0].auto_remove" {
		t.Errorf("without remove_old: %v", issues)
	}
	_, issues = Parse([]byte("storage:\n  folders:\n    - {id: app-logs, path: 'D:\\Logs', max_mb: 1, " +
		"older_than_days: 14, remove_old: true, auto_remove: true}\n"))
	if len(issues) != 1 || issues[0].Field != "storage.folders[0].auto_remove" ||
		!strings.Contains(issues[0].Message, "install.window") {
		t.Errorf("without a window: %v", issues)
	}
}

func TestRemoveOldIsForWindows(t *testing.T) {
	on(t, "linux")
	_, issues := Parse([]byte("storage:\n  folders:\n    - {id: app-logs, path: /var/log/example, max_mb: 1, " +
		"older_than_days: 7, remove_old: true}\n"))
	if len(issues) != 1 || issues[0].Field != "storage.folders[0].remove_old" {
		t.Errorf("on Linux: %v", issues)
	}
}
