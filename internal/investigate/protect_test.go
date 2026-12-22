package investigate

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/protocol"
)

// uacFolder installs tool as UAC is: in a folder of its own that only its owner can change.
func uacFolder(t *testing.T, tool Tool) Tool {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "uac")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "uac")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	if err := copyProgram(tool.Path, path); err != nil {
		t.Fatal(err)
	}
	return Tool{Path: path, SHA256: tool.SHA256}
}

// What a collection wrote is not for every user of the host, also below a folder that is open to all.
func TestRunFolderIsPrivate(t *testing.T) {
	t.Setenv(fakeEnv, "collector")
	shared := filepath.Join(t.TempDir(), "volume")
	sharedFolder(t, shared)
	for name, out := range map[string]string{"output made by the agent": filepath.Join(shared, "vordr", "investigate"),
		"output of the operator": shared} {
		r := newRunner(t, &Config{Output: out, Traces: &Traces{Collector: fakeTool(t)}}, "windows")
		res, code := r.Run(context.Background(), "p1", Scope{Kind: KindTraces})
		if code != protocol.CodeOK {
			t.Fatalf("%s: code %s", name, code)
		}
		for _, p := range []string{res.Output, res.Archive.Path, filepath.Join(res.Output, "tool.log")} {
			if openToUsers(t, p) {
				t.Errorf("%s: every user can read %s", name, filepath.Base(p))
			}
		}
	}
	if openToUsers(t, filepath.Join(shared, "vordr", "investigate")) {
		t.Error("the output folder the agent made is open to every user")
	}
	if !openToUsers(t, shared) {
		t.Error("the agent changed the rights of a folder that was there before")
	}
}

func scan(t *testing.T, r *Runner, job string) Result {
	t.Helper()
	res, code := r.Run(context.Background(), job, Scope{Kind: KindWebshells})
	if code != protocol.CodeOK {
		t.Fatalf("%s: code %s", job, code)
	}
	return res
}

// New rules find what the old ones missed only if the files the old ones passed are scanned again.
func TestWebshellsNewRules(t *testing.T) {
	www, rules := t.TempDir(), filepath.Join(t.TempDir(), "rules")
	writeFile(t, filepath.Join(www, "a.php"), "EVIL")
	writeFile(t, filepath.Join(www, "b.php"), "fine")
	writeFile(t, filepath.Join(rules, "one.yar"), "rule one {}")
	r := newRunner(t, &Config{Webshells: &Webshells{YARA: fakeTool(t), Rules: rules, Folders: []string{www}}}, runtime.GOOS)
	t.Setenv(fakeEnv, "collector-none") // rules that do not know the shell yet
	if res := scan(t, r, "n1"); res.Scanned != 2 || len(res.Files) != 0 {
		t.Fatalf("first scan %+v", res)
	}
	t.Setenv(fakeEnv, "yr")
	if res := scan(t, r, "n2"); res.Scanned != 0 {
		t.Fatalf("same rules, same files: scanned %d", res.Scanned)
	}
	writeFile(t, filepath.Join(rules, "sub", "two.yar"), "rule two {}")
	if res := scan(t, r, "n3"); res.Scanned != 2 || len(res.Files) != 1 {
		t.Fatalf("a rule file more: %+v", res)
	}
	writeFile(t, filepath.Join(rules, "one.yar"), "rule one { condition: true }")
	if res := scan(t, r, "n4"); res.Scanned != 2 {
		t.Fatalf("a changed rule: scanned %d", res.Scanned)
	}
	if res := scan(t, r, "n5"); res.Scanned != 1 {
		t.Fatalf("same rules again: scanned %d, want only the file that matched", res.Scanned)
	}
	if err := os.RemoveAll(rules); err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"n6", "n7"} {
		if res := scan(t, r, job); res.Scanned != 2 {
			t.Fatalf("%s, rules that cannot be read: scanned %d", job, res.Scanned)
		}
	}
}

func TestScanBasisNamesTheScanner(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "r.yar")
	writeFile(t, rules, "rule one {}")
	a := scanBasis(&Webshells{YARA: Tool{SHA256: pin}, Rules: rules})
	b := scanBasis(&Webshells{YARA: Tool{SHA256: strings.Repeat("a", 64)}, Rules: rules})
	if a == "" || a == b {
		t.Fatalf("another yr judges as the one before: %q %q", a, b)
	}
}

// Someone who can write into the output folder cannot hide a shell by claiming it was scanned.
func TestWebshellsIgnoresAStateInOutput(t *testing.T) {
	t.Setenv(fakeEnv, "yr")
	www, rules := t.TempDir(), filepath.Join(t.TempDir(), "r.yar")
	shell := filepath.Join(www, "a.php")
	writeFile(t, shell, "EVIL")
	writeFile(t, rules, "rule one {}")
	r := newRunner(t, &Config{Webshells: &Webshells{YARA: fakeTool(t), Rules: rules, Folders: []string{www}}}, runtime.GOOS)
	info, err := os.Stat(shell)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(scanState{Basis: scanBasis(r.Config.Webshells),
		Files: map[string]fileState{shell: {Size: info.Size(), ModTime: info.ModTime().UnixNano()}}})
	writeFile(t, filepath.Join(r.Config.Output, StateFile), string(b))
	if res := scan(t, r, "s1"); len(res.Files) != 1 {
		t.Fatalf("the shell is hidden: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(r.StateDir, StateFile)); err != nil {
		t.Fatalf("no state in the agent's folder: %v", err)
	}
}

// The tool runs as a copy in the private run folder, and only if the copy has the pinned hash.
func TestToolRunsAsACheckedCopy(t *testing.T) {
	t.Setenv(fakeEnv, "collector")
	argsFile := filepath.Join(t.TempDir(), "args.json")
	t.Setenv(fakeArgs, argsFile)
	tool := fakeTool(t)
	r := newRunner(t, &Config{Traces: &Traces{Collector: tool}}, "windows")
	r.copyTool = nil // as the agent does it
	res, code := r.Run(context.Background(), "c1", Scope{Kind: KindTraces})
	if code != protocol.CodeOK {
		t.Fatalf("code %s", code)
	}
	var ran struct {
		Exe string `json:"exe"`
	}
	b, err := os.ReadFile(argsFile)
	if err != nil || json.Unmarshal(b, &ran) != nil {
		t.Fatalf("%s %v", b, err)
	}
	if !sameDir(filepath.Dir(ran.Exe), res.Output) {
		t.Errorf("ran %s, not a copy in the run's folder", ran.Exe)
	}
	copied := filepath.Join(res.Output, filepath.Base(tool.Path))
	if _, err := os.Stat(copied); err == nil {
		t.Error("the copy stays after the run")
	}

	if err := os.Remove(argsFile); err != nil {
		t.Fatal(err)
	}
	end := r.runCopy(context.Background(), res.Output, nil, Tool{Path: tool.Path, SHA256: pin})
	if end.code() != protocol.CodePrecheckHashMismatch {
		t.Errorf("a tool changed after the first check: %s", end.code())
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("the changed tool ran")
	}
	if _, err := os.Stat(copied); err == nil {
		t.Error("the refused copy stays")
	}
}

// UAC runs from its own folder: what others can change there does not run.
func TestUACFolderOthersCanChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("UAC runs on Linux")
	}
	t.Setenv(fakeEnv, "collector")
	tool := uacFolder(t, fakeTool(t))
	dir := filepath.Dir(tool.Path)
	lib := filepath.Join(dir, "lib", "load.sh")
	writeFile(t, lib, "true")
	var logged bytes.Buffer
	r := newRunner(t, &Config{Traces: &Traces{Collector: tool}}, "linux")
	r.Log = log.New(&logged, "", 0)
	for _, c := range []struct {
		name, path string
		mode       os.FileMode
	}{{"a file for all", lib, 0o666}, {"a file for the group", lib, 0o620}, {"a folder", filepath.Dir(lib), 0o777}, {"UAC's own folder", dir, 0o770}} {
		info, err := os.Stat(c.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(c.path, c.mode); err != nil {
			t.Fatal(err)
		}
		logged.Reset()
		if _, code := r.Run(context.Background(), "u1", Scope{Kind: KindTraces}); code != protocol.CodePrecheckHashMismatch {
			t.Errorf("%s: code %s", c.name, code)
		}
		if !strings.Contains(logged.String(), c.path+" can be changed") || len(runFolders(t, r.Config.Output)) != 0 {
			t.Errorf("%s: log %q, folders %v", c.name, logged.String(), runFolders(t, r.Config.Output))
		}
		if err := os.Chmod(c.path, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	if _, code := r.Run(context.Background(), "u1", Scope{Kind: KindTraces}); code != protocol.CodeOK {
		t.Fatalf("a folder only its owner can change: code %s", code)
	}
}
