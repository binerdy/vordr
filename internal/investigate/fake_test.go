package investigate

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The test binary stands in for yr, chainsaw and the collectors: with fakeEnv set it behaves like the tool named
// there instead of running the tests, so the pin the runner checks is the hash of the test binary itself.
const (
	fakeEnv     = "VORDR_INVESTIGATE_FAKE"
	fakeArgs    = "VORDR_INVESTIGATE_FAKE_ARGS"
	fakeInput   = "VORDR_INVESTIGATE_FAKE_INPUT"
	fakePIDs    = "VORDR_INVESTIGATE_FAKE_PIDS"
	fakeJobFile = "VORDR_INVESTIGATE_FAKE_JOB"
	fakeNice    = "VORDR_INVESTIGATE_FAKE_NICE"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeEnv); mode != "" {
		os.Exit(fake(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fake(mode string, args []string) int {
	if p := os.Getenv(fakeArgs); p != "" {
		wd, _ := os.Getwd()
		exe, _ := os.Executable()
		b, _ := json.Marshal(map[string]any{"args": args, "dir": wd, "exe": exe})
		_ = os.WriteFile(p, b, 0o600)
	}
	if p := os.Getenv(fakeJobFile); p != "" {
		rate, ok := selfJobCPURate()
		v := "none"
		if ok {
			v = strconv.Itoa(int(rate))
		}
		_ = os.WriteFile(p, []byte(v), 0o600)
	}
	if p := os.Getenv(fakeNice); p != "" {
		v := "none"
		if n, ok := selfNice(); ok {
			v = strconv.Itoa(n)
		}
		_ = os.WriteFile(p, []byte(v), 0o600)
	}
	switch mode {
	case "yr":
		return fakeYR(args)
	case "chainsaw":
		return fakeChainsaw(args)
	case "chainsaw-nooutput", "collector-none":
		return 0
	case "collector":
		return fakeCollector(args)
	case "fail":
		return 3
	case "sleep":
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), fakeEnv+"=sleep-child")
		if child.Start() != nil {
			return 4
		}
		_ = os.WriteFile(os.Getenv(fakePIDs), []byte(fmt.Sprintf("%d %d", os.Getpid(), child.Process.Pid)), 0o600)
		time.Sleep(time.Minute)
		return 0
	case "sleep-child":
		time.Sleep(time.Minute)
		return 0
	}
	return 2
}

// fakeYR reports a match for every listed file that holds "EVIL", with fifteen rules when it also holds "MANY".
func fakeYR(args []string) int {
	if len(args) < 2 || args[0] != "scan" {
		return 2
	}
	list, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		return 2
	}
	for _, path := range strings.Split(strings.TrimSpace(string(list)), "\n") {
		b, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(b), "EVIL") {
			continue
		}
		n := 1
		if strings.Contains(string(b), "MANY") {
			n = 15
		}
		var rules []map[string]any
		for i := range n {
			rules = append(rules, map[string]any{
				"identifier": fmt.Sprintf("webshell_test_%d", i),
				"meta":       []any{[]any{"author", "someone"}, []any{"score", 5}},
			})
		}
		line, _ := json.Marshal(map[string]any{"path": path, "rules": rules})
		fmt.Println(string(line))
	}
	return 0
}

func fakeChainsaw(args []string) int {
	out := ""
	for i, a := range args {
		if a == "-o" && i+1 < len(args) {
			out = args[i+1]
		}
	}
	if out == "" {
		return 2
	}
	in, err := os.Open(os.Getenv(fakeInput))
	if err != nil {
		return 2
	}
	defer in.Close()
	f, err := os.Create(out)
	if err != nil {
		return 2
	}
	defer f.Close()
	_, _ = io.Copy(f, in)
	return 0
}

// fakeCollector writes like a Velociraptor offline collector without arguments and like UAC with them.
func fakeCollector(args []string) int {
	if len(args) == 0 {
		_ = os.WriteFile("Collection-host.example-2026-01-01T00_00_00Z.zip", []byte("PK zip"), 0o600)
		_ = os.WriteFile("collector.log", []byte("log"), 0o600)
		return 0
	}
	dest := args[len(args)-1]
	_ = os.WriteFile(filepath.Join(dest, "uac-host-linux-20260101000000.tar.gz"), []byte("tar archive"), 0o600)
	_ = os.WriteFile(filepath.Join(dest, "uac-host-linux-20260101000000.log"), []byte("log"), 0o600)
	return 0
}

func fakeTool(t *testing.T) Tool {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sum, ok := fileSHA256(exe)
	if !ok {
		t.Fatal("cannot hash the test binary")
	}
	return Tool{Path: exe, SHA256: sum}
}

func readFakeArgs(t *testing.T, path string) (args []string, dir string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Args []string `json:"args"`
		Dir  string   `json:"dir"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v.Args, v.Dir
}
