//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// startBelowJunction starts a program named exe through <dir>\bin, a junction to <dir>\bin.4.273.0, as a runner's
// service does.
func startBelowJunction(t *testing.T, exe string) (dir string, cmd *exec.Cmd) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target, link := filepath.Join(dir, "bin.4.273.0"), filepath.Join(dir, "bin")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, exe), raw, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("no junction: %s %v", out, err)
	}
	cmd = exec.Command(filepath.Join(link, exe), "-n", "60", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return dir, cmd
}

// A process started through the runner's link shows the version folder it runs from, also after the link leads to a newer
// one: what tells that the service still runs from the version before (ADR-0255).
func TestAProcessShowsTheVersionItRunsFrom(t *testing.T) {
	dir, cmd := startBelowJunction(t, "AgentService.exe")
	link, newer := filepath.Join(dir, "bin"), filepath.Join(dir, "bin.5.282.0")
	if err := os.Mkdir(newer, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, newer).CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
	want := filepath.Join(dir, "bin.4.273.0", "AgentService.exe")
	if got, err := processProgram(uint32(cmd.Process.Pid)); err != nil || !strings.EqualFold(got, want) {
		t.Errorf("%q %v, want %q", got, err, want)
	}
}

// Only a worker below the runner's own folder is its job.
func TestAJobIsFoundByItsWorker(t *testing.T) {
	dir, _ := startBelowJunction(t, "Agent.Worker.exe")
	if got, err := jobProcess(dir); err != nil || !strings.HasPrefix(got, "Agent.Worker.exe, PID ") {
		t.Errorf("own: %q %v", got, err)
	}
	if got, err := jobProcess(t.TempDir()); err != nil || got != "" {
		t.Errorf("another runner's: %q %v", got, err)
	}
	other, _ := startBelowJunction(t, "AgentService.exe")
	if got, err := jobProcess(other); err != nil || got != "" {
		t.Errorf("no worker: %q %v", got, err)
	}
}

// A service that is not there is an error, never one that does not run.
func TestServiceProgram(t *testing.T) {
	if got, err := serviceProgram("vordr-no-such-service"); err == nil {
		t.Errorf("missing: %q", got)
	}
}
