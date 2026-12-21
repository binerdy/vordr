//go:build !windows

package investigate

import (
	"os/exec"
	"syscall"
)

// lowPriorityCommand puts the tool behind nice 19 and the idle I/O class, each where the program is installed. A
// hard CPU cap would need a cgroup the agent does not own; nice 19 leaves the tool only what others do not use.
func lowPriorityCommand(name string, args []string) (string, []string) {
	prefix := []string{}
	if nice, err := exec.LookPath("nice"); err == nil {
		prefix = append(prefix, nice, "-n", "19")
	}
	if ionice, err := exec.LookPath("ionice"); err == nil {
		prefix = append(prefix, ionice, "-c", "3")
	}
	if len(prefix) == 0 {
		return name, args
	}
	return prefix[0], append(append(prefix[1:], name), args...)
}

type lowPriorityProcess struct{ pgid int }

// startLowPriority starts cmd in its own process group, so stop reaches everything the tool started.
func startLowPriority(cmd *exec.Cmd, _ int) (*lowPriorityProcess, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &lowPriorityProcess{pgid: cmd.Process.Pid}, nil
}

func (p *lowPriorityProcess) stop() { _ = syscall.Kill(-p.pgid, syscall.SIGKILL) }

// release ends what the tool left running, as closing the job object does on Windows.
func (p *lowPriorityProcess) release() { p.stop() }
