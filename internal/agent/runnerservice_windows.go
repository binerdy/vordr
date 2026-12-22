//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// workerPrograms: the programs, in lower case, that work on a job: the Azure Pipelines agent's and the GitHub Actions
// runner's.
var workerPrograms = []string{"agent.worker.exe", "runner.worker.exe"}

const (
	serviceStopWait  = 3 * time.Minute // the runner ends its listener first
	serviceStartWait = time.Minute
	serviceStarts    = 3
	servicePoll      = 500 * time.Millisecond
)

func openService(name string) (*mgr.Service, func(), error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(name)
	if err != nil {
		return nil, nil, errors.Join(err, m.Disconnect())
	}
	return s, func() { _, _ = s.Close(), m.Disconnect() }, nil
}

// serviceProgram is the program the service's process runs, "" when the service does not run.
func serviceProgram(service string) (string, error) {
	s, done, err := openService(service)
	if err != nil {
		return "", err
	}
	defer done()
	st, err := s.Query()
	if err != nil || st.ProcessId == 0 {
		return "", err
	}
	return processProgram(st.ProcessId)
}

// processProgram is a process's program with every junction on the way resolved: Windows names the file it opened, not
// the path it was started by.
func processProgram(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}

// jobProcess names the process below dir that works on a job, "" when there is none. A worker whose folder Windows does
// not tell counts as one of this runner.
func jobProcess(dir string) (string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(snap)
	below := strings.ToLower(filepath.Clean(dir) + `\`)
	pe := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	err = windows.Process32First(snap, &pe)
	for ; err == nil; err = windows.Process32Next(snap, &pe) {
		exe := windows.UTF16ToString(pe.ExeFile[:])
		if !slices.Contains(workerPrograms, strings.ToLower(exe)) {
			continue
		}
		if path, err := processProgram(pe.ProcessID); err != nil || strings.HasPrefix(strings.ToLower(path), below) {
			return fmt.Sprintf("%s, PID %d", exe, pe.ProcessID), nil
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return "", err
	}
	return "", nil
}

// restartService stops the service and starts it again. Once it asked for the stop it always tries to start the
// service, also when the run's time is up: a runner left stopped takes no jobs.
func restartService(ctx context.Context, service string) error {
	s, done, err := openService(service)
	if err != nil {
		return err
	}
	defer done()
	if _, err := s.Control(svc.Stop); err != nil {
		return fmt.Errorf("its stop was refused: %w", err)
	}
	stopped := waitService(ctx, s, svc.Stopped, serviceStopWait)
	if err := startAgain(s); err != nil {
		return errors.Join(err, stopped)
	}
	return nil
}

func startAgain(s *mgr.Service) error {
	var err error
	for try := 0; try < serviceStarts; try++ {
		if err = s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			time.Sleep(5 * time.Second)
			continue
		}
		if err = waitService(context.Background(), s, svc.Running, serviceStartWait); err == nil {
			return nil
		}
	}
	return fmt.Errorf("it does not run again: %w", err)
}

func waitService(ctx context.Context, s *mgr.Service, want svc.State, most time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()
	for {
		st, err := s.Query()
		if err == nil && st.State == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(fmt.Errorf("in state %d after the wait", st.State), err)
		case <-time.After(servicePoll):
		}
	}
}
