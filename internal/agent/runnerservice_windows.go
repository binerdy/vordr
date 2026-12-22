//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/psewar/vordr/internal/winsvc"
)

// workerPrograms: the programs, in lower case, that work on a job: the Azure Pipelines agent's and the GitHub Actions
// runner's.
var workerPrograms = []string{"agent.worker.exe", "runner.worker.exe"}

// serviceProgram is the program the service's process runs, "" when the service does not run.
func serviceProgram(service string) (string, error) {
	s, done, err := winsvc.Open(service, winsvc.AccessQuery)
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

// restartService stops the runner's service and starts it again; once the stop is asked for, the start is always tried:
// a runner left stopped takes no jobs.
func restartService(ctx context.Context, service string) error {
	s, done, err := winsvc.Open(service, winsvc.AccessControl)
	if err != nil {
		return err
	}
	defer done()
	return winsvc.Restart(ctx, s)
}
