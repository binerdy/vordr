package investigate

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	jobObjectCPURateControlEnable  = 0x1
	jobObjectCPURateControlHardCap = 0x4
)

// jobObjectCPURateControlInformation is JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, which x/sys does not define; Value is
// the union's CpuRate: the share of all processors in hundredths of a percent.
type jobObjectCPURateControlInformation struct {
	ControlFlags uint32
	Value        uint32
}

func lowPriorityCommand(name string, args []string) (string, []string) { return name, args }

type lowPriorityProcess struct{ job windows.Handle }

// startLowPriority starts cmd suspended at below-normal priority, puts it into a job object with a hard CPU cap that
// kills the whole tree when closed, and only then lets it run: started unsuspended, the tool and its first children
// could run uncapped and outside the job for a moment.
func startLowPriority(cmd *exec.Cmd, cpuPercent int) (*lowPriorityProcess, error) {
	job, err := newCappedJob(cpuPercent)
	if err != nil {
		return nil, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_SUSPENDED | windows.BELOW_NORMAL_PRIORITY_CLASS,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	p := &lowPriorityProcess{job: job}
	if err := p.adopt(uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		windows.CloseHandle(job)
		return nil, err
	}
	return p, nil
}

func newCappedJob(cpuPercent int) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	rate := jobObjectCPURateControlInformation{
		ControlFlags: jobObjectCPURateControlEnable | jobObjectCPURateControlHardCap,
		Value:        uint32(min(max(cpuPercent, 1), 100) * 100),
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectCpuRateControlInformation,
		uintptr(unsafe.Pointer(&rate)), uint32(unsafe.Sizeof(rate))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// adopt assigns the suspended process to the job and resumes its only thread. os/exec does not hand out the thread
// handle CreateProcess returned, so the thread is found in a snapshot of the process' threads.
func (p *lowPriorityProcess) adopt(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	err = windows.AssignProcessToJobObject(p.job, h)
	windows.CloseHandle(h)
	if err != nil {
		return err
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	te := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	resumed := 0
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != pid {
			continue
		}
		th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if err != nil {
			return err
		}
		_, err = windows.ResumeThread(th)
		windows.CloseHandle(th)
		if err != nil {
			return err
		}
		resumed++
	}
	if resumed == 0 {
		return fmt.Errorf("no thread of process %d to resume", pid)
	}
	return nil
}

func (p *lowPriorityProcess) stop() { _ = windows.TerminateJobObject(p.job, 1) }

// release closes the job, which ends whatever the tool left running.
func (p *lowPriorityProcess) release() { windows.CloseHandle(p.job) }
