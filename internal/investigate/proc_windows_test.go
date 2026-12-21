package investigate

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// selfJobCPURate reads the CPU cap of the job this process runs in.
func selfJobCPURate() (uint32, bool) {
	var info jobObjectCPURateControlInformation
	if windows.QueryInformationJobObject(0, windows.JobObjectCpuRateControlInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil) != nil {
		return 0, false
	}
	if info.ControlFlags&jobObjectCPURateControlEnable == 0 {
		return 0, false
	}
	return info.Value, true
}

func processGone(pid int) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return true
	}
	defer windows.CloseHandle(h)
	ev, err := windows.WaitForSingleObject(h, 0)
	return err == nil && ev == windows.WAIT_OBJECT_0
}

func selfNice() (int, bool) { return 0, false }
