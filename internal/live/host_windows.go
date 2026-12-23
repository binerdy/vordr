//go:build windows

package live

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/winsvc"
)

type windowsHost struct {
	systemDir string // %SystemRoot%
	self      string // this agent's program
}

// NewHost reads this host.
func NewHost() Host {
	dir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		dir = os.Getenv("SystemRoot")
	}
	self, _ := os.Executable()
	return &windowsHost{systemDir: dir, self: self}
}

var (
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	getSystemTimes       = kernel32.NewProc("GetSystemTimes")
	globalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
)

func (*windowsHost) CPU() (busy, total uint64, ok bool) {
	var idle, kernel, user windows.Filetime
	if r, _, _ := getSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user))); r == 0 {
		return 0, 0, false
	}
	ticks := func(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }
	total = ticks(kernel) + ticks(user) // kernel includes idle
	return total - ticks(idle), total, true
}

// memoryStatusEx is MEMORYSTATUSEX, which x/sys does not define.
type memoryStatusEx struct {
	length, load                                        uint32
	totalPhys, availPhys, totalPage, availPage          uint64
	totalVirtual, availVirtual, availExtendedVirtualMem uint64
}

func (*windowsHost) Memory() (Memory, bool) {
	var m memoryStatusEx
	m.length = uint32(unsafe.Sizeof(m))
	if r, _, _ := globalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return Memory{}, false
	}
	return Memory{Total: int64(m.totalPhys), Used: int64(m.totalPhys - m.availPhys)}, true
}

func (*windowsHost) Volumes() []Volume {
	out := []Volume{}
	sys, ok := secinv.Local()
	if !ok {
		return out
	}
	for _, root := range sys.FixedDrives() {
		p, err := windows.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		var avail, total, free uint64
		if windows.GetDiskFreeSpaceEx(p, &avail, &total, &free) == nil {
			out = append(out, Volume{Path: root, Size: int64(total), Free: int64(avail)})
		}
	}
	return out
}

func (*windowsHost) Services() ([]Service, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(m)
	size := uint32(64 << 10)
	for {
		buf := make([]byte, size)
		var needed, count uint32
		err := windows.EnumServicesStatusEx(m, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32,
			windows.SERVICE_STATE_ALL, &buf[0], size, &needed, &count, nil, nil)
		if errors.Is(err, windows.ERROR_MORE_DATA) {
			size += needed
			continue
		}
		if err != nil {
			return nil, err
		}
		if count == 0 {
			return nil, nil
		}
		out := make([]Service, 0, count)
		for _, s := range unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count) {
			out = append(out, Service{Name: windows.UTF16PtrToString(s.ServiceName),
				Display: windows.UTF16PtrToString(s.DisplayName), State: serviceState(svc.State(s.ServiceStatusProcess.CurrentState))})
		}
		return out, nil
	}
}

func serviceState(s svc.State) State {
	switch s {
	case svc.Running:
		return StateRunning
	case svc.Stopped:
		return StateStopped
	case svc.StartPending, svc.ContinuePending:
		return StateStarting
	case svc.StopPending:
		return StateStopping
	case svc.Paused, svc.PausePending:
		return StatePaused
	}
	return StateUnknown
}

// ServiceStart: a service whose program lies in Windows itself, is this agent or cannot be told is protected.
func (h *windowsHost) ServiceStart(name string) (Start, bool) {
	s, done, err := winsvc.Open(name, winsvc.AccessQuery)
	if err != nil {
		return StartUnknown, true
	}
	defer done()
	c, err := s.Config()
	if err != nil {
		return StartUnknown, true
	}
	start := StartUnknown
	switch c.StartType {
	case mgr.StartAutomatic:
		start = StartAuto
	case mgr.StartManual:
		start = StartManual
	case mgr.StartDisabled:
		start = StartDisabled
	}
	return start, h.protected(c.BinaryPathName)
}

func (h *windowsHost) protected(commandLine string) bool {
	program := programOf(commandLine)
	if program == "" {
		return true
	}
	below := func(dir string) bool {
		return strings.HasPrefix(strings.ToLower(program), strings.ToLower(filepath.Clean(dir)+`\`))
	}
	return below(h.systemDir) || strings.EqualFold(program, filepath.Clean(h.self))
}

// programOf is the program a service's command line starts, "" when it names none by its full path.
func programOf(commandLine string) string {
	s := strings.TrimSpace(commandLine)
	if e, err := registry.ExpandString(s); err == nil {
		s = e
	}
	if rest, quoted := strings.CutPrefix(s, `"`); quoted {
		s, _, _ = strings.Cut(rest, `"`)
	} else if i := strings.Index(strings.ToLower(s), ".exe"); i >= 0 {
		s = s[:i+len(".exe")] // an unquoted path may hold spaces
	}
	s = strings.TrimPrefix(s, `\??\`)
	if !filepath.IsAbs(s) {
		return ""
	}
	return filepath.Clean(s)
}

func (h *windowsHost) inetsrv(name string) string {
	return filepath.Join(h.systemDir, "System32", "inetsrv", name)
}

func (h *windowsHost) HasWebServer() bool {
	_, err := os.Stat(h.inetsrv("appcmd.exe"))
	return err == nil
}

func (h *windowsHost) AppPools(ctx context.Context) ([]Unit, error) {
	return h.iisUnits(ctx, "apppool", func(c iisConfig, u *Unit) { u.Start = c.poolStart[u.Name] })
}

func (h *windowsHost) Sites(ctx context.Context) ([]Unit, error) {
	return h.iisUnits(ctx, "site", func(c iisConfig, u *Unit) { u.Start, u.Uses = c.siteStart[u.Name], c.sitePools[u.Name] })
}

func (h *windowsHost) iisUnits(ctx context.Context, object string, describe func(iisConfig, *Unit)) ([]Unit, error) {
	states, names, err := h.states(ctx, object)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(h.inetsrv(`config\applicationHost.config`))
	if err != nil {
		return nil, err
	}
	config, err := parseIISConfig(raw)
	if err != nil {
		return nil, err
	}
	out := make([]Unit, 0, len(names))
	for _, n := range names {
		u := Unit{Name: n, State: states[n]}
		describe(config, &u)
		if u.Start == "" {
			u.Start = StartUnknown
		}
		out = append(out, u)
	}
	return out, nil
}

func (h *windowsHost) states(ctx context.Context, object string) (map[string]State, []string, error) {
	raw, runErr := h.appcmd(ctx, listArgs(object)...)
	states, names, err := parseStates(raw)
	var exit *exec.ExitError
	switch {
	case err != nil:
		return nil, nil, errors.Join(err, runErr)
	case ctx.Err() != nil: // its list may be cut, and a program that is stopped ends with 1 as well
		return nil, nil, ctx.Err()
	case runErr != nil && !(len(names) == 0 && errors.As(runErr, &exit) && exit.ExitCode() == 1):
		return nil, nil, runErr
	}
	return states, names, nil // without any, appcmd prints nothing and ends with 1
}

func (h *windowsHost) appcmd(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, h.inetsrv("appcmd.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.BELOW_NORMAL_PRIORITY_CLASS}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return consoleText(out.Bytes()), err
}

// consoleText is a console program's output as UTF-8; into a pipe it writes in the console's code page.
func consoleText(raw []byte) []byte {
	if len(raw) == 0 || utf8.Valid(raw) {
		return raw
	}
	const oem = 1 // CP_OEMCP
	n, err := windows.MultiByteToWideChar(oem, 0, &raw[0], int32(len(raw)), nil, 0)
	if err != nil || n == 0 {
		return raw
	}
	wide := make([]uint16, n)
	if _, err := windows.MultiByteToWideChar(oem, 0, &raw[0], int32(len(raw)), &wide[0], n); err != nil {
		return raw
	}
	return []byte(syscall.UTF16ToString(wide))
}

func (h *windowsHost) Do(ctx context.Context, action Action, kind Kind, name string) error {
	switch kind {
	case KindService:
		return doService(ctx, action, name)
	case KindAppPool:
		return h.doIIS(ctx, action, "apppool", "autoStart", name, func() error {
			return h.change(ctx, "recycle", "apppool", name, StateRunning) // keeps taking requests
		})
	case KindSite:
		return h.doIIS(ctx, action, "site", "serverAutoStart", name, func() error {
			stopped := h.change(ctx, "stop", "site", name, StateStopped)
			return errors.Join(h.change(ctx, "start", "site", name, StateRunning), stopped)
		})
	}
	return errors.ErrUnsupported
}

func doService(ctx context.Context, action Action, name string) error {
	access := uint32(winsvc.AccessControl)
	if action == ActionDisable || action == ActionEnable {
		access |= windows.SERVICE_CHANGE_CONFIG
	}
	s, done, err := winsvc.Open(name, access)
	if err != nil {
		return err
	}
	defer done()
	switch action {
	case ActionEnable:
		if err := winsvc.SetStart(s, mgr.StartAutomatic); err != nil {
			return err
		}
		return winsvc.Start(s)
	case ActionStart:
		return winsvc.Start(s)
	}
	needed, err := s.ListDependentServices(svc.Active)
	if err != nil {
		return err
	}
	if len(needed) > 0 {
		return &NeededError{By: needed}
	}
	switch action {
	case ActionRestart:
		return winsvc.Restart(ctx, s)
	case ActionDisable:
		if err := winsvc.SetStart(s, mgr.StartDisabled); err != nil {
			return err
		}
	}
	return winsvc.Stop(ctx, s)
}

const (
	iisWait = 90 * time.Second
	iisPoll = time.Second
)

// doIIS looks at the state first: appcmd refuses to start what runs and to stop what does not.
func (h *windowsHost) doIIS(ctx context.Context, action Action, object, autoStart, name string, restart func() error) error {
	states, names, err := h.states(ctx, object)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTool, err)
	}
	if !slices.Contains(names, name) {
		return errors.New("it is gone")
	}
	if action == ActionDisable || action == ActionEnable {
		setting := fmt.Sprintf("/%s:%t", autoStart, action == ActionEnable)
		if out, err := h.appcmd(ctx, "set", object, "/"+object+".name:"+name, setting); err != nil {
			return fmt.Errorf("%w: appcmd set: %s", ErrTool, excerpt(out, err))
		}
	}
	running := states[name] == StateRunning || states[name] == StateStarting
	stop := action == ActionStop || action == ActionDisable
	switch {
	case stop && states[name] == StateStopped, !stop && action != ActionRestart && running:
		return nil
	case stop:
		return h.change(ctx, "stop", object, name, StateStopped)
	case running:
		return restart()
	}
	return h.change(ctx, "start", object, name, StateRunning)
}

func (h *windowsHost) change(ctx context.Context, verb, object, name string, want State) error {
	if out, err := h.appcmd(ctx, verb, object, "/"+object+".name:"+name); err != nil {
		return fmt.Errorf("%w: appcmd %s: %s", ErrTool, verb, excerpt(out, err))
	}
	ctx, cancel := context.WithTimeout(ctx, iisWait)
	defer cancel()
	for {
		states, _, err := h.states(ctx, object)
		if err == nil && states[name] == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(fmt.Errorf("%s after the wait, not %s", states[name], want), err)
		case <-time.After(iisPoll):
		}
	}
}
