package live

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"unicode/utf8"
)

func TestThisHost(t *testing.T) {
	h := NewHost()
	if _, total, ok := h.CPU(); !ok || total == 0 {
		t.Error("no processor time")
	}
	if m, ok := h.Memory(); !ok || m.Used <= 0 || m.Used >= m.Total {
		t.Errorf("memory %+v", m)
	}
	if v := h.Volumes(); len(v) == 0 || v[0].Free <= 0 || v[0].Free > v[0].Size {
		t.Errorf("volumes %+v", v)
	}
	services, err := h.Services()
	i := slices.IndexFunc(services, func(s Service) bool { return s.Name == "EventLog" })
	if err != nil || i < 0 || services[i].State != StateRunning || services[i].Display == "" {
		t.Fatalf("%d services, %v", len(services), err)
	}
	if start, protected := h.ServiceStart("EventLog"); start != StartAuto || !protected {
		t.Errorf("EventLog: %s, protected %v", start, protected)
	}
	if start, protected := h.ServiceStart("no-such-service"); start != StartUnknown || !protected {
		t.Errorf("one that is not there: %s, protected %v", start, protected)
	}
}

func TestProtected(t *testing.T) {
	h := &windowsHost{systemDir: `C:\Windows`, self: `C:\Program Files\vordr\vordr-agent.exe`}
	t.Setenv("LIVE_TEST_ROOT", `C:\Windows`)
	for line, want := range map[string]bool{
		`C:\Windows\system32\svchost.exe -k netsvcs`:   true,
		`%LIVE_TEST_ROOT%\System32\spoolsv.exe`:        true,
		`"c:\program files\VORDR\vordr-agent.exe" run`: true,
		`"D:\Apps\Shop\Shop.Worker.exe" --service`:     false,
		`D:\Apps\My Shop\Shop.Worker.exe --service`:    false,
		`C:\WindowsApps\Shop.exe`:                      false,
		`Shop.exe`:                                     true,
		``:                                             true,
		`"` + filepath.Join(`D:\x\..\..\Windows`, `a.exe`) + `" -k x`: false,
	} {
		if got := h.protected(line); got != want {
			t.Errorf("%q: %v", line, got)
		}
	}
}

func TestConsoleText(t *testing.T) {
	if got := consoleText([]byte("Zürich")); string(got) != "Zürich" {
		t.Errorf("%q", got)
	}
	// Which letter it is depends on the machine's code page.
	if got := consoleText([]byte{'Z', 0x81, 'r'}); !utf8.Valid(got) || got[0] != 'Z' || got[len(got)-1] != 'r' {
		t.Errorf("%q", got)
	}
	if excerpt(nil, os.ErrNotExist) != os.ErrNotExist.Error() {
		t.Error("an empty output hides the error")
	}
}
