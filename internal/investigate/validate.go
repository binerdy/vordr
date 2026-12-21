package investigate

import (
	"fmt"
	"regexp"
	"strings"
)

// DefaultLogs is the folder Windows keeps its event logs in.
const DefaultLogs = `C:\Windows\System32\winevt\Logs`

// Bounds of the section.
const (
	MaxKeepDays     = 365
	MaxMaxMinutes   = 720
	MaxMinFreeMB    = 1 << 20
	MaxMaxFileMB    = 100
	MaxFolders      = 32
	MaxExtensions   = 32
	maxExtensionLen = 16
)

// Issue is one problem of the section: the key in agent.yaml and what is wrong with it.
type Issue struct {
	Field   string
	Message string
}

var (
	profilePattern = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	sha256Pattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ApplyDefaults fills what agent.yaml leaves out. A zero number means "not given", so min_free_mb 0 also takes the
// default: YAML cannot tell the two apart.
func (c *Config) ApplyDefaults() {
	if c == nil {
		return
	}
	if c.KeepDays == 0 {
		c.KeepDays = DefaultKeepDays
	}
	if c.MaxMinutes == 0 {
		c.MaxMinutes = DefaultMaxMinutes
	}
	if c.CPUPercent == 0 {
		c.CPUPercent = DefaultCPUPercent
	}
	if c.MinFreeMB == 0 {
		c.MinFreeMB = DefaultMinFreeMB
	}
	if w := c.Webshells; w != nil {
		if len(w.Extensions) == 0 {
			w.Extensions = append([]string(nil), DefaultExtensions...)
		}
		if w.MaxFileMB == 0 {
			w.MaxFileMB = DefaultMaxFileMB
		}
	}
	if e := c.EventLogs; e != nil && e.Logs == "" {
		e.Logs = DefaultLogs
	}
	if t := c.Traces; t != nil && t.Profile == "" {
		t.Profile = DefaultProfile
	}
}

// Validate checks the section for an agent on goos. It reads only the configuration, never the file system:
// check-config may run on another machine. Whether the tools exist and have their hash is checked before each run.
// Numbers left at zero count as not given (ApplyDefaults fills them).
func (c *Config) Validate(goos string) []Issue {
	if c == nil {
		return nil
	}
	var v validation
	v.goos = goos
	v.absolute("investigate.output", c.Output, true)
	v.within("investigate.keep_days", int64(c.KeepDays), 1, MaxKeepDays)
	v.within("investigate.max_minutes", int64(c.MaxMinutes), 1, MaxMaxMinutes)
	v.within("investigate.cpu_percent", int64(c.CPUPercent), 1, 100)
	v.within("investigate.min_free_mb", c.MinFreeMB, 0, MaxMinFreeMB)
	if w := c.Webshells; w != nil {
		v.tool("investigate.webshells.yara", w.YARA)
		v.absolute("investigate.webshells.rules", w.Rules, true)
		switch {
		case len(w.Folders) == 0:
			v.add("investigate.webshells.folders", "at least one folder is required")
		case len(w.Folders) > MaxFolders:
			v.add("investigate.webshells.folders", fmt.Sprintf("at most %d folders", MaxFolders))
		}
		for i, f := range w.Folders {
			v.absolute(fmt.Sprintf("investigate.webshells.folders[%d]", i), f, true)
		}
		if len(w.Extensions) > MaxExtensions {
			v.add("investigate.webshells.extensions", fmt.Sprintf("at most %d extensions", MaxExtensions))
		}
		for i, e := range w.Extensions {
			if !validExtension(e) {
				v.add(fmt.Sprintf("investigate.webshells.extensions[%d]", i),
					`an extension starts with "." and has 1 to 15 letters or digits after it`)
			}
		}
		if w.MaxFileMB != 0 {
			v.within("investigate.webshells.max_file_mb", int64(w.MaxFileMB), 1, MaxMaxFileMB)
		}
	}
	if e := c.EventLogs; e != nil {
		if goos != "windows" {
			v.add("investigate.eventlogs", "event logs are only hunted on Windows")
		}
		v.tool("investigate.eventlogs.chainsaw", e.Chainsaw)
		v.absolute("investigate.eventlogs.sigma", e.Sigma, true)
		v.absolute("investigate.eventlogs.mapping", e.Mapping, true)
		v.absolute("investigate.eventlogs.logs", e.Logs, false)
	}
	if t := c.Traces; t != nil {
		if goos != "windows" && goos != "linux" {
			v.add("investigate.traces", "traces are only collected on Windows and Linux")
		}
		v.tool("investigate.traces.collector", t.Collector)
		if t.Profile != "" && !profilePattern.MatchString(t.Profile) {
			v.add("investigate.traces.profile", "a profile has 1 to 32 lower-case letters, digits or _")
		}
	}
	return v.issues
}

type validation struct {
	goos   string
	issues []Issue
}

func (v *validation) add(field, msg string) { v.issues = append(v.issues, Issue{field, msg}) }

// within: 0 is "not given" and passes unless 0 is the lower bound anyway.
func (v *validation) within(field string, n, lo, hi int64) {
	if n == 0 || (n >= lo && n <= hi) {
		return
	}
	v.add(field, fmt.Sprintf("must be between %d and %d", lo, hi))
}

func (v *validation) absolute(field, p string, required bool) {
	switch {
	case p == "" && !required:
	case p == "":
		v.add(field, "is required")
	case !isAbs(v.goos, p):
		v.add(field, "must be an absolute path")
	}
}

func (v *validation) tool(field string, t Tool) {
	v.absolute(field+".path", t.Path, true)
	if !sha256Pattern.MatchString(t.SHA256) {
		v.add(field+".sha256", "must be 64 lower-case hex digits")
	}
}

// isAbs judges p by the rules of goos, not of the machine running the check.
func isAbs(goos, p string) bool {
	if goos != "windows" {
		return strings.HasPrefix(p, "/")
	}
	if strings.HasPrefix(p, `\\`) {
		return len(p) > 2
	}
	return len(p) >= 3 && isLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

func validExtension(e string) bool {
	if len(e) < 2 || len(e) > maxExtensionLen || e[0] != '.' {
		return false
	}
	for i := 1; i < len(e); i++ {
		b := e[i]
		if !isLetter(b) && (b < '0' || b > '9') {
			return false
		}
	}
	return true
}
