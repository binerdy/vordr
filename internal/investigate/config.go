package investigate

// Config is the investigate section of agent.yaml (ADR-0252). Without it, or without the section of a kind, the agent
// refuses an investigate job of that kind (rejected_not_allowed): the local policy stays closed by default.
type Config struct {
	// Output: the folder each run writes into, one subfolder per job. Required.
	Output string `yaml:"output"`
	// KeepDays: runs older than this are removed when the next one starts. Default 14, 1..365.
	KeepDays int `yaml:"keep_days"`
	// MaxMinutes: a tool still running after this long is stopped and the job ends with timeout. Default 60, 1..720.
	MaxMinutes int `yaml:"max_minutes"`
	// CPUPercent: the share of all processors the tool may use on Windows (a hard cap of its job object). Default 25,
	// 1..100. On Linux the tool runs with nice 19 and the idle I/O class instead.
	CPUPercent int `yaml:"cpu_percent"`
	// MinFreeMB: a run does not start with less free space on the volume of Output. Default 2048.
	MinFreeMB int64 `yaml:"min_free_mb"`

	Webshells *Webshells `yaml:"webshells"`
	EventLogs *EventLogs `yaml:"eventlogs"`
	Traces    *Traces    `yaml:"traces"`
}

// Tool is a program the agent runs: its absolute path and the SHA-256 it must have. The agent checks the hash before
// every run and refuses with precheck_hash_mismatch when it differs, so a replaced file never runs.
type Tool struct {
	Path   string `yaml:"path"`
	SHA256 string `yaml:"sha256"`
}

// Webshells: YARA-X (yr) and the rules it scans with, over the folders named here.
type Webshells struct {
	YARA Tool `yaml:"yara"`
	// Rules: a YARA rule file or a folder of them.
	Rules   string   `yaml:"rules"`
	Folders []string `yaml:"folders"`
	// Extensions: only files with one of these are scanned. Default: the script and page types of web servers.
	Extensions []string `yaml:"extensions"`
	// MaxFileMB: larger files are left out. Default 5, 1..100.
	MaxFileMB int `yaml:"max_file_mb"`
}

// DefaultExtensions are the file types a webshell scan looks at without extensions in agent.yaml.
var DefaultExtensions = []string{
	".asp", ".aspx", ".ashx", ".asmx", ".asax", ".ascx", ".cshtml", ".vbhtml", ".config", ".php", ".phtml", ".jsp",
	".jspx", ".cfm", ".pl", ".cgi", ".py", ".js",
}

// EventLogs: Chainsaw, the Sigma rules and the mapping it hunts with, and the folder of the event logs (Windows).
type EventLogs struct {
	Chainsaw Tool   `yaml:"chainsaw"`
	Sigma    string `yaml:"sigma"`
	Mapping  string `yaml:"mapping"`
	// Logs: default the folder Windows keeps its event logs in.
	Logs string `yaml:"logs"`
}

// Traces: the collector. On Windows a Velociraptor offline collector, run without arguments; on Linux UAC's uac
// script, run with Profile and the run's folder.
type Traces struct {
	Collector Tool `yaml:"collector"`
	// Profile: UAC only; default ir_triage.
	Profile string `yaml:"profile"`
}

// Defaults of the section.
const (
	DefaultKeepDays   = 14
	DefaultMaxMinutes = 60
	DefaultCPUPercent = 25
	DefaultMinFreeMB  = 2048
	DefaultMaxFileMB  = 5
	DefaultProfile    = "ir_triage"
)

// Allows reports whether the section configures kind k.
func (c *Config) Allows(k Kind) bool {
	if c == nil {
		return false
	}
	switch k {
	case KindWebshells:
		return c.Webshells != nil
	case KindEventLogs:
		return c.EventLogs != nil
	case KindTraces:
		return c.Traces != nil
	}
	return false
}

// Allowed lists the kinds the section configures, in the order of Kinds.
func (c *Config) Allowed() []Kind {
	var out []Kind
	for _, k := range Kinds {
		if c.Allows(k) {
			out = append(out, k)
		}
	}
	return out
}
