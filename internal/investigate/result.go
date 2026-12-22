// Package investigate runs the tools of an investigate job (ADR-0252): a YARA-X scan of the folders agent.yaml names
// for webshells, a Chainsaw hunt through the Windows event logs, and a collection of traces with a Velociraptor offline
// collector (Windows) or UAC (Linux). The tools are not part of Vördr: agent.yaml names each with its SHA-256, and the
// agent runs only that file, at low priority, within its time and CPU limits.
package investigate

import (
	"strconv"
	"strings"
	"time"
)

// Kind is what an investigate job does.
type Kind string

const (
	KindWebshells Kind = "webshells"
	KindEventLogs Kind = "eventlogs"
	KindTraces    Kind = "traces"
)

// Kinds lists every kind in the order a client shows them.
var Kinds = []Kind{KindWebshells, KindEventLogs, KindTraces}

// MaxHours bounds the span of an eventlogs scope: thirty days back.
const MaxHours = 720

// Scope is the scope of an investigate job: "webshells", "eventlogs:<hours>" or "traces". Hours is the span back from
// the start of the job the event logs are hunted through; only eventlogs has it.
type Scope struct {
	Kind  Kind
	Hours int
}

// ParseScope reads a scope as String writes it; ok is false for anything else.
func ParseScope(s string) (Scope, bool) {
	switch {
	case s == string(KindWebshells):
		return Scope{Kind: KindWebshells}, true
	case s == string(KindTraces):
		return Scope{Kind: KindTraces}, true
	case strings.HasPrefix(s, string(KindEventLogs)+":"):
		digits := strings.TrimPrefix(s, string(KindEventLogs)+":")
		if digits == "" || len(digits) > 3 || strings.TrimLeft(digits, "0123456789") != "" || digits[0] == '0' {
			return Scope{}, false
		}
		h, _ := strconv.Atoi(digits) // three digits that are all digits always parse
		if h > MaxHours {
			return Scope{}, false
		}
		return Scope{Kind: KindEventLogs, Hours: h}, true
	}
	return Scope{}, false
}

func (s Scope) String() string {
	if s.Kind == KindEventLogs {
		return string(KindEventLogs) + ":" + strconv.Itoa(s.Hours)
	}
	return string(s.Kind)
}

// Bounds of a result (ADR-0195). The agent keeps the whole output in the run's folder on the host; the result carries
// what a person needs to decide where to look.
const (
	MaxFileMatches  = 100
	MaxRulesPerFile = 10
	MaxDetections   = 200
	MaxAuthors      = 5
	MaxTextLen      = 512
	MaxPathLen      = 1024
)

// Result is what an investigate job sends with its final status. Output is the run's folder on the host, which holds
// everything the tool wrote; the agent removes it after investigate.keep_days.
type Result struct {
	Kind     Kind      `json:"kind"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Output   string    `json:"output"`
	// Tool: the SHA-256 of the program that ran, as agent.yaml pins it.
	Tool string `json:"tool"`
	// Webshells: the files scanned and those a rule matched; Truncated when there were more than MaxFileMatches.
	Scanned int         `json:"scanned,omitempty"`
	Files   []FileMatch `json:"files,omitempty"`
	// EventLogs: the hunt's detections, one per rule, the most severe first.
	Since      *time.Time  `json:"since,omitempty"`
	Detections []Detection `json:"detections,omitempty"`
	// Traces: the archive the collector wrote.
	Archive   *Archive `json:"archive,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
}

// FileMatch is a file of a webshell scan and the rules that matched it.
type FileMatch struct {
	Path  string    `json:"path"`
	Rules []RuleRef `json:"rules"`
}

// RuleRef names a rule with its author, as the Detection Rule License asks of whoever shows a match.
type RuleRef struct {
	Name   string `json:"name"`
	Author string `json:"author,omitempty"`
}

// Detection is one rule of a hunt with how often and when it matched.
type Detection struct {
	Rule    string    `json:"rule"`
	ID      string    `json:"id,omitempty"`
	Level   string    `json:"level"`
	Authors []string  `json:"authors,omitempty"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// Archive is the file a trace collection wrote, on the host.
type Archive struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
