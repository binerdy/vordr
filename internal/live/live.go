// Package live is what a host shows while someone watches it (ADR-0256), and what may be started and stopped there
// (ADR-0257): its load, its background services, and the application pools and websites of its web server. Nothing is
// read while nobody watches. Everything but Host is the same on every system; a further one brings its own Host.
package live

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// Kind is what a unit is.
type Kind string

const (
	KindService Kind = "service"
	KindAppPool Kind = "app_pool" // an application pool of IIS
	KindSite    Kind = "site"     // a website of IIS
)

var Kinds = []Kind{KindService, KindAppPool, KindSite}

// State is what a unit does now, the same words for every kind.
type State string

const (
	StateRunning  State = "running"
	StateStopped  State = "stopped"
	StateStarting State = "starting"
	StateStopping State = "stopping"
	StatePaused   State = "paused"
	StateUnknown  State = "unknown"
)

var States = []State{StateRunning, StateStopped, StateStarting, StateStopping, StatePaused, StateUnknown}

// Start is whether a unit starts by itself.
type Start string

const (
	StartAuto Start = "auto"
	// StartManual: a service something else starts; an application pool or website IIS does not start by itself.
	StartManual   Start = "manual"
	StartDisabled Start = "disabled" // a service that cannot be started
	StartUnknown  Start = "unknown"
)

var Starts = []Start{StartAuto, StartManual, StartDisabled, StartUnknown}

// Unit is a service, application pool or website agent.yaml names.
type Unit struct {
	// Key names it in a control job (Key). The agent looks it up among the units it finds itself.
	Key     string `json:"key"`
	Kind    Kind   `json:"kind"`
	Name    string `json:"name"`
	Display string `json:"display,omitempty"` // where it differs from the name
	State   State  `json:"state"`
	Start   Start  `json:"start"`
	// Control: a control job may start and stop it.
	Control bool `json:"control,omitempty"`
	// Uses: the application pools of a website. UsedBy: the websites of an application pool.
	Uses   []string `json:"uses,omitempty"`
	UsedBy []string `json:"used_by,omitempty"`
}

type Volume struct {
	Path string `json:"path"`
	Size int64  `json:"size"` // bytes
	Free int64  `json:"free"`
}

type Memory struct {
	Total int64 `json:"total"` // bytes
	Used  int64 `json:"used"`
}

// Snapshot is what a watched host sends. A value that could not be read is absent, never zero.
type Snapshot struct {
	At time.Time `json:"at"`
	// CPU: percent of all processors since the snapshot before.
	CPU     *int     `json:"cpu,omitempty"`
	Memory  *Memory  `json:"memory,omitempty"`
	Volumes []Volume `json:"volumes"`
	Units   []Unit   `json:"units"`
	// Kinds: those agent.yaml names units of and the host has.
	Kinds []Kind `json:"kinds"`
	// Unread: of these, those that could not be read now.
	Unread []Kind `json:"unread,omitempty"`
	// Cut: there are more units than MaxUnits.
	Cut bool `json:"cut,omitempty"`
}

// The bounds of a snapshot; the hub takes none beyond them.
const (
	MaxUnits   = 500
	MaxVolumes = 32
	MaxNameLen = 1024 // bytes: 256 characters
	MaxUses    = 50
)

// KeyLen: the length of a Key.
const KeyLen = 12

// Key names a unit by twelve hexadecimal digits of the SHA-256 of its kind and name.
func Key(kind Kind, name string) string {
	sum := sha256.Sum256([]byte(string(kind) + "\x00" + strings.ToLower(name)))
	return hex.EncodeToString(sum[:])[:KeyLen]
}

// Action is what a control job does to a unit.
type Action string

const (
	ActionStart Action = "start"
	ActionStop  Action = "stop"
	// ActionRestart: an application pool is recycled, which keeps taking requests. What is stopped is started.
	ActionRestart Action = "restart"
	// ActionDisable: it is stopped and does not start by itself any more, also after a restart of the host.
	ActionDisable Action = "disable"
	// ActionEnable: it starts by itself again, and now.
	ActionEnable Action = "enable"
)

var Actions = []Action{ActionStart, ActionStop, ActionRestart, ActionDisable, ActionEnable}

// Scope is what a control job names, as "<action>:<kind>:<key>".
type Scope struct {
	Action Action
	Kind   Kind
	Key    string
}

func (s Scope) String() string { return string(s.Action) + ":" + string(s.Kind) + ":" + s.Key }

func ParseScope(s string) (Scope, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return Scope{}, false
	}
	out := Scope{Action: Action(parts[0]), Kind: Kind(parts[1]), Key: parts[2]}
	ok := slices.Contains(Actions, out.Action) && slices.Contains(Kinds, out.Kind) && ValidKey(out.Key)
	return out, ok
}

func ValidKey(key string) bool {
	return len(key) == KeyLen && strings.Trim(key, "0123456789abcdef") == ""
}
