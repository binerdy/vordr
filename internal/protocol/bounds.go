package protocol

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds of the policy summary an agent's hello carries that agent.yaml decides. The hub drops a field beyond them
// (ADR-0191), and check-config refuses an agent.yaml that would go beyond them (ADR-0195): both read them here, so that
// the two cannot drift apart.
const (
	MaxApps          = 64  // entries of apps
	MaxAppNameLen    = 255 // bytes of an app's name, as of a fact of the hello
	MaxAllowedScopes = 128 // entries of install.allowed_scopes
	MaxInstallBurst  = 10  // install.burst
	MaxWindowDays    = 64  // entries in the days of a window; seven different ones are all there are
)

// Bounds of install.hold (ADR-0229): check-config refuses more, and the hub takes no longer reason and passes on no more
// held packages.
const (
	MaxHolds         = 64  // entries of install.hold
	MaxHoldReasonLen = 255 // bytes of an entry's reason
)

// MaxInventoryLocations bounds the locations of one inventory: the agent reports no more, and the hub keeps no more of
// one (ADR-0195). agent.yaml names up to 50 patterns, each of which may match many project folders.
const MaxInventoryLocations = 1024

// Bounds of the readings (ADR-0237): check-config refuses a storage section beyond them, and the hub a message. With
// MaxStorageText every message an agent.yaml leads to stays within wire.MaxReadings.
const (
	MaxStorageEntries  = 32      // entries of storage.volumes and of storage.folders
	MaxStorageText     = 6 << 10 // bytes of all paths, names and patterns of storage together
	MaxReadingsVolumes = 64      // volumes of a message: the 26 drive letters of Windows and the entries
	MaxReadingsFolders = MaxStorageEntries
	MaxReadingsPathLen = 1024    // bytes of a path
	MaxReadingsNameLen = 255     // bytes of a folder's name, and of its pattern
	MaxReadingsMB      = 1 << 30 // low_mb and max_mb: a pebibyte
	MaxReadingsDays    = 3650    // older_than_days
)

// PlainText reports whether s is valid UTF-8 without control characters: text that can be shown to people as it is,
// in Home Assistant and on a terminal.
func PlainText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}
