//go:build !windows

package live

// NewHost is nil: no other system has its Host yet, and check-config refuses live.enabled there.
func NewHost() Host { return nil }
